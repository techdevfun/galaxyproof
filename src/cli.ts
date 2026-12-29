#!/usr/bin/env node
// galaxyproof CLI. Exit codes for check: PASS 0, REVIEW 1, DENY 2.
// Usage errors exit 64 so CI can tell them apart from a verdict.

import * as fs from "node:fs";
import {
  check,
  inventory,
  receipt,
  VERSION,
  writeLock,
  type CheckResult,
  type Finding,
} from "./core.js";
import { explain } from "./explain.js";
import { serveMcp } from "./mcp.js";
import { replayOk, runReplay } from "./replay.js";

const HELP = `galaxyproof ${VERSION} - lock installed Ansible collections and roles by
content, then check them offline against a lock you hold in your repo.

Usage:
  galaxyproof inventory --root <dir> [--requirements <file>] [--json]
  galaxyproof lock --root <dir> --out <lock.json> [--force]
  galaxyproof check --root <dir> --lock <lock.json>
                    [--requirements <file>] [--since <date>]
                    [--until <date>] [--json] [--out <receipt.json>]
  galaxyproof replay
  galaxyproof explain [incident|verify|lock]
  galaxyproof mcp

check verdicts: PASS (exit 0), REVIEW (exit 1), DENY (exit 2).
No network. Collection and role code is hashed, never executed.
`;

interface Flags {
  values: Record<string, string>;
  bools: Set<string>;
  positional: string[];
}

function parseFlags(args: string[]): Flags {
  const values: Record<string, string> = {};
  const bools = new Set<string>();
  const positional: string[] = [];
  const valueFlags = new Set([
    "root",
    "out",
    "lock",
    "requirements",
    "since",
    "until",
  ]);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
      if (eq >= 0) {
        values[name] = arg.slice(eq + 1);
      } else if (valueFlags.has(name)) {
        const next = args[i + 1];
        if (!next || next.startsWith("--")) throw new Error(`--${name} needs a value`);
        values[name] = next;
        i++;
      } else {
        bools.add(name);
      }
    } else {
      positional.push(arg);
    }
  }
  return { values, bools, positional };
}

function need(flags: Flags, name: string, command: string): string {
  const value = flags.values[name];
  if (!value) throw new Error(`${command} requires --${name} <value>`);
  return value;
}

function printFindings(findings: Finding[]): void {
  for (const f of findings) {
    const tag = f.severity === "deny" ? "DENY  " : "REVIEW";
    console.log(`  [${tag}] ${f.item}: ${f.message}`);
  }
}

function printCheck(result: CheckResult): void {
  console.log(
    `galaxyproof check: ${result.verdict} ` +
      `(${result.counts.collections} collections, ${result.counts.roles} roles, ` +
      `${result.counts.deny} deny, ${result.counts.review} review)`,
  );
  printFindings(result.findings);
  if (result.verdict === "PASS") {
    console.log("  every installed item matches the lock byte for byte");
  }
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h" || command === "help") {
    console.log(HELP);
    return 0;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    console.log(VERSION);
    return 0;
  }
  const flags = parseFlags(rest);

  if (command === "inventory") {
    const root = need(flags, "root", command);
    const inv = inventory(root, flags.values["requirements"]);
    if (flags.bools.has("json")) {
      console.log(
        JSON.stringify(
          {
            root: inv.root,
            collections: inv.collections.map((c) => ({
              name: c.name,
              version: c.version,
              chain: c.chain,
              tree_hash: c.treeHash,
              manifest_sha256: c.manifestSha256,
              file_count: c.fileCount,
              install_info_mtime: c.installInfoMtime,
              findings: c.findings,
            })),
            roles: inv.roles.map((r) => ({
              name: r.name,
              tree_hash: r.treeHash,
              file_count: r.fileCount,
              findings: r.findings,
            })),
            requirements: inv.requirements,
            requirement_problems: inv.requirementProblems,
          },
          null,
          2,
        ),
      );
      return 0;
    }
    console.log(`galaxyproof inventory of ${root}`);
    for (const c of inv.collections) {
      console.log(
        `  collection ${c.name} ${c.version || "(unknown version)"} ` +
          `chain=${c.chain} files=${c.fileCount} tree=${c.treeHash.slice(0, 12)}...`,
      );
      printFindings(c.findings);
    }
    for (const r of inv.roles) {
      console.log(
        `  role ${r.name} files=${r.fileCount} tree=${r.treeHash.slice(0, 12)}...`,
      );
      printFindings(r.findings);
    }
    if (inv.collections.length === 0 && inv.roles.length === 0) {
      console.log("  no collections or roles found under ansible_collections/ or roles/");
    }
    for (const req of inv.requirements) {
      console.log(
        `  requirement ${req.kind} ${req.name || req.src} ` +
          `version=${req.version || "(none)"} pin=${req.pin}`,
      );
    }
    for (const problem of inv.requirementProblems) {
      console.log(`  [REVIEW] requirements: ${problem}`);
    }
    return 0;
  }

  if (command === "lock") {
    const root = need(flags, "root", command);
    const out = need(flags, "out", command);
    const { lock, inventory: inv } = writeLock(root, out, flags.bools.has("force"));
    const broken = inv.collections.filter((c) => c.chain !== "ok");
    console.log(
      `galaxyproof lock: wrote ${out} ` +
        `(${lock.collections.length} collections, ${lock.roles.length} roles)`,
    );
    console.log(`  exclusions recorded: ${lock.exclusions.join(", ")}`);
    for (const c of broken) {
      console.log(
        `  warning: ${c.name} manifest chain is ${c.chain}; the lock freezes these bytes as-is`,
      );
      printFindings(c.findings);
    }
    console.log("  commit the lock to your repo; check compares against it, not the registry");
    return 0;
  }

  if (command === "check") {
    const result = check({
      root: need(flags, "root", command),
      lockFile: need(flags, "lock", command),
      requirementsFile: flags.values["requirements"],
      since: flags.values["since"],
      until: flags.values["until"],
    });
    if (flags.values["out"]) {
      fs.writeFileSync(flags.values["out"], JSON.stringify(receipt(result), null, 2) + "\n");
    }
    if (flags.bools.has("json")) {
      console.log(JSON.stringify(receipt(result), null, 2));
    } else {
      printCheck(result);
    }
    return result.exitCode;
  }

  if (command === "replay") {
    const steps = runReplay((line) => console.log(line));
    return replayOk(steps) ? 0 : 2;
  }

  if (command === "explain") {
    console.log(explain(flags.positional[0]));
    return 0;
  }

  if (command === "mcp") {
    serveMcp();
    return 0;
  }

  console.error(`unknown command "${command}"\n\n${HELP}`);
  return 64;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  console.error(`galaxyproof: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 64;
}
