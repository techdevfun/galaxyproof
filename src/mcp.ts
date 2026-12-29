// Stdio MCP server: inventory, check and explain are read-only; lock
// writes only when the caller passes an explicit output path.

import * as readline from "node:readline";
import { check, inventory, receipt, VERSION, writeLock } from "./core.js";
import { explain } from "./explain.js";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: "inventory",
    description:
      "Scan an installed Ansible tree (collections and roles) and report identity, version, manifest-chain status, tree hash and requirement pin quality. Offline, read-only.",
    inputSchema: {
      type: "object",
      properties: {
        root: { type: "string", description: "Tree root containing ansible_collections/ and/or roles/" },
        requirements: { type: "string", description: "Optional requirements.yml path" },
      },
      required: ["root"],
    },
  },
  {
    name: "check",
    description:
      "Check an installed Ansible tree against a galaxyproof lock. Returns PASS, REVIEW or DENY with named findings and a receipt. Offline, read-only.",
    inputSchema: {
      type: "object",
      properties: {
        root: { type: "string" },
        lock: { type: "string", description: "galaxyproof.lock.json path" },
        requirements: { type: "string" },
        since: { type: "string", description: "Exposure window start date, mtime triage only" },
        until: { type: "string", description: "Exposure window end date, mtime triage only" },
      },
      required: ["root", "lock"],
    },
  },
  {
    name: "explain",
    description:
      "Background with sources and caveats: the Galaxy incident, why built-in verify does not settle it, or what a lock proves.",
    inputSchema: {
      type: "object",
      properties: {
        topic: { type: "string", enum: ["incident", "verify", "lock"] },
      },
    },
  },
  {
    name: "lock",
    description:
      "Write a galaxyproof lock for an installed tree. Requires an explicit out path; refuses to overwrite without force.",
    inputSchema: {
      type: "object",
      properties: {
        root: { type: "string" },
        out: { type: "string", description: "Explicit lock output path (required)" },
        force: { type: "boolean" },
      },
      required: ["root", "out"],
    },
  },
];

function str(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  return typeof value === "string" && value ? value : undefined;
}

export function callTool(name: string, args: Record<string, unknown>): unknown {
  if (name === "inventory") {
    const root = str(args, "root");
    if (!root) throw new Error("inventory requires a root argument");
    const inv = inventory(root, str(args, "requirements"));
    return {
      root: inv.root,
      collections: inv.collections.map((c) => ({
        name: c.name,
        version: c.version,
        chain: c.chain,
        tree_hash: c.treeHash,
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
    };
  }
  if (name === "check") {
    const root = str(args, "root");
    const lock = str(args, "lock");
    if (!root || !lock) throw new Error("check requires root and lock arguments");
    return receipt(
      check({
        root,
        lockFile: lock,
        requirementsFile: str(args, "requirements"),
        since: str(args, "since"),
        until: str(args, "until"),
      }),
    );
  }
  if (name === "explain") {
    return { text: explain(str(args, "topic")) };
  }
  if (name === "lock") {
    const root = str(args, "root");
    const out = str(args, "out");
    if (!root) throw new Error("lock requires a root argument");
    if (!out) {
      throw new Error("lock requires an explicit out path; refusing to guess where to write");
    }
    const { lock } = writeLock(root, out, args["force"] === true);
    return { written: out, collections: lock.collections.length, roles: lock.roles.length };
  }
  throw new Error(`unknown tool "${name}"`);
}

export function handleRequest(req: JsonRpcRequest): Record<string, unknown> | null {
  const id = req.id ?? null;
  const reply = (result: unknown) => ({ jsonrpc: "2.0", id, result });
  const fail = (code: number, message: string) => ({
    jsonrpc: "2.0",
    id,
    error: { code, message },
  });
  switch (req.method) {
    case "initialize": {
      const params = (req.params ?? {}) as Record<string, unknown>;
      return reply({
        protocolVersion:
          typeof params["protocolVersion"] === "string"
            ? params["protocolVersion"]
            : "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "galaxyproof", version: VERSION },
      });
    }
    case "notifications/initialized":
    case "notifications/cancelled":
      return null;
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOLS });
    case "tools/call": {
      const params = (req.params ?? {}) as Record<string, unknown>;
      const name = typeof params["name"] === "string" ? params["name"] : "";
      const args = (params["arguments"] ?? {}) as Record<string, unknown>;
      try {
        const result = callTool(name, args);
        return reply({
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          isError: false,
        });
      } catch (err) {
        return reply({
          content: [
            { type: "text", text: err instanceof Error ? err.message : String(err) },
          ],
          isError: true,
        });
      }
    }
    default:
      return fail(-32601, `method not found: ${req.method ?? "(none)"}`);
  }
}

export function serveMcp(): void {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "parse error" },
        }) + "\n",
      );
      return;
    }
    const response = handleRequest(req);
    if (response) process.stdout.write(JSON.stringify(response) + "\n");
  });
}
