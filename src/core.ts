// galaxyproof core: scan an installed Ansible tree, lock it by content,
// and check it later without trusting the registry that served it.
//
// Everything here is offline and read-only with respect to the tree
// being checked. Collection and role code is hashed, never executed.

import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { parseRequirements, type Requirement } from "./requirements.js";

export const VERSION = "0.1.0";
export const EXCLUSIONS = ["__pycache__", "*.pyc"] as const;

export type Severity = "deny" | "review";
export type Verdict = "PASS" | "REVIEW" | "DENY";

export interface Finding {
  severity: Severity;
  item: string;
  code: string;
  message: string;
  path?: string;
}

export interface CollectionScan {
  kind: "collection";
  name: string;
  version: string;
  dir: string;
  manifestSha256: string;
  filesSha256: string;
  treeHash: string;
  files: Record<string, string>;
  fileCount: number;
  chain: "ok" | "broken" | "missing";
  installInfoMtime: string | null;
  manifestMtime: string | null;
  findings: Finding[];
}

export interface RoleScan {
  kind: "role";
  name: string;
  dir: string;
  treeHash: string;
  files: Record<string, string>;
  fileCount: number;
  mtime: string | null;
  findings: Finding[];
}

export interface Inventory {
  root: string;
  collections: CollectionScan[];
  roles: RoleScan[];
  requirements: Requirement[];
  requirementProblems: string[];
}

export interface LockFile {
  format: 1;
  tool: "galaxyproof";
  version: string;
  exclusions: string[];
  collections: Array<{
    name: string;
    version: string;
    manifest_sha256: string;
    files_sha256: string;
    tree_hash: string;
    file_count: number;
    files: Record<string, string>;
  }>;
  roles: Array<{
    name: string;
    tree_hash: string;
    file_count: number;
    files: Record<string, string>;
  }>;
}

export interface CheckResult {
  verdict: Verdict;
  exitCode: 0 | 1 | 2;
  lockSha256: string;
  findings: Finding[];
  items: Array<{
    kind: string;
    name: string;
    version?: string;
    verdict: Verdict;
    findings: Finding[];
  }>;
  counts: { collections: number; roles: number; findings: number; deny: number; review: number };
}

export function sha256(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function isExcluded(rel: string): boolean {
  const parts = rel.split("/");
  return parts.includes("__pycache__") || rel.endsWith(".pyc");
}

interface WalkResult {
  files: Record<string, string>;
  findings: Finding[];
}

/**
 * Hash every regular file under dir. Symlinks are never followed: the
 * link target text is hashed instead, and a link resolving outside the
 * item root is a DENY finding.
 */
export function walkTree(dir: string, item: string): WalkResult {
  const files: Record<string, string> = {};
  const findings: Finding[] = [];
  const rootReal = fs.realpathSync(dir);
  const stack: string[] = [dir];
  while (stack.length > 0) {
    const current = stack.pop() as string;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      findings.push({
        severity: "deny",
        item,
        code: "unreadable-dir",
        message: `cannot read directory ${path.relative(dir, current) || "."}`,
      });
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      const rel = path.relative(dir, full).split(path.sep).join("/");
      if (isExcluded(rel)) continue;
      if (entry.isSymbolicLink()) {
        const target = fs.readlinkSync(full);
        const resolved = path.resolve(path.dirname(full), target);
        const escapes = resolved !== rootReal && !resolved.startsWith(rootReal + path.sep);
        files[rel] = sha256(`symlink:${target}`);
        findings.push({
          severity: escapes ? "deny" : "review",
          item,
          code: escapes ? "symlink-escape" : "symlink",
          message: escapes
            ? `symlink ${rel} points outside the item root and was not followed`
            : `symlink ${rel} was not followed; its target text was hashed`,
          path: rel,
        });
      } else if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        files[rel] = sha256(fs.readFileSync(full));
      }
    }
  }
  const sorted: Record<string, string> = {};
  for (const key of Object.keys(files).sort()) sorted[key] = files[key] as string;
  return { files: sorted, findings };
}

/** Deterministic hash over sorted relative paths and per-file hashes. */
export function treeHash(files: Record<string, string>): string {
  const hash = createHash("sha256");
  for (const rel of Object.keys(files).sort()) {
    hash.update(`${rel}\0${files[rel]}\n`);
  }
  return hash.digest("hex");
}

function mtimeIso(file: string): string | null {
  try {
    return fs.statSync(file).mtime.toISOString();
  } catch {
    return null;
  }
}

interface ManifestShape {
  collection_info?: { namespace?: string; name?: string; version?: string };
  file_manifest_file?: { name?: string; chksum_sha256?: string };
}

interface FilesShape {
  files?: Array<{ name?: string; ftype?: string; chksum_sha256?: string }>;
}

function scanCollection(
  dir: string,
  namespace: string,
  name: string,
  collectionsRoot: string,
): CollectionScan {
  const item = `${namespace}.${name}`;
  const findings: Finding[] = [];
  const manifestPath = path.join(dir, "MANIFEST.json");
  const filesPath = path.join(dir, "FILES.json");
  let version = "";
  let manifestSha256 = "";
  let filesSha256 = "";
  let chain: CollectionScan["chain"] = "ok";

  const { files, findings: walkFindings } = walkTree(dir, item);
  findings.push(...walkFindings);

  let manifest: ManifestShape | null = null;
  if (!fs.existsSync(manifestPath)) {
    chain = "missing";
    findings.push({
      severity: "deny",
      item,
      code: "manifest-missing",
      message: "MANIFEST.json is missing, so the manifest chain cannot be verified",
      path: "MANIFEST.json",
    });
  } else {
    const bytes = fs.readFileSync(manifestPath);
    manifestSha256 = sha256(bytes);
    try {
      manifest = JSON.parse(bytes.toString("utf8")) as ManifestShape;
      version = manifest.collection_info?.version ?? "";
      const declaredNs = manifest.collection_info?.namespace;
      const declaredName = manifest.collection_info?.name;
      if (declaredNs && declaredName && `${declaredNs}.${declaredName}` !== item) {
        findings.push({
          severity: "deny",
          item,
          code: "manifest-identity",
          message: `MANIFEST.json declares ${declaredNs}.${declaredName} but is installed as ${item}`,
        });
        chain = "broken";
      }
    } catch {
      chain = "broken";
      findings.push({
        severity: "deny",
        item,
        code: "manifest-unparseable",
        message: "MANIFEST.json is not valid JSON",
        path: "MANIFEST.json",
      });
    }
  }

  let listed: FilesShape["files"] | null = null;
  if (!fs.existsSync(filesPath)) {
    chain = chain === "ok" ? "missing" : chain;
    findings.push({
      severity: "deny",
      item,
      code: "files-manifest-missing",
      message: "FILES.json is missing, so the manifest chain cannot be verified",
      path: "FILES.json",
    });
  } else {
    const bytes = fs.readFileSync(filesPath);
    filesSha256 = sha256(bytes);
    try {
      listed = (JSON.parse(bytes.toString("utf8")) as FilesShape).files ?? null;
      if (!listed) throw new Error("no files array");
    } catch {
      chain = "broken";
      findings.push({
        severity: "deny",
        item,
        code: "files-manifest-unparseable",
        message: "FILES.json is not valid JSON with a files array",
        path: "FILES.json",
      });
    }
  }

  if (manifest && filesSha256) {
    const declared = manifest.file_manifest_file?.chksum_sha256 ?? "";
    if (!declared || declared.toLowerCase() !== filesSha256) {
      chain = "broken";
      findings.push({
        severity: "deny",
        item,
        code: "chain-break",
        message:
          "sha256(FILES.json) does not match the file_manifest_file checksum in MANIFEST.json",
        path: "FILES.json",
      });
    }
  }

  if (listed) {
    const listedNames = new Set<string>();
    for (const entry of listed) {
      const entryName = entry.name ?? "";
      if (!entryName || entryName === ".") continue;
      const normalized = entryName.split("\\").join("/");
      if (
        path.posix.isAbsolute(normalized) ||
        normalized.split("/").includes("..")
      ) {
        chain = "broken";
        findings.push({
          severity: "deny",
          item,
          code: "path-traversal",
          message: `FILES.json entry "${entryName}" escapes the collection root; reported, never followed`,
          path: entryName,
        });
        continue;
      }
      if (entry.ftype && entry.ftype !== "file") continue;
      if (isExcluded(normalized)) continue;
      listedNames.add(normalized);
      const onDisk = files[normalized];
      if (onDisk === undefined) {
        chain = "broken";
        findings.push({
          severity: "deny",
          item,
          code: "listed-file-missing",
          message: `file listed in FILES.json is missing on disk: ${normalized}`,
          path: normalized,
        });
      } else if (entry.chksum_sha256 && entry.chksum_sha256.toLowerCase() !== onDisk) {
        chain = "broken";
        findings.push({
          severity: "deny",
          item,
          code: "listed-file-modified",
          message: `file content does not match its FILES.json checksum: ${normalized}`,
          path: normalized,
        });
      }
    }
    for (const rel of Object.keys(files)) {
      if (rel === "MANIFEST.json" || rel === "FILES.json") continue;
      if (!listedNames.has(rel)) {
        findings.push({
          severity: "review",
          item,
          code: "unlisted-file",
          message: `file on disk is not listed in FILES.json: ${rel}`,
          path: rel,
        });
      }
    }
  }

  // Install metadata sits beside the namespace directory as
  // <namespace>.<name>-<version>.info/GALAXY.yml. Its mtime is the best
  // local hint of when the bytes landed; it is triage, not proof.
  let installInfoMtime: string | null = null;
  try {
    for (const entry of fs.readdirSync(collectionsRoot)) {
      if (entry.startsWith(`${item}-`) && entry.endsWith(".info")) {
        installInfoMtime = mtimeIso(path.join(collectionsRoot, entry, "GALAXY.yml"));
        if (installInfoMtime) break;
      }
    }
  } catch {
    // No collections root to read; the scan findings already cover it.
  }

  return {
    kind: "collection",
    name: item,
    version,
    dir,
    manifestSha256,
    filesSha256,
    treeHash: treeHash(files),
    files,
    fileCount: Object.keys(files).length,
    chain,
    installInfoMtime,
    manifestMtime: mtimeIso(manifestPath),
    findings,
  };
}

function scanRole(dir: string, name: string): RoleScan {
  const { files, findings } = walkTree(dir, name);
  let newest: string | null = null;
  for (const rel of Object.keys(files)) {
    const t = mtimeIso(path.join(dir, rel));
    if (t && (!newest || t > newest)) newest = t;
  }
  return {
    kind: "role",
    name,
    dir,
    treeHash: treeHash(files),
    files,
    fileCount: Object.keys(files).length,
    mtime: newest,
    findings,
  };
}

export function inventory(root: string, requirementsFile?: string): Inventory {
  const collections: CollectionScan[] = [];
  const roles: RoleScan[] = [];
  const collectionsRoot = path.join(root, "ansible_collections");
  if (fs.existsSync(collectionsRoot)) {
    for (const ns of fs.readdirSync(collectionsRoot, { withFileTypes: true })) {
      if (!ns.isDirectory() || ns.name.endsWith(".info")) continue;
      const nsDir = path.join(collectionsRoot, ns.name);
      for (const col of fs.readdirSync(nsDir, { withFileTypes: true })) {
        if (!col.isDirectory()) continue;
        collections.push(
          scanCollection(path.join(nsDir, col.name), ns.name, col.name, collectionsRoot),
        );
      }
    }
  }
  const rolesRoot = path.join(root, "roles");
  if (fs.existsSync(rolesRoot)) {
    for (const role of fs.readdirSync(rolesRoot, { withFileTypes: true })) {
      if (!role.isDirectory()) continue;
      roles.push(scanRole(path.join(rolesRoot, role.name), role.name));
    }
  }
  collections.sort((a, b) => a.name.localeCompare(b.name));
  roles.sort((a, b) => a.name.localeCompare(b.name));

  let requirements: Requirement[] = [];
  let requirementProblems: string[] = [];
  if (requirementsFile) {
    const parsed = parseRequirements(fs.readFileSync(requirementsFile, "utf8"));
    requirements = parsed.requirements;
    requirementProblems = parsed.problems;
  }
  return { root, collections, roles, requirements, requirementProblems };
}

export function buildLock(inv: Inventory): LockFile {
  return {
    format: 1,
    tool: "galaxyproof",
    version: VERSION,
    exclusions: [...EXCLUSIONS],
    collections: inv.collections.map((c) => ({
      name: c.name,
      version: c.version,
      manifest_sha256: c.manifestSha256,
      files_sha256: c.filesSha256,
      tree_hash: c.treeHash,
      file_count: c.fileCount,
      files: c.files,
    })),
    roles: inv.roles.map((r) => ({
      name: r.name,
      tree_hash: r.treeHash,
      file_count: r.fileCount,
      files: r.files,
    })),
  };
}

export function serializeLock(lock: LockFile): string {
  return JSON.stringify(lock, null, 2) + "\n";
}

export function writeLock(
  root: string,
  out: string,
  force: boolean,
): { lock: LockFile; inventory: Inventory } {
  if (fs.existsSync(out) && !force) {
    throw new Error(
      `refusing to overwrite existing lock ${out} without --force; ` +
        "re-locking after an incident would bless whatever bytes are on disk now",
    );
  }
  const inv = inventory(root);
  const lock = buildLock(inv);
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  fs.writeFileSync(out, serializeLock(lock));
  return { lock, inventory: inv };
}

function diffFiles(
  item: string,
  locked: Record<string, string>,
  current: Record<string, string>,
  alreadyNamed: ReadonlySet<string> = new Set(),
): Finding[] {
  const findings: Finding[] = [];
  for (const rel of Object.keys(current).sort()) {
    if (alreadyNamed.has(rel)) continue;
    if (!(rel in locked)) {
      findings.push({
        severity: "deny",
        item,
        code: "file-added",
        message: `file present now but not in the lock: ${rel}`,
        path: rel,
      });
    } else if (locked[rel] !== current[rel]) {
      findings.push({
        severity: "deny",
        item,
        code: "file-modified",
        message: `file content differs from the lock: ${rel}`,
        path: rel,
      });
    }
  }
  for (const rel of Object.keys(locked).sort()) {
    if (alreadyNamed.has(rel)) continue;
    if (!(rel in current)) {
      findings.push({
        severity: "deny",
        item,
        code: "file-removed",
        message: `file in the lock is missing now: ${rel}`,
        path: rel,
      });
    }
  }
  return findings;
}

export interface CheckOptions {
  root: string;
  lockFile: string;
  requirementsFile?: string;
  since?: string;
  until?: string;
}

export function check(options: CheckOptions): CheckResult {
  const lockBytes = fs.readFileSync(options.lockFile);
  const lock = JSON.parse(lockBytes.toString("utf8")) as LockFile;
  if (lock.tool !== "galaxyproof" || lock.format !== 1) {
    throw new Error(`${options.lockFile} is not a galaxyproof lock file (format 1)`);
  }
  const inv = inventory(options.root, options.requirementsFile);
  const findings: Finding[] = [];
  const sinceMs = options.since ? Date.parse(options.since) : NaN;
  const untilMs = options.until ? Date.parse(options.until) : NaN;
  if (options.since && Number.isNaN(sinceMs)) throw new Error(`invalid --since date: ${options.since}`);
  if (options.until && Number.isNaN(untilMs)) throw new Error(`invalid --until date: ${options.until}`);

  const inWindow = (iso: string | null): boolean => {
    if (!iso || (Number.isNaN(sinceMs) && Number.isNaN(untilMs))) return false;
    const t = Date.parse(iso);
    if (!Number.isNaN(sinceMs) && t < sinceMs) return false;
    if (!Number.isNaN(untilMs) && t > untilMs) return false;
    return true;
  };
  const windowNote = (item: string, when: string): Finding => ({
    severity: "review",
    item,
    code: "exposure-window",
    message:
      `installed ${when}, inside the exposure window, and not covered by the lock ` +
      "(mtime triage only, not proof of tampering or of safety)",
  });

  const lockedCollections = new Map(lock.collections.map((c) => [c.name, c]));
  const lockedRoles = new Map(lock.roles.map((r) => [r.name, r]));

  for (const col of inv.collections) {
    findings.push(...col.findings);
    const locked = lockedCollections.get(col.name);
    if (!locked) {
      findings.push({
        severity: "review",
        item: col.name,
        code: "not-in-lock",
        message: `collection ${col.name} ${col.version || "(unknown version)"} is installed but not covered by the lock`,
      });
      const when = col.installInfoMtime ?? col.manifestMtime;
      if (when && inWindow(when)) findings.push(windowNote(col.name, when));
      continue;
    }
    if (locked.version !== col.version) {
      findings.push({
        severity: "deny",
        item: col.name,
        code: "version-mismatch",
        message: `locked version ${locked.version || "(unknown)"} but installed version is ${col.version || "(unknown)"}`,
      });
    }
    if (locked.manifest_sha256 !== col.manifestSha256) {
      findings.push({
        severity: "deny",
        item: col.name,
        code: "manifest-mismatch",
        message: "MANIFEST.json bytes differ from the lock (same-version swap shape)",
        path: "MANIFEST.json",
      });
    }
    if (locked.files_sha256 !== col.filesSha256) {
      findings.push({
        severity: "deny",
        item: col.name,
        code: "files-manifest-mismatch",
        message: "FILES.json bytes differ from the lock",
        path: "FILES.json",
      });
    }
    if (locked.tree_hash !== col.treeHash) {
      // MANIFEST.json and FILES.json already have their own findings.
      findings.push(
        ...diffFiles(col.name, locked.files, col.files, new Set(["MANIFEST.json", "FILES.json"])),
      );
    }
  }
  for (const locked of lock.collections) {
    if (!inv.collections.some((c) => c.name === locked.name)) {
      findings.push({
        severity: "review",
        item: locked.name,
        code: "locked-missing",
        message: `collection ${locked.name} is in the lock but not installed under the root`,
      });
    }
  }

  for (const role of inv.roles) {
    findings.push(...role.findings);
    const locked = lockedRoles.get(role.name);
    if (!locked) {
      findings.push({
        severity: "review",
        item: role.name,
        code: "not-in-lock",
        message: `role ${role.name} is installed but not covered by the lock`,
      });
      if (role.mtime && inWindow(role.mtime)) findings.push(windowNote(role.name, role.mtime));
      continue;
    }
    if (locked.tree_hash !== role.treeHash) {
      findings.push(...diffFiles(role.name, locked.files, role.files));
    }
  }
  for (const locked of lock.roles) {
    if (!inv.roles.some((r) => r.name === locked.name)) {
      findings.push({
        severity: "review",
        item: locked.name,
        code: "locked-missing",
        message: `role ${locked.name} is in the lock but not installed under the root`,
      });
    }
  }

  for (const problem of inv.requirementProblems) {
    findings.push({
      severity: "review",
      item: "requirements",
      code: "requirements-unparseable",
      message: problem,
    });
  }
  for (const req of inv.requirements) {
    const label = req.name || req.src || "(unnamed)";
    if (req.pin === "floating" || req.pin === "range" || req.pin === "missing") {
      findings.push({
        severity: "review",
        item: label,
        code: "floating-pin",
        message:
          req.pin === "missing"
            ? `requirement ${label} has no version; the next install can fetch different bytes`
            : `requirement ${label} uses a ${req.pin} version spec "${req.version}"; pin an exact version`,
      });
      continue;
    }
    if (req.pin === "git-branch") {
      findings.push({
        severity: "review",
        item: label,
        code: "git-unpinned",
        message: `git requirement ${label} is not pinned to a full 40-hex commit`,
      });
      continue;
    }
    const covered =
      req.kind === "collection" ? lockedCollections.has(label) : lockedRoles.has(label);
    if (!covered) {
      findings.push({
        severity: "review",
        item: label,
        code: "requirement-not-locked",
        message: `requirement ${label} is exact-pinned but not covered by the lock`,
      });
    }
  }

  const deny = findings.filter((f) => f.severity === "deny").length;
  const review = findings.length - deny;
  const verdict: Verdict = deny > 0 ? "DENY" : review > 0 ? "REVIEW" : "PASS";
  const exitCode = (verdict === "DENY" ? 2 : verdict === "REVIEW" ? 1 : 0) as 0 | 1 | 2;

  const itemNames = new Map<string, { kind: string; version?: string }>();
  for (const c of inv.collections) itemNames.set(c.name, { kind: "collection", version: c.version });
  for (const r of inv.roles) itemNames.set(r.name, { kind: "role" });
  for (const f of findings) {
    if (!itemNames.has(f.item)) itemNames.set(f.item, { kind: "requirement" });
  }
  const items = [...itemNames.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([name, meta]) => {
      const own = findings.filter((f) => f.item === name);
      const itemVerdict: Verdict = own.some((f) => f.severity === "deny")
        ? "DENY"
        : own.length > 0
          ? "REVIEW"
          : "PASS";
      return { kind: meta.kind, name, version: meta.version, verdict: itemVerdict, findings: own };
    });

  return {
    verdict,
    exitCode,
    lockSha256: sha256(lockBytes),
    findings,
    items,
    counts: {
      collections: inv.collections.length,
      roles: inv.roles.length,
      findings: findings.length,
      deny,
      review,
    },
  };
}

/** Receipt JSON: evidence an auditor can re-run. No file contents. */
export function receipt(result: CheckResult): Record<string, unknown> {
  return {
    tool: "galaxyproof",
    version: VERSION,
    verdict: result.verdict,
    exit_code: result.exitCode,
    lock_sha256: result.lockSha256,
    counts: result.counts,
    items: result.items,
    findings: result.findings,
  };
}
