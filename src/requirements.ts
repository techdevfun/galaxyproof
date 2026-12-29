// A deliberately small YAML-subset reader for Ansible requirements files.
//
// It understands the shape operators actually commit: top-level
// `collections:` and `roles:` lists of flat key/value maps, quoted or
// bare scalars, comments, the `---` document marker, and nested lists
// such as `signatures:` (read past safely, never interpreted). A legacy
// top-level list is treated as roles. Anything outside that subset is
// reported through `problems` instead of being silently dropped.

export interface Requirement {
  kind: "collection" | "role";
  /** Collection name (namespace.name) or role name when known. */
  name: string;
  src: string;
  version: string;
  source: string;
  type: string;
  scm: string;
  pin: PinQuality;
}

export type PinQuality =
  | "exact"
  | "floating"
  | "range"
  | "git-commit"
  | "git-branch"
  | "missing";

export interface ParsedRequirements {
  requirements: Requirement[];
  problems: string[];
}

const FULL_COMMIT = /^[0-9a-fA-F]{40}$/;

function stripComment(raw: string): string {
  let quote = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i] as string;
    if (quote) {
      if (ch === quote) quote = "";
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#" && (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t")) {
      return raw.slice(0, i).replace(/\s+$/, "");
    }
  }
  return raw.replace(/\s+$/, "");
}

function unquote(value: string): string {
  const v = value.trim();
  if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
    try {
      return JSON.parse(v) as string;
    } catch {
      return v.slice(1, -1);
    }
  }
  if (v.length >= 2 && v.startsWith("'") && v.endsWith("'")) {
    return v.slice(1, -1).replace(/''/g, "'");
  }
  return v;
}

/** Classify how firmly a requirement pins the bytes it will fetch. */
export function pinQuality(req: {
  version: string;
  src: string;
  type: string;
  scm: string;
}): PinQuality {
  const version = req.version.trim();
  const fragment = req.src.includes("#") ? (req.src.split("#").pop() as string) : "";
  const looksGit =
    req.type.toLowerCase() === "git" ||
    req.scm.toLowerCase() === "git" ||
    /\.git($|#)/.test(req.src) ||
    req.src.startsWith("git+") ||
    req.src.startsWith("git@");
  if (looksGit) {
    if (FULL_COMMIT.test(version) || FULL_COMMIT.test(fragment)) return "git-commit";
    return "git-branch";
  }
  if (!version) return "missing";
  if (version === "*" || version.toLowerCase() === "latest") return "floating";
  if (/[<>=!~^]/.test(version) || version.includes(",") || version.includes("||")) {
    return "range";
  }
  if (/[*xX]/.test(version)) return "floating";
  if (/^v?\d+(\.\d+){0,3}([-+][0-9A-Za-z.-]+)?$/.test(version)) return "exact";
  return "floating";
}

function roleNameFromSrc(src: string): string {
  const clean = src.split("#")[0] as string;
  const tail = clean.replace(/\/+$/, "").split("/").pop() ?? "";
  return tail.replace(/\.git$/, "");
}

function toRequirement(
  kind: "collection" | "role",
  fields: Record<string, string>,
): Requirement {
  const src = fields["src"] ?? "";
  let name = fields["name"] ?? "";
  if (!name && kind === "role") name = roleNameFromSrc(src);
  if (!name && kind === "collection") name = src;
  const base = {
    kind,
    name,
    src,
    version: fields["version"] ?? "",
    source: fields["source"] ?? "",
    type: fields["type"] ?? "",
    scm: fields["scm"] ?? "",
  };
  return { ...base, pin: pinQuality(base) };
}

export function parseRequirements(text: string): ParsedRequirements {
  const requirements: Requirement[] = [];
  const problems: string[] = [];
  let section: "collection" | "role" | null = null;
  let current: Record<string, string> | null = null;
  let currentKind: "collection" | "role" = "role";
  let itemIndent = -1;
  // When a nested block (signatures, dependencies, ...) opens, every
  // line indented deeper than its key belongs to it and is skipped.
  let nestedKeyIndent = -1;

  const flush = () => {
    if (current && Object.keys(current).length > 0) {
      requirements.push(toRequirement(currentKind, current));
    }
    current = null;
  };

  const lines = text.split(/\r?\n/);
  for (let n = 0; n < lines.length; n++) {
    const rawLine = lines[n] as string;
    if (rawLine.includes("\t")) {
      problems.push(`line ${n + 1}: tab indentation is outside the supported YAML subset`);
      continue;
    }
    const stripped = stripComment(rawLine);
    if (!stripped.trim() || stripped.trim() === "---" || stripped.trim() === "...") continue;
    const indent = stripped.length - stripped.trimStart().length;
    const content = stripped.trim();

    if (nestedKeyIndent >= 0) {
      if (indent > nestedKeyIndent) continue;
      nestedKeyIndent = -1;
    }

    if (indent === 0 && !content.startsWith("-")) {
      const top = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(content);
      if (top) {
        flush();
        const key = (top[1] as string).toLowerCase();
        if (key === "collections") section = "collection";
        else if (key === "roles") section = "role";
        else {
          section = null;
          if (!(top[2] as string)) nestedKeyIndent = 0;
        }
        continue;
      }
      problems.push(`line ${n + 1}: cannot parse "${content}"`);
      continue;
    }

    const itemMatch = /^-\s+(.*)$/.exec(content) ?? (content === "-" ? ["-", ""] : null);
    if (itemMatch && (current === null || indent <= itemIndent)) {
      flush();
      current = {};
      currentKind = section ?? "role";
      itemIndent = indent;
      const rest = (itemMatch[1] as string).trim();
      if (!rest) continue;
      if (rest.startsWith("{") && rest.endsWith("}")) {
        for (const pair of rest.slice(1, -1).split(",")) {
          const kv = /^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(pair);
          if (kv) current[kv[1] as string] = unquote(kv[2] as string);
        }
        continue;
      }
      // Fall through: "- name: acme.web" carries its first key inline.
      const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(rest);
      if (kv) {
        const value = unquote(kv[2] as string);
        if (value) current[kv[1] as string] = value;
        else nestedKeyIndent = indent + 2;
      } else {
        // "- acme.web" shorthand.
        if (currentKind === "collection") current["name"] = unquote(rest);
        else current["src"] = unquote(rest);
      }
      continue;
    }

    const kv = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(content);
    if (kv && current !== null) {
      const value = unquote(kv[2] as string);
      if (value) current[kv[1] as string] = value;
      else nestedKeyIndent = indent;
      continue;
    }
    problems.push(`line ${n + 1}: cannot parse "${content}"`);
  }
  flush();
  return { requirements, problems };
}
