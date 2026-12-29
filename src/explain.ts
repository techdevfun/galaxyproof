// Plain-language background, with sources and the caveats that keep
// the story honest. Checked 2026-12-29.

export const EXPLAIN_TOPICS = ["incident", "verify", "lock"] as const;
export type ExplainTopic = (typeof EXPLAIN_TOPICS)[number];

const TEXTS: Record<ExplainTopic, string> = {
  incident: `What happened to Ansible Galaxy (checked 2026-12-29)

Ansible Galaxy went offline on 2026-12-26. On 2026-12-28 the Ansible
Community confirmed a security incident, said credentials were rotated
and sessions invalidated, and said forensic work was still ongoing with
no ETA for restoration.

Lava Security, writing on 2026-12-28, said the intrusion began on
2026-12-07 through a zero-day and advised reviewing everything
downloaded from that date. Treat the start date and the zero-day
detail as Lava's claims: the community notice confirms the incident,
not those specifics.

No collection or role has been named as tampered, and none has been
ruled out either. Nobody has published a list, so no tool can tell you
whether a specific download was altered. What you can do is prove
whether the bytes on your disk still match a copy you reviewed, and
triage what landed inside the exposure window.

Sources: Ansible Community incident notice (2026-12-28); Lava Security
write-up (2026-12-28); Galaxy status reporting from 2026-12-26 onward.
`,
  verify: `Why the built-in checks do not settle this (checked 2026-12-29)

Install-time hashing: ansible-galaxy checks the downloaded tarball
against a SHA-256 advertised by the same Galaxy API that served it.
That catches corruption and storage-only tampering. A compromised
registry that can also edit metadata can advertise the hash of a
swapped archive, and the install succeeds.

Online verify: "ansible-galaxy collection verify" compares your
installed copy against what the registry serves now. While the
registry is the suspect, or simply offline, that answer is backwards
or unavailable.

Offline verify: "verify --offline" checks files against the
MANIFEST.json and FILES.json chain inside the archive itself. A
swapped archive carries a regenerated, self-consistent chain, so it
passes. Roles have no verify subcommand at all.

requirements.yml has no field for your own hash, Galaxy has no
lockfile, and the installed .info/GALAXY.yml records the server and
download URL but not the artifact hash. After the fact there is
nothing local to compare against. That missing anchor is what
galaxyproof adds: a lockfile you hold, in your repo.

Sources: ansible-core behavior as read in the Corgea analysis
(2026-12-28) and a fake-registry experiment against ansible-core
2.22.1 (2026-12-29); Stewardship Lab package-manager survey.
`,
  lock: `What a galaxyproof lock is, and what it is not (checked 2026-12-29)

The lock records, per collection, the version, the SHA-256 of
MANIFEST.json and FILES.json, a deterministic tree hash, and a
per-file hash map; per role, the tree hash and per-file map.
__pycache__ and *.pyc are excluded and the exclusion is recorded in
the lock, because bytecode churn after first use is not tampering.

Commit the lock to your repo. Check then answers one question
offline: are the installed bytes still exactly the locked bytes?
A same-version swap, even with a self-consistent manifest chain,
shows up as a manifest mismatch and named file differences.

Honest limits: a lock made after a compromise only freezes the bytes
you have; it cannot prove they were clean. Make it at review time,
from a copy you trust. Exposure-window triage uses file mtimes,
which clock changes, restores and image rebuilds can fool; it
prioritizes review and clears nothing. galaxyproof does not verify
publisher identity or GPG signatures and never contacts Galaxy.
`,
};

export function explain(topic?: string): string {
  if (!topic) {
    return (
      "Topics: incident | verify | lock\n\n" +
      EXPLAIN_TOPICS.map((t) => TEXTS[t]).join("\n")
    );
  }
  const key = topic.toLowerCase() as ExplainTopic;
  if (!(key in TEXTS)) {
    throw new Error(`unknown explain topic "${topic}"; use incident, verify or lock`);
  }
  return TEXTS[key];
}
