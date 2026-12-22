---
name: future-reader-audit
description: >-
  Audit a PR's added free-form text (comments, doc/reference prose, human-facing
  strings like YAML descriptions, CLI help, error/log messages) and its PR
  description for framing that won't make sense to a future reader of the merged
  file: tracker refs, "Phase N"/transition narration, forward speculation,
  comparisons to designs not taken (incl. contrastive/"selling" tone with no
  marker), local paths, verbose blocks, and references the same PR made stale
  (renamed/deleted files, changed behavior). Auto-applies deterministic strips in
  comments; surfaces the rest. Run before pushing PR work or finalizing the description.
---

# Future-Reader Audit

Comments, docs, and human-facing strings touched in a PR outlive the diff — write them
for the future reader of the merged file, not the reviewer holding the diff. Reviewer
framing belongs in the PR conversation and commit message, never in permanent text.
It's an authoring-time habit as much as a pre-push audit; this catches what slips through.

## Scope

Added lines (`+`, not `+++`) from `git diff <base>..HEAD` (base = `--base <ref>`, else
`git merge-base HEAD origin/main`) in `*.rs *.md *.toml *.yaml *.sh *.ts *.tsx *.py`.
Flags `--code-only` / `--pr-only` skip a part. The unit is **free-form human-facing
prose wherever it lives** — comments/doc-comments, `.md` bodies, and human-facing
string/scalar values. **Skip** machine text (keys, paths, formats, regexes, identifiers,
tokens, fixtures), TODO/FIXME, and commit messages. (`.md` is skipped by the lexical
pass but read by the tone and staleness passes.)

## Flag — three passes

**1 · Lexical** (drives auto-APPLY): tracker refs (`#\d{3,5}`,
`(INFRA|CORE|GVM|GVNV|GENDB|BFT|DOT|GAG|GF|NET)-\d+`, CodeRabbit `#N` counters) · local
paths (`.claude-reports`, `/Users/`, `~/…`) · backward framing (`Phase \d`, `previously`,
`used to`, `no longer`, `transitional`, `dual-write`) · forward speculation (`end-state`,
`once … migrates`, `eventually retire`, `will be removed`; **not** `#[deprecated]`) ·
verbose block (>4 lines on straightforward code). Skip matches inside `cfg!`, format
strings, or identifiers.

**2 · Tone** (judgment → always SURFACE): read every line and ask — *could a reader of
the merged file, with no diff/PR/memory of the old code, understand this, or does it lean
on an absent alternative?* Flag even with no marker: negation of an unseen alternative
("no throwaway workflow, no patching CI"), lateral contrast ("unlike X", "instead of
hand-rolling Y"), selling register ("loops the suite for you", "for free"). *Not a hit:*
negation that resolves to something **in the tree** — a current invariant with its reason
("step-scoped, not job-level, so the JWT isn't exposed") or the current owner ("not this
script — the workflow"). Test: in-tree = keep; unseen alternative = flag.

**3 · Staleness** (vs the diff): for files this PR renamed/deleted
(`git diff --name-status <base>..HEAD | grep -E '^[RD]'`, then `rg` the tree for the old
name) still named in prose → rename: APPLY the swap; delete: SURFACE. Comments describing
behavior the diff changed ("invoked from the EXIT trap" after it moved) → SURFACE.

## Dispose

**APPLY** — deterministic, **comments only**: strip a trailing/parenthetical "See TICKET",
a whole `// TICKET: <PR-state>` line, an inline `TICKET:` prefix; reword an opaque "the
TICKET bug"; swap a renamed path. Edit directly (no per-edit ask); edits land
**uncommitted** — report them and let the **user** review and commit. Never commit
autonomously.

**SURFACE** — everything needing judgment: all tone hits, deleted-file refs, verbose
blocks, and **anything inside a string/scalar** (editing a string can change output or
break a test). Report `file:line` + snippet + suggested rewrite; never auto-edit.

Rewrite drops the contrast, states what the code does:
❌ "`main.yml` loops the suite for you — no throwaway workflow, no patching CI." →
✅ "Set `tests-iterations=N` to run the suites N times off one prebuilt archive."

After APPLY edits, `cargo fmt --all` (from the workspace root) if any `.rs` changed.

## PR description

Same future-reader test, **but the tone/selling rule does not apply** — a PR body may pitch.
Flag tracker/comment numbers, local paths, and blob URLs to gitignored files; refresh stale
narrative. **Keep** shared refs: Linear/Notion/Drive URLs, `/pull/N` & `/issues/N`, bare
ticket IDs, commit SHAs. Show the before/after and **ask before `gh pr edit`** — the body
is public.
