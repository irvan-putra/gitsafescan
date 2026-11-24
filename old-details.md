# Old details (archived before refresh)

Archived on 25 November 2026 as part of the repository details refresh. The README below was already compliant, so it was kept unchanged; this file preserves the pre-refresh state for the record.

## About description (before)

Local-only Git repository publication-risk scanner

## Website field (before)

(empty)

## README.md (before)

# gitsafescan v0.1.0

A small, standalone, inspectable script that checks a Git repository's
**current files and full commit history** for things you probably don't want
on a public page: likely credentials, personal data, private network
references, and files that usually shouldn't be tracked.

Version 0.1.0. Built for the "should I make this repo public?" question.

## What it guarantees about itself

- **Local only.** It never uploads your code and never asks git to fetch
  anything: lazy object fetching (partial/promisor clones) and credential
  prompts are explicitly disabled via environment. A partial or shallow
  clone produces a warning that history coverage is incomplete.
- **Read-only.** It never modifies the repository, its config, or its files.
  It never follows symlinks, and only reads paths that resolve inside the
  repository root.
- **Safe output.** The `--json` report must be a new file *outside* the
  scanned repository — it refuses to overwrite anything and refuses to
  write inside the repo (where the report itself could be committed).
- **Masked findings.** Matched secret values are never printed, logged, or
  written to JSON. You get the detector name, file and line, where it was
  found, and a masked hint like `AKIA...<20 chars>`, `b***@k***` or
  `192.168.x.x` so you can locate it yourself. Git's raw error output is
  never echoed. Note that file paths, line numbers and commit IDs *are*
  shown (they are how you find the problem) and a path can itself contain
  a sensitive name — review a report before sharing it.
- **Single file, no dependencies.** Python 3.8+ and the `git` command. Read
  the whole thing before running it; that's the point.

## Requirements

- Python 3.8 or newer
- `git` on your PATH

## Usage

```bash
python3 gitsafescan.py /path/to/repo
python3 gitsafescan.py /path/to/repo --json /tmp/report.json   # outside the repo
python3 gitsafescan.py . --no-history          # current files only (faster)
python3 gitsafescan.py . --include-untracked   # also check untracked files
```

You can point it at a subdirectory — it scans from the repository root and
tells you. Bare repositories work too (history only).

**Exit code:** `0` = no HIGH findings, `1` = HIGH findings present,
`2` = usage/scan error. Wire it into a pre-publish checklist or CI step.

## What it checks

| Severity | Detector examples |
|---|---|
| HIGH | AWS access key IDs, GitHub/Slack/Stripe/Google/OpenAI-style tokens, private key blocks (`-----BEGIN ... PRIVATE KEY-----`), tracked risky paths (`.env`, `*.pem`/`*.key`, `id_rsa`, `.aws/credentials`, `.npmrc`, `.netrc`, service-account JSON, ...) |
| MEDIUM | Credential-like assignments (`api_key = ...`, `password: ...`) that don't look like placeholders, and token-like JWT strings |
| LOW | Email addresses (masked), possible phone numbers (masked), private IPs (masked), internal hostnames (masked) |

**History coverage:** the scan walks the *full tree of every commit* on every
branch, oldest-first. Each unique file content is scanned once (deduplicated
by blob hash), while path checks run per path per commit. This catches what
diff-based scans miss: secrets added then "deleted", blobs created inside
merge commits, renamed files, type changes, and identical copies at several
paths. The commit named in a finding is a commit that *contains* it (the
oldest one the walk found) — not a proof of which commit introduced it.

**Placeholder filtering** is deliberately strict: values like `changeme`,
`your_key_here`, `xxxxxx`, `${VAR}` or anything containing `example`/
`placeholder` are ignored, but a realistic-looking value such as
`TestCorp2024x` is reported — real passwords often contain words like
"test" or "secret".

## What it is NOT (read this before trusting a clean result)

- **It's a heuristic safety net, not a security audit.** A clean result lowers
  risk; it does not prove the repo is safe to publish.
- It can **miss** secrets: unusual token formats, encoded/compressed/split
  values, binary files, files over 2 MB, and objects not stored locally.
- It can **false-alarm** on sample data, docs, and test fixtures. LOW findings
  especially are "worth a human look," not "this is a problem."
- It does **not** judge copyright, licensing, or code provenance.
- It does **not** check GitHub-side data (issues, wiki, releases, PRs) — only
  the Git repository itself.

## If it finds a real secret

1. **Rotate/revoke the credential first.** Deleting the file is not enough —
   anyone who cloned or fetched the repo has it.
2. Scrub the history (e.g. `git filter-repo`), or recreate the repo.
3. On GitHub, unreferenced commits remain fetchable by their SHA until you ask
   GitHub Support to purge them, even after a force-push.

## Tests

```bash
python3 -m unittest -v test_gitsafescan.py
```

26 tests on throwaway repos with fabricated secrets, covering: detection and
masking, secrets removed from HEAD but present in history, merge-only blobs,
renames, identical content at multiple paths, type changes (file -> symlink),
subdirectory invocation, symlink safety (tracked and untracked), JSON output
safety (refuses overwrites and in-repo paths), placeholder strictness, bare
and empty repos, JSON report directory checked up front, two different secrets never merged, control characters in paths escaped, and that errors never echo raw git output or secret values.

## Coverage notes

Skipped or unreadable items (binary, over 2 MB, symlinks, objects not stored
locally) are counted in the report but do not change the exit code. Git
errors while listing history stop the scan with exit 2, but a missing
individual blob is only counted as skipped. Treat the skipped line as
coverage you did not get. This is not a full audit.

---

Built with AI assistance (Instinct and others). Not everything has been reviewed by Irvan.
