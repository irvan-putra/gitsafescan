#!/usr/bin/env python3
"""
gitsafescan - local publication-risk scanner for Git repositories.

Checks a repository's current files AND its full commit history for things
you probably do not want on a public page: likely credentials, personal
data, private network references, and files that usually should not be
tracked.

Design rules:
  * Runs entirely locally. It never uploads code and never asks git to
    fetch anything (lazy fetching for partial clones is disabled).
  * Read-only: it never modifies the repository.
  * Masked output: matched secret values are never printed, logged, or
    written to JSON. You get the detector name, the file and line, where it
    was found, and a masked hint (e.g. "AKIA...<20 chars>", "b***@k***") so
    you can locate it yourself. File paths, line numbers and commit IDs are
    shown, and a path can itself contain a sensitive name - review a report
    before sharing it.

This is a heuristic safety net, not an audit. See README.md for limits.

Requires: Python 3.8+ and the git command-line tool. No other dependencies.

Usage:
  python3 gitsafescan.py /path/to/repo
  python3 gitsafescan.py /path/to/repo --json /path/OUTSIDE/the/repo/report.json
  python3 gitsafescan.py . --no-history --include-untracked

Exit code: 0 = no HIGH findings, 1 = HIGH findings present, 2 = usage or
scan error. Usable as a pre-publish check in scripts.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

MAX_FILE_BYTES = 2 * 1024 * 1024  # skip blobs larger than this

# --------------------------------------------------------------------------
# Detector definitions
# --------------------------------------------------------------------------

# HIGH: patterns that strongly indicate a real credential.
SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("Private key block", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
]

# MEDIUM: suspicious but often sample data.
JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")

# MEDIUM: "name = value" assignments where the name looks credential-like.
# The value is checked against a tight placeholder list to cut false alarms.
ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(api[_\-]?key|api[_\-]?secret|secret[_\-]?key|client[_\-]?secret|"
    r"access[_\-]?key|access[_\-]?token|auth[_\-]?token|refresh[_\-]?token|"
    r"private[_\-]?key|password|passwd|pwd)\b\s*[:=]\s*[\"']?([^\s\"'#]{6,})"
)
# Exact-match values that are never real credentials.
PLACEHOLDER_EXACT = {
    "password", "passwd", "secret", "changeme", "change-me", "change_me",
    "test", "example", "sample", "dummy", "placeholder", "none", "null",
    "todo", "redacted", "fake", "default", "admin", "root", "123456",
    "12345678", "qwerty", "letmein", "hunter2", "unknown", "undefined",
}
# Substrings that are near-unambiguous placeholder language. Deliberately
# does NOT include "test", "secret", "password" or "token": real passwords
# often contain those words ("TestCorp2024!", "my-secret-pw").
PLACEHOLDER_SUBSTR = (
    "example", "sample", "placeholder", "changeme", "change_me",
    "change-me", "notasecret", "not_a_secret", "not-a-secret",
    "replace_me", "replace-me", "insert_", "insert-",
)

# LOW: personal data and private network references. Worth a look, often fine.
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
EMAIL_IGNORE_DOMAINS = ("example.com", "example.org", "example.net", "localhost",
                        "users.noreply.github.com", "domain.com", "email.com")
PHONE_PATTERN = re.compile(r"(?<![\w/])\+?[0-9][0-9 .()\-]{8,17}[0-9](?![\w])")
PRIVATE_IP_PATTERN = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
INTERNAL_HOST_PATTERN = re.compile(r"\b[\w.\-]+\.(?:internal|local|lan|corp|intra)\b", re.I)

# HIGH when tracked (LOW for OS junk): paths that usually mean a mistake if
# published. Checked for every path in every commit, independent of content.
RISKY_PATH_PATTERNS = [
    ("Environment file", re.compile(r"(^|/)\.env(\..*)?$"), "high"),
    ("Private key file", re.compile(
        r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.|$)|\.(pem|key|p12|pfx|keystore|jks)$"), "high"),
    ("Cloud credential file", re.compile(
        r"(^|/)\.aws/credentials$|service[-_ ]?account.*\.json$|(^|/)credentials\.json$"), "high"),
    ("Package/registry credential file", re.compile(
        r"(^|/)\.npmrc$|(^|/)\.pypirc$|(^|/)\.netrc$|(^|/)\.git-credentials$|"
        r"(^|/)\.docker/config\.json$"), "high"),
    ("OS/editor junk", re.compile(r"(^|/)\.DS_Store$|(^|/)Thumbs\.db$|(^|/)desktop\.ini$"), "low"),
]


# --------------------------------------------------------------------------
# Masking: a finding must help you locate the match without revealing it.
# --------------------------------------------------------------------------

def mask_secret_hint(matched_text):
    """Token class prefix + length only. The value itself is never returned."""
    if len(matched_text) <= 4:
        return "<redacted>"
    return "%s...<%d chars>" % (matched_text[:4], len(matched_text))


def mask_email(addr):
    local, _, domain = addr.partition("@")
    return "%s***@%s***" % ((local[:1] or "?"), (domain[:1] or "?"))


def mask_phone(text):
    digits = re.sub(r"\D", "", text)
    if len(digits) < 6:
        return "<redacted>"
    return digits[:3] + "***" + digits[-2:]


def mask_ip(ip):
    if ip.startswith("10."):
        return "10.x.x.x"
    if ip.startswith("192.168."):
        return "192.168.x.x"
    return "172.16-31.x.x"


def mask_internal_host(host):
    return "***." + host.rsplit(".", 1)[-1].lower()


def looks_like_placeholder(value):
    v = value.strip().strip("\"'").lower()
    if len(v) < 6:
        return True
    if v in PLACEHOLDER_EXACT:
        return True
    if v.startswith(("<", "${", "$(")):
        return True
    if re.fullmatch(r"[x*#_\-]{3,}", v):
        return True
    if re.match(r"^(your|yOuR)[_\-. ]", v):
        return True
    return any(h in v for h in PLACEHOLDER_SUBSTR)


# --------------------------------------------------------------------------
# Git helpers
# --------------------------------------------------------------------------

def _git_env():
    env = dict(os.environ)
    # Never fetch missing objects over the network (partial/promisor clones)
    # and never prompt for credentials. Unknown variables are ignored by
    # older git versions, so this is safe everywhere.
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


GIT_ENV = _git_env()


def run_git(repo, args, binary=False):
    """Run a read-only git command. Never echo git stderr to the caller:
    stderr can embed repository-controlled paths and content."""
    cmd = ["git"] + (["-C", repo] if repo else []) + args
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=GIT_ENV)
    if proc.returncode != 0:
        raise RuntimeError("git %s failed (exit %d)" % (args[0], proc.returncode))
    return proc.stdout if binary else proc.stdout.decode("utf-8", "replace")


def probe_git(repo, args):
    """Like run_git but returns (ok, stdout) instead of raising."""
    cmd = ["git"] + (["-C", repo] if repo else []) + args
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=GIT_ENV)
    return proc.returncode == 0, proc.stdout.decode("utf-8", "replace")


def resolve_repo(target):
    """Return (root, is_bare, warnings). root is the absolute real path of
    the working-tree top level, or None for a bare repository."""
    warnings = []
    ok_in, inside = probe_git(target, ["rev-parse", "--is-inside-work-tree"])
    ok_bare, bare = probe_git(target, ["rev-parse", "--is-bare-repository"])
    is_bare = bare.strip() == "true"
    if inside.strip() != "true" and not is_bare:
        raise RuntimeError("not a git repository: %s" % target)
    if is_bare:
        return os.path.realpath(target), True, warnings
    root = os.path.realpath(run_git(target, ["rev-parse", "--show-toplevel"]).strip())
    if os.path.realpath(target) != root:
        warnings.append("you pointed at a subdirectory; scanning repository root: %s" % root)
    ok_pc, partial = probe_git(target, ["config", "--get", "--default", "", "extensions.partialclone"])
    if ok_pc and partial.strip():
        warnings.append(
            "partial clone detected: objects not present locally are skipped "
            "(offline mode), so history coverage may be incomplete")
    ok_sh, shallow = probe_git(target, ["rev-parse", "--is-shallow-repository"])
    if ok_sh and shallow.strip() == "true":
        warnings.append("shallow clone: older history is absent locally and cannot be scanned")
    return root, False, warnings


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------

def _fp(value):
    """Internal fingerprint so two different secrets with the same masked
    hint are not merged. Never printed or written to JSON."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def safe_text(s):
    """Escape control characters (e.g. in file names) before printing."""
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) if ord(c) < 256 else "\\u%04x" % ord(c) for c in s)


def is_probably_binary(data):
    return b"\x00" in data[:8192]


def scan_text(text, path, origin, findings):
    """Run all content detectors over one text blob."""
    def line_no(pos):
        return text.count("\n", 0, pos) + 1

    for name, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            findings.append({
                "severity": "high", "kind": "likely_secret", "detector": name,
                "path": path, "where": origin,
                "hint": mask_secret_hint(m.group(0)), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
            })
    for m in JWT_PATTERN.finditer(text):
        findings.append({
            "severity": "medium", "kind": "possible_token", "detector": "Token-like string (JWT)",
            "path": path, "where": origin,
            "hint": mask_secret_hint(m.group(0)), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
        })
    for m in ASSIGNMENT_PATTERN.finditer(text):
        value = m.group(2)
        if looks_like_placeholder(value):
            continue
        findings.append({
            "severity": "medium", "kind": "possible_secret_assignment",
            "detector": "Credential-like assignment (%s)" % m.group(1).lower(),
            "path": path, "where": origin,
            "hint": "<value redacted, %d chars>" % len(value), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
        })
    for m in EMAIL_PATTERN.finditer(text):
        addr = m.group(0)
        if addr.lower().endswith(EMAIL_IGNORE_DOMAINS):
            continue
        findings.append({
            "severity": "low", "kind": "personal_data", "detector": "Email address",
            "path": path, "where": origin,
            "hint": mask_email(addr), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
        })
    for m in PHONE_PATTERN.finditer(text):
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if not (9 <= len(digits) <= 16):
            continue
        # Skip plain digit runs without separators or a + prefix (IDs, versions).
        if not raw.lstrip().startswith("+") and not re.search(r"[ .()\-]", raw.strip()):
            continue
        findings.append({
            "severity": "low", "kind": "personal_data", "detector": "Possible phone number",
            "path": path, "where": origin,
            "hint": mask_phone(raw), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
        })
    for m in PRIVATE_IP_PATTERN.finditer(text):
        findings.append({
            "severity": "low", "kind": "private_reference", "detector": "Private IP address",
            "path": path, "where": origin,
            "hint": mask_ip(m.group(0)), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
        })
    for m in INTERNAL_HOST_PATTERN.finditer(text):
        findings.append({
            "severity": "low", "kind": "private_reference", "detector": "Internal hostname",
            "path": path, "where": origin,
            "hint": mask_internal_host(m.group(0)), "line": line_no(m.start()), "_fp": _fp(m.group(0)),
        })


def check_path(path, origin, findings):
    """Path-based checks run for every path in every tree, independent of
    content dedup, so renames and identical copies are all reported."""
    for name, rx, severity in RISKY_PATH_PATTERNS:
        if rx.search(path):
            findings.append({
                "severity": severity, "kind": "risky_path",
                "detector": "Tracked file type: %s" % name,
                "path": path, "where": origin, "hint": "", "line": None,
            })


def read_blob(repo, sha):
    return run_git(repo, ["cat-file", "blob", sha], binary=True)


def scan_working_tree(root, include_untracked, findings, stats):
    """Scan the current checkout: tracked files, optionally untracked ones.
    Symlinks are never followed, and only paths that resolve inside the
    repository root are read."""
    tracked = run_git(root, ["ls-files", "-z", "--cached"]).split("\x00")
    paths = [p for p in tracked if p]
    untracked = set()
    if include_untracked:
        others = run_git(root, ["ls-files", "-z", "--others", "--exclude-standard"]).split("\x00")
        untracked = {p for p in others if p}
        paths += sorted(untracked)
    root_with_sep = root + os.sep
    for path in paths:
        origin = "untracked file" if path in untracked else "current files"
        check_path(path, origin, findings)
        full = os.path.join(root, path)
        if os.path.islink(full):
            stats["skipped_symlink"] += 1
            continue
        real = os.path.realpath(full)
        if real != root and not real.startswith(root_with_sep):
            stats["skipped_outside"] += 1
            continue
        try:
            if not os.path.isfile(real):
                continue
            if os.path.getsize(real) > MAX_FILE_BYTES:
                stats["skipped_large"] += 1
                continue
            with open(real, "rb") as fh:
                data = fh.read()
        except OSError:
            stats["skipped_unavailable"] += 1
            continue
        if is_probably_binary(data):
            stats["skipped_binary"] += 1
            continue
        scan_text(data.decode("utf-8", "replace"), path, origin, findings)
        stats["files_scanned"] += 1


def scan_history(repo, findings, stats):
    """Scan the full tree of every commit reachable from any ref, walking
    oldest-first. Each unique file content (blob SHA) is content-scanned
    once; path checks run per path per commit. This covers blobs introduced
    by merges, renames and type changes, which diff-based scans can miss.
    The commit named in a finding is a commit that CONTAINS it, not proven
    to be the one that introduced it."""
    commits = run_git(repo, ["rev-list", "--reverse", "--all"]).split()
    stats["commits"] = len(commits)
    seen_blobs = set()
    for sha in commits:
        origin = "history (present in commit %s)" % sha[:10]
        raw = run_git(repo, ["ls-tree", "-r", "-z", "--full-tree", sha])
        for entry in raw.split("\x00"):
            if not entry:
                continue
            meta, _, path = entry.partition("\t")
            parts = meta.split()
            if len(parts) < 3:
                continue
            mode, otype, blob_sha = parts[0], parts[1], parts[2]
            if otype != "blob":  # trees and submodule gitlinks
                continue
            check_path(path, origin, findings)
            if mode == "120000":  # symlink: its content is just a target path
                stats["skipped_symlink"] += 1
                continue
            if blob_sha in seen_blobs:
                continue
            seen_blobs.add(blob_sha)
            try:
                data = read_blob(repo, blob_sha)
            except RuntimeError:
                # e.g. an object not present locally in a partial clone
                stats["skipped_unavailable"] += 1
                continue
            if len(data) > MAX_FILE_BYTES:
                stats["skipped_large"] += 1
                continue
            if is_probably_binary(data):
                stats["skipped_binary"] += 1
                continue
            scan_text(data.decode("utf-8", "replace"), path, origin, findings)
            stats["blobs_scanned"] += 1


def dedupe_findings(findings):
    """Collapse repeat reports of the same finding (same detector, path and
    masked hint), preferring the most actionable location: current files,
    then untracked, then history."""
    def rank(where):
        if where == "current files":
            return 0
        if where == "untracked file":
            return 1
        return 2

    chosen = {}
    for f in findings:
        key = (f["kind"], f["detector"], f["path"], f["hint"], f.get("_fp"))
        if key not in chosen or rank(f["where"]) < rank(chosen[key]["where"]):
            chosen[key] = f
    return list(chosen.values())


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

PRIVACY_NOTE = """\
Privacy of this report: matched values are masked by design, but file
paths, line numbers and commit IDs are shown so you can locate findings.
A path can itself contain a sensitive name - review before sharing."""

LIMITATIONS = """\
What this is: a heuristic safety net to run BEFORE making a repository public.
What this is not: a security audit or a guarantee.
  * It can miss secrets (unusual formats, encoded/compressed/split values,
    binary files, files over 2 MB, objects not stored locally).
  * It can false-alarm (sample data, documentation, test fixtures).
  * History locations name a commit containing the finding (walked
    oldest-first), not proof of which commit introduced it.
  * It does not judge copyright or code provenance.
  * It does not scan a repository's GitHub-side data (issues, wiki, releases).
If a real secret is found anywhere in history, deleting the file is NOT
enough: rotate/revoke the credential, then scrub history. GitHub keeps
unreferenced commits reachable by their SHA until Support purges them."""


def print_report(findings, stats, warnings, repo_label):
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    print("gitsafescan report for %s" % repo_label)
    print("  scanned: %d current files, %d unique historical file versions, %d commits"
          % (stats["files_scanned"], stats["blobs_scanned"], stats["commits"]))
    skipped = []
    if stats["skipped_binary"]:
        skipped.append("%d binary" % stats["skipped_binary"])
    if stats["skipped_large"]:
        skipped.append("%d over 2 MB" % stats["skipped_large"])
    if stats["skipped_symlink"]:
        skipped.append("%d symlink (never followed)" % stats["skipped_symlink"])
    if stats["skipped_outside"]:
        skipped.append("%d resolving outside the repo" % stats["skipped_outside"])
    if stats["skipped_unavailable"]:
        skipped.append("%d unreadable/not stored locally" % stats["skipped_unavailable"])
    if skipped:
        print("  skipped: %s (not checked)" % ", ".join(skipped))
    print("  findings: %d high, %d medium, %d low" % (high, medium, low))
    for w in warnings:
        print("  warning: %s" % w)
    print()
    ordered = sorted(findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["path"], f["detector"]))
    for f in ordered:
        loc = safe_text(f["path"]) + (":%d" % f["line"] if f.get("line") else "")
        print("[%s] %s" % (f["severity"].upper(), f["detector"]))
        print("    at: %s (%s)" % (loc, f["where"]))
        if f["hint"]:
            print("    match: %s" % f["hint"])
    if not findings:
        print("No findings. This lowers risk; it does not prove the repo is safe.")
    print()
    print(PRIVACY_NOTE)
    print()
    print(LIMITATIONS)


def new_stats():
    return {"files_scanned": 0, "blobs_scanned": 0, "commits": 0,
            "skipped_binary": 0, "skipped_large": 0, "skipped_symlink": 0,
            "skipped_outside": 0, "skipped_unavailable": 0}


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Local publication-risk scan of a Git repo (files + history). "
                    "Never uploads code, never modifies the repo, masks all matches.")
    ap.add_argument("repo", help="path to the git repository (or a subdirectory of one)")
    ap.add_argument("--no-history", action="store_true",
                    help="scan current files only, skip commit history (faster)")
    ap.add_argument("--include-untracked", action="store_true",
                    help="also scan untracked, non-ignored files in the working tree")
    ap.add_argument("--json", metavar="PATH",
                    help="also write findings (masked) as JSON to PATH. PATH must be "
                         "new (never overwrites) and outside the scanned repository")
    args = ap.parse_args(argv)

    target = os.path.abspath(args.repo)
    try:
        if not os.path.isdir(target):
            raise RuntimeError("not a directory: %s" % target)
        root, is_bare, warnings = resolve_repo(target)

        if args.json:
            out_real = os.path.realpath(args.json)
            if os.path.exists(out_real):
                raise RuntimeError("refusing to overwrite existing file: %s" % args.json)
            if root and (out_real == root or out_real.startswith(root + os.sep)):
                raise RuntimeError(
                    "refusing to write the report inside the scanned repository; "
                    "choose a path outside it")
            out_dir = os.path.dirname(out_real) or "."
            if not os.path.isdir(out_dir) or not os.access(out_dir, os.W_OK):
                raise RuntimeError("report directory does not exist or is not writable: %s" % out_dir)

        findings = []
        stats = new_stats()
        if is_bare:
            warnings.append("bare repository: no working tree, scanning history only")
        else:
            scan_working_tree(root, args.include_untracked, findings, stats)
        if not args.no_history:
            scan_history(root, findings, stats)
        findings = dedupe_findings(findings)
        for f in findings:
            f.pop("_fp", None)

        print_report(findings, stats, warnings, os.path.basename(root) or root)

        if args.json:
            payload = {
                "repo": os.path.basename(root) or root,
                "stats": stats,
                "warnings": warnings,
                "findings": findings,
                "note": "Heuristic scan, not an audit. Matched values are masked by "
                        "design; paths, line numbers and commit IDs are shown so you "
                        "can locate findings. Review before sharing.",
            }
            with open(args.json, "x", encoding="utf-8") as fh:  # exclusive create
                json.dump(payload, fh, indent=2, ensure_ascii=False)
            print("\nJSON report (masked) written to %s" % args.json)

        return 1 if any(f["severity"] == "high" for f in findings) else 0
    except RuntimeError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except Exception:  # noqa: BLE001 - deliberate: no traceback, it can leak paths
        print("error: scan failed unexpectedly; re-run with GITSAFESCAN_DEBUG=1 "
              "for details", file=sys.stderr)
        if os.environ.get("GITSAFESCAN_DEBUG"):
            import traceback
            traceback.print_exc()
        return 2


if __name__ == "__main__":
    sys.exit(main())
