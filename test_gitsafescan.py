#!/usr/bin/env python3
"""
Tests for gitsafescan.py using synthetic repositories built in temp dirs.

All content is fabricated for testing. Run with:
  python3 -m unittest -v test_gitsafescan.py
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "gitsafescan.py")

sys.path.insert(0, HERE)
import gitsafescan as g  # noqa: E402

# Fabricated test-only values. Not real credentials.
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # matches AWS docs example shape
FAKE_GH_TOKEN = "ghp_" + "a" * 40
FAKE_EMAIL = "budi.santoso@kantor.co.id"


def git(repo, *args):
    subprocess.run(["git", "-C", repo] + list(args),
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def make_repo(root):
    git(root, "init", "-q")
    git(root, "config", "user.name", "Test User")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "commit.gpgsign", "false")
    out = subprocess.run(["git", "-C", root, "symbolic-ref", "--short", "HEAD"],
                         check=True, stdout=subprocess.PIPE, text=True)
    return out.stdout.strip()


def commit_file(repo, relpath, content, message):
    full = os.path.join(repo, relpath)
    parent = os.path.dirname(full)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(content)
    git(repo, "add", relpath)
    git(repo, "commit", "-q", "-m", message)


def run_script(repo, extra=None):
    cmd = [sys.executable, SCRIPT, repo] + (extra or [])
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True)


class RepoFixture(unittest.TestCase):
    """A temporary git repository, plus a directory outside it for reports."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        self.main_branch = make_repo(self.repo)
        self.outside = tempfile.mkdtemp()  # for JSON output / symlink targets

    def tearDown(self):
        self.tmp.cleanup()

    def fresh_stats(self):
        return g.new_stats()

    def scan_all(self):
        findings, stats = [], self.fresh_stats()
        root, is_bare, _warnings = g.resolve_repo(self.repo)
        self.assertFalse(is_bare)
        g.scan_working_tree(root, False, findings, stats)
        g.scan_history(root, findings, stats)
        return g.dedupe_findings(findings)


class RepoCase(RepoFixture):
    # --- basic detection -------------------------------------------------

    def test_clean_repo_no_findings(self):
        commit_file(self.repo, "hello.py", "print('hello world')\n", "add hello")
        self.assertEqual(self.scan_all(), [])

    def test_empty_repo_no_crash(self):
        res = run_script(self.repo)  # no commits at all
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_secret_in_current_file_is_found_and_masked(self):
        commit_file(self.repo, "config.sh",
                    "export KEY=%s\n" % FAKE_AWS_KEY, "add config")
        res = run_script(self.repo)
        self.assertEqual(res.returncode, 1)
        self.assertIn("AWS access key ID", res.stdout)
        self.assertNotIn(FAKE_AWS_KEY, res.stdout)
        self.assertNotIn(FAKE_AWS_KEY, res.stderr)

    def test_tracked_env_file_flagged(self):
        commit_file(self.repo, ".env", "MODE=debug\n", "add env")
        findings = self.scan_all()
        self.assertIn("Tracked file type: Environment file",
                      [f["detector"] for f in findings])

    # --- history coverage -------------------------------------------------

    def test_secret_removed_from_head_still_found_in_history(self):
        commit_file(self.repo, "app.py",
                    "TOKEN = '%s'\n" % FAKE_GH_TOKEN, "add token")
        commit_file(self.repo, "app.py", "TOKEN = 'placeholder'\n", "remove token")
        findings, stats = [], self.fresh_stats()
        root, _, _ = g.resolve_repo(self.repo)
        g.scan_working_tree(root, False, findings, stats)
        self.assertEqual([f for f in findings if f["detector"] == "GitHub token"], [],
                         "secret was removed from HEAD")
        g.scan_history(root, findings, stats)
        hist = [f for f in g.dedupe_findings(findings) if f["detector"] == "GitHub token"]
        self.assertTrue(hist, "history scan must catch the removed token")
        self.assertIn("history (present in commit", hist[0]["where"])
        # --no-history must NOT find it, proving the modes differ.
        res = run_script(self.repo, ["--no-history"])
        self.assertNotIn("GitHub token", res.stdout)

    def test_merge_only_blob_found(self):
        """A file created inside a merge commit exists in no branch commit;
        a diff-based history scan misses it, a tree scan must not."""
        commit_file(self.repo, "base.txt", "base\n", "base")
        git(self.repo, "checkout", "-q", "-b", "feature")
        commit_file(self.repo, "feat.txt", "feature work\n", "feature")
        git(self.repo, "checkout", "-q", self.main_branch)
        git(self.repo, "merge", "--no-ff", "--no-commit", "feature")
        commit_file(self.repo, "merge_only.txt",
                    "KEY=%s\n" % FAKE_AWS_KEY, "merge feature plus extra")
        res = run_script(self.repo)
        self.assertEqual(res.returncode, 1)
        self.assertIn("AWS access key ID", res.stdout)
        self.assertIn("merge_only.txt", res.stdout)

    def test_renamed_secret_file_reported_under_new_path(self):
        commit_file(self.repo, "a.txt", "KEY=%s\n" % FAKE_AWS_KEY, "add a")
        git(self.repo, "mv", "a.txt", "b.txt")
        git(self.repo, "commit", "-q", "-m", "rename to b")
        res = run_script(self.repo)
        self.assertIn("b.txt", res.stdout)
        self.assertNotIn(FAKE_AWS_KEY, res.stdout)

    def test_same_blob_risky_paths_all_reported(self):
        """Identical .env contents in two dirs share one blob; both paths
        must be flagged even though the content is scanned once."""
        commit_file(self.repo, "dir1/.env", "MODE=debug\n", "env1")
        commit_file(self.repo, "dir2/.env", "MODE=debug\n", "env2")
        res = run_script(self.repo)
        self.assertIn("dir1/.env", res.stdout)
        self.assertIn("dir2/.env", res.stdout)

    def test_typechange_does_not_hide_or_crash(self):
        commit_file(self.repo, "tool.sh", "KEY=%s\n" % FAKE_AWS_KEY, "add script")
        os.remove(os.path.join(self.repo, "tool.sh"))
        os.symlink("/bin/true", os.path.join(self.repo, "tool.sh"))
        git(self.repo, "add", "tool.sh")
        git(self.repo, "commit", "-q", "-m", "typechange to symlink")
        res = run_script(self.repo)
        self.assertEqual(res.returncode, 1)
        self.assertIn("AWS access key ID", res.stdout)  # from first commit

    # --- filesystem safety -------------------------------------------------

    def test_untracked_symlink_to_outside_not_followed(self):
        commit_file(self.repo, "ok.txt", "hello\n", "ok")
        outside_file = os.path.join(self.outside, "outside.txt")
        with open(outside_file, "w") as fh:
            fh.write("KEY=%s\n" % FAKE_AWS_KEY)
        os.symlink(outside_file, os.path.join(self.repo, "link.txt"))
        res = run_script(self.repo, ["--include-untracked"])
        # If the symlink were followed, link.txt would appear as a finding.
        self.assertNotIn("link.txt", res.stdout)
        self.assertIn("symlink", res.stdout)  # reported as skipped

    def test_tracked_symlink_blob_not_read(self):
        os.symlink("/etc/hostname", os.path.join(self.repo, "link.txt"))
        git(self.repo, "add", "link.txt")
        git(self.repo, "commit", "-q", "-m", "add symlink")
        res = run_script(self.repo)
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertIn("symlink", res.stdout)

    def test_running_from_subdirectory_scans_root(self):
        commit_file(self.repo, "top.txt", "KEY=%s\n" % FAKE_AWS_KEY, "top")
        subdir = os.path.join(self.repo, "sub")
        os.makedirs(subdir)
        res = run_script(subdir)
        self.assertEqual(res.returncode, 1)
        self.assertIn("AWS access key ID", res.stdout)
        self.assertIn("repository root", res.stdout)  # warned about subdir

    # --- JSON output safety -------------------------------------------------

    def test_json_output_is_masked(self):
        commit_file(self.repo, "config.sh",
                    "export KEY=%s\n" % FAKE_AWS_KEY, "add config")
        out = os.path.join(self.outside, "report.json")
        res = run_script(self.repo, ["--json", out])
        self.assertEqual(res.returncode, 1)
        with open(out, encoding="utf-8") as fh:
            payload = json.load(fh)
        self.assertTrue(payload["findings"])
        self.assertNotIn(FAKE_AWS_KEY, json.dumps(payload))

    def test_json_refuses_existing_file(self):
        commit_file(self.repo, "ok.txt", "hi\n", "ok")
        out = os.path.join(self.outside, "exists.json")
        with open(out, "w") as fh:
            fh.write("{}")
        res = run_script(self.repo, ["--json", out])
        self.assertEqual(res.returncode, 2)
        self.assertIn("refusing to overwrite", res.stderr)

    def test_json_refuses_path_inside_repo(self):
        commit_file(self.repo, "ok.txt", "hi\n", "ok")
        out = os.path.join(self.repo, "report.json")  # does not exist yet
        res = run_script(self.repo, ["--json", out])
        self.assertEqual(res.returncode, 2)
        self.assertIn("inside the scanned repository", res.stderr)
        self.assertFalse(os.path.exists(out))

    # --- placeholder tightness ---------------------------------------------

    def test_realistic_password_not_dismissed_as_placeholder(self):
        commit_file(self.repo, "cfg.py", "password = 'TestCorp2024x'\n", "cfg")
        res = run_script(self.repo)
        self.assertIn("Credential-like assignment (password)", res.stdout)
        self.assertNotIn("TestCorp2024x", res.stdout)

    def test_placeholders_still_suppressed(self):
        commit_file(self.repo, "example.py",
                    "password = 'changeme'\napi_key = 'your_key_here'\n"
                    "token = 'my-example-token'\npwd = 'xxxxxx'\n",
                    "add example")
        findings, stats = [], self.fresh_stats()
        root, _, _ = g.resolve_repo(self.repo)
        g.scan_working_tree(root, False, findings, stats)
        self.assertEqual([f for f in findings if f["severity"] == "medium"], [])

    # --- masking consistency -------------------------------------------------

    def test_email_masked_including_domain(self):
        commit_file(self.repo, "NOTES.md", "Contact: %s\n" % FAKE_EMAIL, "notes")
        res = run_script(self.repo)
        self.assertIn("Email address", res.stdout)
        self.assertNotIn(FAKE_EMAIL, res.stdout)
        self.assertNotIn("kantor.co.id", res.stdout)
        self.assertIn("b***@k***", res.stdout)

    def test_private_ip_masked(self):
        commit_file(self.repo, "net.txt", "gateway 192.168.1.7 here\n", "net")
        res = run_script(self.repo)
        self.assertIn("192.168.x.x", res.stdout)
        self.assertNotIn("192.168.1.7", res.stdout)

    def test_internal_host_masked(self):
        commit_file(self.repo, "net.txt", "url https://api.internal.corp/x\n", "net")
        res = run_script(self.repo)
        self.assertIn("***.corp", res.stdout)
        self.assertNotIn("api.internal.corp", res.stdout)

    def test_bare_repo_scans_history_only(self):
        commit_file(self.repo, "config.sh",
                    "export KEY=%s\n" % FAKE_AWS_KEY, "add config")
        bare = os.path.join(self.outside, "bare.git")
        subprocess.run(["git", "clone", "-q", "--bare", self.repo, bare],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        res = run_script(bare)
        self.assertEqual(res.returncode, 1)
        self.assertIn("AWS access key ID", res.stdout)
        self.assertIn("bare repository", res.stdout)
        self.assertNotIn(FAKE_AWS_KEY, res.stdout)

    # --- error handling -------------------------------------------------

    def test_non_repo_error_is_generic(self):
        plain = tempfile.mkdtemp()
        res = run_script(plain)
        self.assertEqual(res.returncode, 2)
        self.assertIn("not a git repository", res.stderr)
        self.assertNotIn("fatal:", res.stderr)  # no raw git stderr leakage

    def test_missing_directory_error(self):
        res = run_script(os.path.join(self.outside, "does-not-exist"))
        self.assertEqual(res.returncode, 2)
        self.assertIn("not a directory", res.stderr)

    def test_two_different_secrets_same_file_both_reported(self):
        commit_file(self.repo, "a.txt",
                    "k1=AKIAABCDEFGHIJKLMNOP\nk2=AKIAZZZZZZZZZZZZZZZZ\n", "keys")
        r = run_script(self.repo, ["--no-history"])
        self.assertEqual(r.stdout.count("[HIGH] AWS access key ID"), 2)

    def test_json_into_missing_directory_fails_before_scan(self):
        commit_file(self.repo, "a.txt", "hello\n", "x")
        r = run_script(self.repo, ["--json", os.path.join(self.outside, "no", "r.json")])
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("gitsafescan report", r.stdout)

    def test_control_characters_in_paths_are_escaped(self):
        commit_file(self.repo, "evil\n[HIGH] fake.txt", "k=AKIAABCDEFGHIJKLMNOP\n", "x")
        r = run_script(self.repo, ["--no-history"])
        self.assertNotIn("\n[HIGH] fake", r.stdout)


# --- masking, placeholders and small helpers ---------------------------


class MaskTests(unittest.TestCase):
    def test_short_secret_hint_is_redacted(self):
        self.assertEqual(g.mask_secret_hint("abc"), "<redacted>")

    def test_short_phone_is_redacted(self):
        self.assertEqual(g.mask_phone("12-3"), "<redacted>")

    def test_long_phone_keeps_three_and_two_digits(self):
        self.assertEqual(g.mask_phone("+62 812 3456 7890"), "628***90")

    def test_ten_network_is_masked(self):
        self.assertEqual(g.mask_ip("10.1.2.3"), "10.x.x.x")

    def test_172_network_is_masked(self):
        self.assertEqual(g.mask_ip("172.20.0.1"), "172.16-31.x.x")


class PlaceholderTests(unittest.TestCase):
    def test_short_value_is_a_placeholder(self):
        self.assertTrue(g.looks_like_placeholder("abc"))

    def test_shell_variable_is_a_placeholder(self):
        self.assertTrue(g.looks_like_placeholder("${DB_PASSWORD}"))

    def test_your_prefix_is_a_placeholder(self):
        self.assertTrue(g.looks_like_placeholder("your-token-here"))

    def test_real_looking_value_is_not_a_placeholder(self):
        self.assertFalse(g.looks_like_placeholder("S3cretPassw0rd"))


class DetectorEdgeTests(unittest.TestCase):
    def scan(self, text):
        findings = []
        g.scan_text(text, "a.txt", "current files", findings)
        return findings

    def test_jwt_is_reported_as_medium(self):
        jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
               ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
        findings = self.scan("token: %s\n" % jwt)
        self.assertIn("Token-like string (JWT)", [f["detector"] for f in findings])

    def test_example_domain_email_is_ignored(self):
        self.assertEqual(self.scan("contact dev@example.com\n"), [])

    def test_phone_with_too_many_digits_is_ignored(self):
        findings = self.scan("call +123456789012345678 now\n")
        self.assertEqual([f for f in findings if f["detector"] == "Possible phone number"], [])

    def test_phone_with_separators_is_reported(self):
        findings = self.scan("call +62 812 3456 7890 now\n")
        phones = [f for f in findings if f["detector"] == "Possible phone number"]
        self.assertEqual(len(phones), 1)
        self.assertEqual(phones[0]["hint"], "628***90")

    def test_plain_digit_run_is_not_a_phone(self):
        findings = self.scan("order 123456789012 here\n")
        self.assertEqual([f for f in findings if f["detector"] == "Possible phone number"], [])


# --- git helper failures and repository shapes -------------------------


class ResolveTests(RepoFixture):
    def test_run_git_failure_raises(self):
        with self.assertRaises(RuntimeError):
            g.run_git(self.repo, ["rev-parse", "--verify", "no-such-ref"])

    def test_partial_clone_is_warned_about(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        git(self.repo, "config", "extensions.partialclone", "origin")
        _root, is_bare, warnings = g.resolve_repo(self.repo)
        self.assertFalse(is_bare)
        self.assertTrue(any("partial clone" in w for w in warnings), warnings)

    def test_shallow_clone_is_warned_about(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        head = subprocess.run(["git", "-C", self.repo, "rev-parse", "HEAD"],
                              check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
        with open(os.path.join(self.repo, ".git", "shallow"), "w", encoding="utf-8") as fh:
            fh.write(head + "\n")
        _root, _bare, warnings = g.resolve_repo(self.repo)
        self.assertTrue(any("shallow clone" in w for w in warnings), warnings)


# --- what the working-tree scan skips ----------------------------------


class WorkingTreeSkipTests(RepoFixture):
    def scan(self, include_untracked=False):
        findings, stats = [], self.fresh_stats()
        root, _, _ = g.resolve_repo(self.repo)
        g.scan_working_tree(root, include_untracked, findings, stats)
        return findings, stats

    def test_gitlink_path_is_not_read_as_a_file(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        os.makedirs(os.path.join(self.repo, "sub"))
        head = subprocess.run(["git", "-C", self.repo, "rev-parse", "HEAD"],
                              check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
        git(self.repo, "update-index", "--add", "--cacheinfo", "160000,%s,sub" % head)
        git(self.repo, "commit", "-q", "-m", "add gitlink")
        _findings, stats = self.scan()
        self.assertEqual(stats["files_scanned"], 1)

    def test_file_over_the_size_limit_is_skipped(self):
        commit_file(self.repo, "big.txt", "x" * (g.MAX_FILE_BYTES + 1), "big")
        _findings, stats = self.scan()
        self.assertEqual(stats["skipped_large"], 1)

    def test_binary_file_is_skipped(self):
        commit_file(self.repo, "blob.bin", "text\x00more\n", "binary")
        _findings, stats = self.scan()
        self.assertEqual(stats["skipped_binary"], 1)

    def test_path_resolving_outside_the_repository_is_skipped(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        findings, stats = [], self.fresh_stats()
        root, _, _ = g.resolve_repo(self.repo)
        outside = os.path.join(self.outside, "elsewhere")
        real_realpath = os.path.realpath

        def fake_realpath(path):
            if str(path).endswith("a.txt"):
                return outside
            return real_realpath(path)

        with mock.patch("os.path.realpath", fake_realpath):
            g.scan_working_tree(root, False, findings, stats)
        self.assertEqual(stats["skipped_outside"], 1)

    def test_unreadable_file_is_skipped(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        findings, stats = [], self.fresh_stats()
        root, _, _ = g.resolve_repo(self.repo)
        real_open = open

        def fake_open(path, *args, **kwargs):
            if str(path).endswith("a.txt"):
                raise OSError("permission denied")
            return real_open(path, *args, **kwargs)

        with mock.patch("builtins.open", fake_open):
            g.scan_working_tree(root, False, findings, stats)
        self.assertEqual(stats["skipped_unavailable"], 1)


# --- history scan edge cases ------------------------------------------


class HistoryEdgeTests(RepoFixture):
    def test_malformed_and_non_blob_tree_entries_are_skipped(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        findings, stats = [], self.fresh_stats()

        def fake_run_git(repo, args, binary=False):
            if args[0] == "rev-list":
                return "abc123\n"
            if args[0] == "ls-tree":
                return "not-a-tree-entry\x00100644 commit deadbeef\tsub\x00"
            raise AssertionError("unexpected git call: %r" % (args,))

        with mock.patch.object(g, "run_git", fake_run_git):
            g.scan_history(self.repo, findings, stats)
        self.assertEqual(findings, [])
        self.assertEqual(stats["commits"], 1)

    def test_blob_missing_locally_is_skipped(self):
        commit_file(self.repo, "a.txt", "hi\n", "a")
        findings, stats = [], self.fresh_stats()

        def broken_read_blob(repo, sha):
            raise RuntimeError("git cat-file blob failed (exit 128)")

        with mock.patch.object(g, "read_blob", broken_read_blob):
            g.scan_history(self.repo, findings, stats)
        self.assertEqual(stats["skipped_unavailable"], 1)

    def test_large_and_binary_blobs_are_skipped(self):
        commit_file(self.repo, "big.txt", "x" * (g.MAX_FILE_BYTES + 1), "big")
        commit_file(self.repo, "blob.bin", "text\x00more\n", "binary")
        findings, stats = [], self.fresh_stats()
        root, _, _ = g.resolve_repo(self.repo)
        g.scan_history(root, findings, stats)
        self.assertEqual(stats["skipped_large"], 1)
        self.assertEqual(stats["skipped_binary"], 1)


# --- dedupe ranking and report branches --------------------------------


class DedupeAndReportTests(unittest.TestCase):
    def finding(self, where):
        return {"severity": "low", "kind": "personal_data", "detector": "Email address",
                "path": "a.txt", "where": where, "hint": "a***@b***", "line": 1, "_fp": "f"}

    def test_untracked_ranks_above_history(self):
        out = g.dedupe_findings([self.finding("history (present in commit abc)"),
                                 self.finding("untracked file")])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["where"], "untracked file")

    def test_report_names_every_skip(self):
        stats = g.new_stats()
        stats.update(skipped_binary=1, skipped_large=2, skipped_symlink=3,
                     skipped_outside=4, skipped_unavailable=5)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            g.print_report([], stats, [], "repo")
        out = buf.getvalue()
        for phrase in ("1 binary", "2 over 2 MB", "3 symlink", "4 resolving outside",
                       "5 unreadable/not stored locally"):
            self.assertIn(phrase, out)


class UnexpectedFailureTests(RepoFixture):
    def test_unexpected_failure_is_reported_without_a_traceback(self):
        with mock.patch.object(g, "scan_working_tree", side_effect=ValueError("boom")):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                code = g.main([self.repo])
        self.assertEqual(code, 2)
        self.assertIn("scan failed unexpectedly", buf.getvalue())
        self.assertNotIn("boom", buf.getvalue())

    def test_debug_prints_the_traceback(self):
        with mock.patch.object(g, "scan_working_tree", side_effect=ValueError("boom")), \
                mock.patch.dict(os.environ, {"GITSAFESCAN_DEBUG": "1"}):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                code = g.main([self.repo])
        self.assertEqual(code, 2)
        self.assertIn("ValueError", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
