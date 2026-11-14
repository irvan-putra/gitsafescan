#!/usr/bin/env python3
"""
Tests for gitsafescan.py using synthetic repositories built in temp dirs.

All content is fabricated for testing. Run with:
  python3 -m unittest -v test_gitsafescan.py
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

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


class RepoCase(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
