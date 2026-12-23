"""Unit tests for sandbox.py. They never contact Docker.

Run from the project folder:  venv/bin/python -m unittest discover -s tests
"""

import contextlib
import io
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sandbox  # noqa: E402

TODAY = date(2030, 1, 1)
GOOD = """\
schema: 1
kind: sandbox
name: demo
extends: base/deny-all@1.0
data:
  private: true
  untrusted_input: false
allow:
  files.write:
    - path: ./workspace
  process.exec:
    enabled: true
    reason: "Test"
    expires: 2030-02-01
limits:
  memory_mb: 512
"""
BASE_TEXT = sandbox.BASE_PROFILE.read_text(encoding="utf-8")


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name).resolve()
        self.home = self.top / "home"
        self.root = self.home / "code"
        (self.root / "workspace").mkdir(parents=True)
        self.policy = self.top / "policy"
        self.policy.mkdir()
        self.profile = self.policy / "demo.yaml"
        self.today = self.patch("today", return_value=TODAY)
        self.patch("home_dir", return_value=self.home)

    def patch(self, name, *args, **kwargs):
        patcher = mock.patch.object(sandbox, name, *args, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def compile(self, text=GOOD, root=None):
        self.profile.write_text(text, encoding="utf-8")
        return sandbox.compile_profile(self.profile, root or self.root)

    def swap(self, old, new, text=GOOD):
        self.assertIn(old, text, "the test itself is out of date")
        return text.replace(old, new, 1)

    def rejects(self, pattern, text=GOOD, root=None):
        with self.assertRaisesRegex(sandbox.ProfileError, pattern):
            self.compile(text, root)

    def rejects_swap(self, pattern, old, new):
        self.rejects(pattern, self.swap(old, new))

    def rejects_path(self, pattern, path, root=None):
        self.rejects(pattern, self.swap("./workspace", json.dumps(path)), root)


class YamlTests(Case):
    def test_yaml_features(self):
        cases = {
            "anchors": GOOD.replace("private: true", "private: &a true"),
            "aliases": "a: 1\nb: *x\n",
            "merge keys": GOOD + "  <<: {cpus: 1}\n",
            "explicit tags": GOOD.replace("schema: 1", "schema: !!int 1"),
            "found 2": GOOD + "---\n" + GOOD,
            "found 0": "",
            "duplicate key 'memory_mb'": GOOD + "  memory_mb: 256\n",
            "keys must be plain text": GOOD + "  1: 1\n",
            "invalid YAML": GOOD.replace("2030-02-01", "2030-02-30"),
        }
        for pattern, text in cases.items():
            with self.subTest(pattern):
                self.rejects(pattern, text)

    def test_deep_nesting_is_rejected(self):
        self.rejects("nested too deeply", "[" * 20000)

    def test_oversized_and_binary_files(self):
        self.rejects("too large", GOOD + "#" * sandbox.MAX_PROFILE_BYTES)
        self.profile.write_bytes(b"\xff\xfe\xff")
        with self.assertRaisesRegex(sandbox.ProfileError, "UTF-8"):
            sandbox.compile_profile(self.profile, self.root)


class ProfileTests(Case):
    def test_good_profile_flags(self):
        plan = self.compile()
        flags = " ".join(plan.flags)
        for expected in (
            f"--user {os.getuid()}:{os.getgid()}", "--network none", "--read-only",
            "--cap-drop ALL", "--security-opt no-new-privileges", "--ipc private",
            "--cgroupns private", "--memory 512m", "--memory-swap 512m", "--cpus 2",
            "--pids-limit 256", "size=256m",
        ):
            self.assertIn(expected, flags)
        for bad in ("--env", "-e ", "--privileged", "docker.sock", "unconfined"):
            self.assertNotIn(bad, flags)
        self.assertEqual(plan.runtime_minutes, 60)
        self.assertIn(
            f"type=bind,src={self.root}/workspace,dst=/project/workspace", plan.flags
        )

    def test_read_grant_is_readonly(self):
        plan = self.compile(GOOD.replace("files.write", "files.read"))
        self.assertTrue(plan.flags[-1].endswith(",readonly"))

    def test_booleans_are_not_numbers(self):
        self.rejects_swap("schema", "schema: 1", "schema: true")
        self.rejects_swap("schema", "schema: 1", "schema: 1.0")
        self.rejects_swap("whole number", "memory_mb: 512", "memory_mb: true")
        self.rejects_swap("a number", "memory_mb: 512", "cpus: true")
        self.rejects_swap("enabled", "enabled: true", "enabled: 1")
        self.rejects_swap("data.private", "private: true", "private: 1")

    def test_numbers_must_be_finite_and_positive(self):
        for value in (".nan", ".inf", "-.inf", "0", "-1"):
            for key in ("cpus", "runtime_minutes"):
                with self.subTest(key=key, value=value):
                    self.rejects_swap("finite|zero", "memory_mb: 512", f"{key}: {value}")
        for value in (".nan", "1.5", '"512"', "null"):
            with self.subTest(value=value):
                self.rejects_swap("whole number", "512", value)

    def test_limits_cannot_pass_the_ceiling(self):
        for limit in ("memory_mb: 2049", "cpus: 2.1", "processes: 257",
                      "tmp_mb: 257", "runtime_minutes: 60.1"):
            with self.subTest(limit):
                self.rejects_swap("ceiling", "memory_mb: 512", limit)

    def test_expiry(self):
        self.rejects_swap("expired", "2030-02-01", "2030-01-01")
        self.rejects_swap("more than 90", "2030-02-01", str(TODAY + timedelta(91)))
        self.compile(self.swap("2030-02-01", str(TODAY + timedelta(90))))
        self.compile(self.swap("2030-02-01", str(TODAY + timedelta(1))))
        for value in ("2030-02-01 10:00:00", '"2030-02-01"', "true"):
            with self.subTest(value):
                self.rejects_swap("must be a date", "2030-02-01", value)

    def test_unsupported_grants(self):
        for name in ("network.egress", "secrets.use", "tools.allow"):
            for value in ("[]", "[x]"):
                with self.subTest(name=name, value=value):
                    self.rejects_swap(
                        f"{name} is not supported", "allow:\n", f"allow:\n  {name}: {value}\n"
                    )
        self.rejects("accepted_risks", GOOD + "accepted_risks: []\n")

    def test_unknown_or_missing_keys(self):
        self.rejects("unknown key 'extra'", GOOD + "extra: 1\n")
        self.rejects("unknown key 'invariants'", GOOD + "invariants: {}\n")
        self.rejects_swap("unknown key 'files.exec'", "files.write", "files.exec")
        self.rejects_swap("unknown key 'mode'", "./workspace", "./workspace\n      mode: rw")
        self.rejects_swap("missing key 'private'", "  private: true\n", "")
        self.rejects_swap("missing key 'reason'", '    reason: "Test"\n', "")
        self.rejects_swap("non-empty text", '"Test"', '"  "')

    def test_identity(self):
        self.rejects_swap("kind", "kind: sandbox", "kind: base")
        self.rejects_swap("extends", "deny-all@1.0", "deny-all@2.0")
        self.rejects_swap("does not match", "name: demo", "name: other")
        self.rejects_swap("lowercase", "name: demo", 'name: "--demo"')

    def test_exec_is_required(self):
        self.rejects_swap("enabled", "enabled: true", "enabled: false")
        start, end = GOOD.index("  process.exec"), GOOD.index("limits:")
        self.rejects("nothing can run", GOOD[:start] + GOOD[end:])

    def test_root_user_is_rejected(self):
        with mock.patch.object(sandbox.os, "getuid", return_value=0):
            self.rejects("not root")


class BaseTests(Case):
    def test_base_cannot_be_weakened(self):
        cases = {
            "invariants": ("privileged: false", "privileged: true"),
            "capabilities": ("process.exec: false", "process.exec: true"),
            "unsupported_grant": ("unsupported_grant: error", "unsupported_grant: warn"),
            "missing ~/.ssh": ("    - ~/.ssh\n", ""),
            "schema": ("schema: 1", "schema: true"),
            "finite": ("cpus: 2", "cpus: .nan"),
            "unknown key": ("kind: base", "kind: base\nextra: 1"),
        }
        path = self.policy / "deny-all.yaml"
        self.patch("BASE_PROFILE", path)
        path.write_text(BASE_TEXT, encoding="utf-8")
        self.compile()  # Control: the unmodified copy works.
        for pattern, (old, new) in cases.items():
            with self.subTest(pattern):
                path.write_text(self.swap(old, new, BASE_TEXT), encoding="utf-8")
                self.rejects(pattern)

    def test_shipped_profiles(self):
        folder = sandbox.TOOL_DIR / "profiles"
        shipped = sandbox.load_file(folder / "offline-writer.yaml")
        expiry = shipped["allow"]["process.exec"]["expires"]
        self.today.return_value = expiry - timedelta(30)
        sandbox.compile_profile(folder / "offline-writer.yaml", self.root)
        with self.assertRaisesRegex(sandbox.ProfileError, "network.egress"):
            sandbox.compile_profile(folder / "docs-writer.yaml", self.root)


class PathTests(Case):
    def ignores_case(self):
        (self.top / "case-check").touch()
        return (self.top / "CASE-CHECK").exists()

    def test_bad_path_text(self):
        for path in ("/etc", "~", "~/x", " workspace"):
            with self.subTest(path):
                self.rejects_path("relative", path)
        self.rejects_path(r"'\.\.'", "workspace/../workspace")
        self.rejects_path("cannot resolve", "missing")
        for name in ("a,readonly=false", 'a"b', "a\nb"):
            with self.subTest(name):
                (self.root / name).mkdir()
                self.rejects_path("comma, quote or control", name)

    def test_comma_in_project_root(self):
        root = self.home / "a,b"
        (root / "workspace").mkdir(parents=True)
        self.rejects("comma", root=root)

    def test_symlinks_are_rejected(self):
        (self.root / "link").symlink_to(self.top)
        (self.root / "inner").symlink_to("workspace")
        self.rejects_path("symlink", "link")
        self.rejects_path("symlink", "link/policy")
        self.rejects_path("symlink", "inner")

    def test_forbidden_folder_and_its_contents(self):
        (self.home / ".ssh" / "keys").mkdir(parents=True)
        self.rejects_path("forbidden path ~/.ssh", ".ssh", self.home)
        self.rejects_path("forbidden path ~/.ssh", ".ssh/keys", self.home)

    def test_forbidden_path_ignores_case(self):
        if not self.ignores_case():
            self.skipTest("this filesystem is case-sensitive")
        (self.home / ".ssh" / "keys").mkdir(parents=True)
        self.rejects_path("forbidden path ~/.ssh", ".SSH", self.home)
        self.rejects_path("forbidden path ~/.ssh", ".SSH/keys", self.home)

    def test_single_file_grants(self):
        (self.root / "notes.txt").write_text("x")
        text = self.swap("./workspace", "./notes.txt")
        mount = f"type=bind,src={self.root}/notes.txt,dst=/project/notes.txt"
        self.assertEqual(self.compile(text).flags[-1], mount)
        text = self.swap("files.write", "files.read", text)
        self.assertEqual(self.compile(text).flags[-1], mount + ",readonly")

    def test_hidden_home_entries_are_rejected(self):
        (self.home / ".tool" / "keys").mkdir(parents=True)
        (self.home / ".token").write_text("x")
        for path in (".tool", ".tool/keys", ".token"):
            with self.subTest(path):
                self.rejects_path("hidden", path, self.home)
        self.rejects_path("hidden", "keys", self.home / ".tool")
        # Hidden folders inside a project, such as .github, are fine.
        (self.root / ".github").mkdir()
        self.compile(self.swap("./workspace", "./.github"))

    def test_home_and_its_parents_are_rejected(self):
        self.rejects_path("forbidden path ~", ".", self.home)
        self.rejects_path("forbidden path ~", "home", self.top)
        self.rejects_path("forbidden path ~", ".", self.top)
        self.compile()  # A project inside home is fine.

    def test_forbidden_path_that_does_not_exist(self):
        # home/tools exists and home/tools/keys does not. Granting tools would
        # expose keys if it were created later.
        (self.home / "tools").mkdir()
        (self.home / "other").mkdir()
        path = self.policy / "deny-all.yaml"
        self.patch("BASE_PROFILE", path)
        path.write_text(
            self.swap("    - ~/.ssh\n", "    - ~/.ssh\n    - ~/tools/keys\n", BASE_TEXT),
            encoding="utf-8",
        )
        self.rejects_path("forbidden path ~/tools/keys", "tools", self.home)
        self.compile(self.swap("./workspace", "other"), self.home)

    def test_forbidden_path_that_is_a_symlink(self):
        (self.home / "real-keys").mkdir()
        (self.home / ".ssh").symlink_to("real-keys")
        self.rejects_path("forbidden path ~/.ssh", "real-keys", self.home)

    def test_unreadable_path_fails_closed(self):
        with mock.patch.object(
            sandbox.os.path, "samefile", side_effect=PermissionError(1, "denied")
        ):
            self.rejects("cannot check")

    def test_policy_cannot_be_writable(self):
        inside = self.root / "workspace" / "demo.yaml"
        inside.write_text(GOOD, encoding="utf-8")
        with self.assertRaisesRegex(sandbox.ProfileError, "writable"):
            sandbox.compile_profile(inside, self.root)
        self.rejects_path("writable", ".", sandbox.TOOL_DIR)
        self.rejects_path("writable", "profiles", sandbox.TOOL_DIR)

    def test_overlapping_grants(self):
        (self.root / "workspace" / "sub").mkdir()
        for path in ("workspace", "workspace/sub"):
            with self.subTest(path):
                self.rejects_swap(
                    "overlaps another", "./workspace\n", f"./workspace\n    - path: {path}\n"
                )

    def test_sockets_are_rejected(self):
        # Socket paths have a short maximum length, so bind a relative name.
        folder = self.root / "workspace" / "deep"
        folder.mkdir()
        before = os.getcwd()
        self.addCleanup(os.chdir, before)
        os.chdir(folder)
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        try:
            s.bind("s")
        except PermissionError:
            self.skipTest("this environment does not allow Unix sockets")
        self.rejects("contains a socket")
        self.rejects_path("socket|normal file", "workspace/deep/s")


class LaunchTests(Case):
    def setUp(self):
        super().setUp()
        self.profile.write_text(GOOD, encoding="utf-8")
        self.preflight = self.patch("preflight")
        self.run_container = self.patch("run_container", return_value=7)

    def main(self, *extra, command=("echo", "a b")):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sandbox.main([
                str(self.profile), "--project-root", str(self.root),
                "--image", "img:1", *extra, "--", *command,
            ])
        return code, out.getvalue(), err.getvalue()

    def test_dry_run_prints_the_command_and_never_launches(self):
        with mock.patch.object(sandbox.subprocess, "run") as run:
            code, out, err = self.main("--dry-run")
            run.assert_not_called()
        self.assertEqual(code, 0)
        self.preflight.assert_not_called()
        self.run_container.assert_not_called()
        args = shlex.split(out)
        self.assertEqual(args[:3], ["docker", "run", "--rm"])
        self.assertEqual(args[-4:], ["--entrypoint", "echo", "img:1", "a b"])

    def test_dry_run_matches_the_launch(self):
        with mock.patch.object(sandbox.secrets, "token_hex", return_value="x"):
            _, out, _ = self.main("--dry-run")
            code, _, _ = self.main()
        self.assertEqual(code, 7)
        self.assertEqual(shlex.split(out), self.run_container.call_args.args[0])

    def test_labels_always_warn(self):
        _, _, err = self.main("--dry-run")
        self.assertIn("WARNING: data.private is declared as true", err)
        self.assertIn("WARNING: data.untrusted_input is declared as false", err)
        self.assertEqual(err.count("NOT enforced"), 2)

    def rejected_at_launch(self, change, pattern):
        self.preflight.side_effect = lambda image: change()
        code, _, err = self.main()
        self.assertEqual(code, sandbox.EXIT_REJECTED)
        self.assertRegex(err, pattern)
        self.preflight.assert_called_once()  # It passed the first check.
        self.run_container.assert_not_called()

    def test_expiry_is_checked_again(self):
        self.rejected_at_launch(
            lambda: setattr(self.today, "return_value", date(2030, 2, 1)), "expired"
        )

    def test_new_symlink_is_caught(self):
        def change():
            (self.root / "workspace").rmdir()
            (self.root / "workspace").symlink_to(self.top)

        self.rejected_at_launch(change, "symlink")

    def test_swapped_folder_is_caught(self):
        def change():
            (self.root / "workspace").rename(self.root / "old")
            (self.root / "workspace").mkdir()

        self.rejected_at_launch(change, "changed before launch")

    def test_edited_profile_is_caught(self):
        self.rejected_at_launch(
            lambda: self.profile.write_text(GOOD.replace("512", "1024")),
            "changed before launch",
        )

    def test_bad_usage(self):
        for image in ("--privileged", "a b", ""):
            with self.subTest(image), self.assertRaises(SystemExit):
                with contextlib.redirect_stderr(io.StringIO()):
                    sandbox.parse_args(
                        ["p", "--project-root", ".", f"--image={image}", "--", "x"]
                    )
        no_command = ["p", "--project-root", ".", "--image", "i"]
        empty_root = ["p", "--project-root", "", "--image", "i", "--", "x"]
        for args in (no_command, empty_root):
            with self.subTest(args), self.assertRaises(SystemExit):
                with contextlib.redirect_stderr(io.StringIO()):
                    sandbox.parse_args(args)


class DockerTests(Case):
    INFO = {
        "OSType": "linux",
        "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
        "MemoryLimit": True, "SwapLimit": True, "CpuCfsPeriod": True,
        "CpuCfsQuota": True, "PidsLimit": True,
    }

    def check_engine(self, endpoint="unix:///x.sock\n", **changes):
        info = json.dumps({**self.INFO, **changes})
        with mock.patch.object(sandbox, "docker", side_effect=[endpoint, info]):
            sandbox.check_engine()

    def test_engine_checks(self):
        self.check_engine()
        cases = {
            "local": {"endpoint": "ssh://example\n"},
            "context": {"endpoint": None},
            "seccomp": {"SecurityOptions": ["name=seccomp,profile=unconfined"]},
            "PidsLimit": {"PidsLimit": False},
            "Linux": {"OSType": "windows"},
            "not running": {"ServerErrors": ["down"]},
        }
        for pattern, changes in cases.items():
            with self.subTest(pattern):
                with self.assertRaisesRegex(sandbox.LaunchError, pattern):
                    self.check_engine(**changes)

    def test_injected_proxies_are_refused(self):
        config = self.top / "config.json"
        with mock.patch.dict(os.environ, {"DOCKER_CONFIG": str(self.top)}):
            sandbox.check_client_config()  # No config file is fine.
            config.write_text('{"auths": {}}')
            sandbox.check_client_config()
            for text in ('{"proxies": {"default": {"httpProxy": "x"}}}', "[]", "{"):
                with self.subTest(text):
                    config.write_text(text)
                    with self.assertRaises(sandbox.LaunchError):
                        sandbox.check_client_config()

    def run_container(self, wait, removed=True, kill=None, later=(0,)):
        client = mock.Mock()
        client.wait.side_effect = [wait, *later]
        client.kill.side_effect = kill
        remove = self.patch("remove_container", return_value=removed)
        with mock.patch.object(sandbox.subprocess, "Popen", return_value=client), \
                mock.patch.object(sandbox.signal, "signal"), \
                contextlib.redirect_stderr(io.StringIO()):
            try:
                return sandbox.run_container(["docker"], "box", 0.5, False)
            finally:
                self.assertEqual(client.wait.call_args_list[0], mock.call(timeout=30.0))
                client.kill.assert_called()
                remove.assert_called_once_with("box")

    def test_time_limit_removes_the_container(self):
        code = self.run_container(subprocess.TimeoutExpired("docker", 30))
        self.assertEqual(code, sandbox.EXIT_TIME_LIMIT)

    def test_container_is_removed_even_if_the_client_cannot_be_killed(self):
        # run_container() above checks that the removal happened in both cases.
        limit = subprocess.TimeoutExpired("docker", 30)
        denied = PermissionError(1, "denied")
        # The client exits once its container is gone.
        code = self.run_container(limit, kill=denied, later=[limit, 0])
        self.assertEqual(code, sandbox.EXIT_TIME_LIMIT)
        # The client never exits, so the launcher must not report success.
        with self.assertRaises(sandbox.LaunchError):
            self.run_container(limit, kill=denied, later=[limit, limit])

    def test_exit_code_is_passed_on(self):
        self.assertEqual(self.run_container(3), 3)

    def test_interrupt_removes_the_container(self):
        with self.assertRaises(SystemExit):
            self.run_container(SystemExit(130))

    def test_failed_removal_is_an_error(self):
        with self.assertRaisesRegex(sandbox.LaunchError, "docker rm -f box"):
            self.run_container(0, removed=False)

    def test_removal_is_confirmed(self):
        with mock.patch.object(sandbox, "docker", return_value="box\n"):
            self.assertFalse(sandbox.remove_container("box"))
        with mock.patch.object(sandbox, "docker", return_value=None):
            self.assertFalse(sandbox.remove_container("box"))
        with mock.patch.object(sandbox, "docker", return_value=""):
            self.assertTrue(sandbox.remove_container("box"))


if __name__ == "__main__":
    unittest.main()
