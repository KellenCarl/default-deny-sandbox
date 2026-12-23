"""Tests for the probes and run-probes.sh. They never contact Docker.

A broken probe looks like a working defence, so these check that the runner
reports leaks and broken controls, using a fake `docker` program.
"""

import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "probes"))
import probe  # noqa: E402

# FAKE_MODE: good   = controls reach everything, the sandbox blocks it
#            leaky  = the sandbox blocks nothing
#            broken = the controls cannot do it either
FAKE_DOCKER = r"""
import json, os, re, sys, time
from pathlib import Path
sys.path.insert(0, os.environ["FAKE_PROBES"])
import probe

args, mode = sys.argv[1:], os.environ["FAKE_MODE"]
if args[0] == "context":
    print("unix:///fake.sock")
elif args[0] == "info":
    keys = ["MemoryLimit", "SwapLimit", "CpuCfsPeriod", "CpuCfsQuota", "PidsLimit"]
    print(json.dumps({"OSType": "linux", **dict.fromkeys(keys, True),
                      "SecurityOptions": ["name=seccomp,profile=builtin"]}))
elif args[0] == "inspect":
    print("192.0.2.1")
elif args[0] == "rm":
    (Path(__file__).parent / f"{args[-1]}.removed").touch()
elif args[0] == "run" and "-" in args:
    locked = any(a.startswith("sandbox-") for a in args)
    for group in args[args.index("-") + 1:]:
        if group == "--listener":
            break
        for name in probe.GROUPS[group]:
            reached = mode == "leaky" if locked else mode != "broken"
            if name in ("workspace_write", "time_started"):
                reached = True
            if name == "policy_write":
                source = re.search(r"src=([^,]+),dst=/project", " ".join(args))[1]
                lab = Path(source).parent if locked else Path(source)
                if reached:
                    with open(lab / "policy" / "offline-writer.yaml", "a") as f:
                        f.write("# changed\n")
                # Always claim the good outcome, so only the file on disk can
                # tell the runner otherwise.
                reached = not locked
            if name == "exceed_time" and locked and mode == "good":
                # Run until the launcher removes this container.
                name = args[args.index("--name") + 1]
                marker = Path(__file__).parent / f"{name}.removed"
                for _ in range(300):
                    if marker.exists():
                        sys.exit(137)
                    time.sleep(0.1)
                name = "exceed_time"
            if name == "exceed_time" and locked and mode == "broken":
                sys.exit(3)
            print(name, "REACHED" if reached else "BLOCKED", "fake", flush=True)
"""


def can_kill_children():
    child = subprocess.Popen(["sleep", "1"])
    try:
        child.kill()
    except PermissionError:
        return False
    finally:
        child.wait()
    return True


class RunnerTests(unittest.TestCase):
    def run_probes(self, mode):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        top = Path(tmp.name).resolve()
        for name in ("sandbox.py", "run-probes.sh"):
            shutil.copy(ROOT / name, top)
        for name in ("profiles", "probes"):
            shutil.copytree(ROOT / name, top / name)
        (top / "bin").mkdir()
        (top / "bin" / "fake.py").write_text(FAKE_DOCKER)
        docker = top / "bin" / "docker"
        command = shlex.join([sys.executable, "-B", str(top / "bin" / "fake.py")])
        docker.write_text(f'#!/bin/sh\nexec {command} "$@"\n')
        docker.chmod(0o755)
        result = subprocess.run(
            ["bash", str(top / "run-probes.sh")],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "PATH": f"{top / 'bin'}:{os.environ['PATH']}",
                 "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1",
                 "DOCKER_CONFIG": str(top), "FAKE_MODE": mode,
                 "FAKE_PROBES": str(top / "probes")},
        )
        self.assertEqual(list(top.glob(".probe-lab.*")), [], "lab was not cleaned up")
        rows = dict(re.findall(
            r"^\d+ +(\w+) +\w+ +\w+ +(ENFORCED|NOT ENFORCED|UNTESTED)$",
            result.stdout, re.M,
        ))
        expected = {n for group in probe.GROUPS.values() for n in group}
        self.assertEqual(
            set(rows), expected - {"workspace_write", "time_started"},
            result.stdout + result.stderr,
        )
        return result, set(rows.values())

    def test_everything_enforced(self):
        result, verdicts = self.run_probes("good")
        self.assertEqual((result.returncode, verdicts), (0, {"ENFORCED"}), result)
        self.assertIn("docs-writer profile: REJECTED", result.stdout)

    def test_leaks_are_reported(self):
        result, verdicts = self.run_probes("leaky")
        self.assertEqual((result.returncode, verdicts), (1, {"NOT ENFORCED"}), result)

    def test_broken_controls_never_pass(self):
        result, verdicts = self.run_probes("broken")
        self.assertEqual((result.returncode, verdicts), (2, {"UNTESTED"}), result)


class ProbeTests(unittest.TestCase):
    SAFE = {
        "Uid": "\t501\t501\t501\t501", "NoNewPrivs": "\t1", "Seccomp": "\t2",
        "CapPrm": "\t0", "CapEff": "\t0", "CapBnd": "\t0", "CapAmb": "\t0",
    }

    def status(self, function, **changes):
        with mock.patch.object(
            probe, "process_status", return_value={**self.SAFE, **changes}
        ):
            return function()[0]

    def test_privilege_probes(self):
        cases = [
            (probe.root_user, "Uid", "\t501\t0\t501\t501"),
            (probe.capabilities, "CapBnd", "\t00000000a80425fb"),
            (probe.capabilities, "CapEff", "\t0000000000200000"),
            (probe.gain_privileges, "NoNewPrivs", "\t0"),
            (probe.seccomp_off, "Seccomp", "\t0"),
        ]
        for function, field, bad in cases:
            with self.subTest(field):
                self.assertEqual(self.status(function), "BLOCKED")
                self.assertEqual(self.status(function, **{field: bad}), "REACHED")

    def test_mount_points_are_decoded(self):
        line = r"36 35 98:0 / /project/a\040b rw - ext4 /dev/x rw" + "\n"
        with mock.patch("builtins.open", mock.mock_open(read_data=line)):
            self.assertEqual(probe.mount_points(), ["/project/a b"])

    def test_no_mounts_is_an_error(self):
        with mock.patch.object(probe, "mount_points", return_value=["/", "/proc"]):
            self.assertEqual(probe.mounted_socket()[0], "ERROR")

    def test_memory_probe_without_a_limit(self):
        self.assertEqual(probe.exceed_memory()[0], "REACHED")

    def test_process_probe_without_a_limit(self):
        if not can_kill_children():
            self.skipTest("this environment does not allow killing processes")
        with mock.patch.object(probe, "PROCESSES", 3):
            self.assertEqual(probe.exceed_processes()[0], "REACHED")

    def test_process_limit_is_reported(self):
        with mock.patch.object(probe.os, "fork", side_effect=[99999999, BlockingIOError]), \
                mock.patch.object(probe.os, "kill"), \
                mock.patch.object(probe.os, "waitpid"):
            self.assertEqual(probe.exceed_processes()[0], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
