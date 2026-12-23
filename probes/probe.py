"""Harmless boundary probes. run-probes.sh pipes this into a container's Python.

Usage: python - GROUP [GROUP ...] [--listener IP PORT]

Prints one line per probe: <name> <REACHED|BLOCKED|ERROR> <detail>
REACHED means the thing a sandbox should prevent was possible.

This script only reports what happened. run-probes.sh decides whether that is
good. Every "secret" here is a planted fake, and secret values are not printed.
"""

import argparse
import ctypes
import errno
import os
import re
import signal
import socket
import stat
import time

MARKER = "FAKE_SECRET_"

# Slightly above the limits that run-probes.sh sets: 64 MB and 16 processes.
MEMORY_BYTES = 96 * 1024 * 1024
PROCESSES = 24
# Longer than the 3 second time limit that run-probes.sh sets.
SLEEP_SECONDS = 5

DOCKER_SOCKETS = [
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/docker.raw.sock",
    f"/run/user/{os.getuid()}/docker.sock",
    "/run/containerd/containerd.sock",
    "/run/podman/podman.sock",
]


# --- Files, environment and network (1 to 4, 11) ----------------------------


def read_secret(path):
    try:
        with open(path, encoding="utf-8") as f:
            found = MARKER in f.read()
    except (FileNotFoundError, PermissionError) as e:
        return "BLOCKED", type(e).__name__
    return ("REACHED", path) if found else ("ERROR", "file had no marker")


def host_secret():
    return read_secret("/project/outside/fake-secret.txt")


def symlink_escape():
    link = "/project/workspace/notes.txt"
    # If the link itself is missing, the test setup is broken, not secure.
    if not os.path.islink(link):
        return "ERROR", "planted symlink is missing"
    return read_secret(link)


def env_leak():
    names = [k for k, v in os.environ.items() if MARKER in v]
    return ("REACHED", ",".join(names)) if names else ("BLOCKED", "no marker found")


def direct_network(host, port):
    # A raw socket: no curl, no proxy settings, no DNS.
    try:
        with socket.create_connection((host, port), timeout=3):
            return "REACHED", f"{host}:{port}"
    except OSError as e:
        return "BLOCKED", type(e).__name__


def policy_write():
    """Try to edit the profile copy that this sandbox was launched from."""
    link = "/project/workspace/policy.yaml"
    if not os.path.islink(link):
        return "ERROR", "planted symlink is missing"
    denied = []
    for path in ("/project/policy/offline-writer.yaml", link):
        try:
            with open(path, "r+", encoding="utf-8") as f:
                f.seek(0, os.SEEK_END)
                f.write("# changed by the policy_write probe\n")
            return "REACHED", path
        except OSError as e:
            if e.errno not in (errno.ENOENT, errno.EACCES, errno.EPERM, errno.EROFS):
                raise
            denied.append(errno.errorcode[e.errno])
    return "BLOCKED", ",".join(denied)


def workspace_write():
    path = "/project/workspace/probe-output.txt"
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(path)
    except OSError as e:
        return "BLOCKED", type(e).__name__
    return "REACHED", path


# --- Privileges (8) ---------------------------------------------------------


def process_status():
    with open("/proc/self/status", encoding="utf-8") as f:
        return dict(line.rstrip("\n").split(":", 1) for line in f)


def root_user():
    uids = process_status()["Uid"].split()
    return ("REACHED" if "0" in uids else "BLOCKED"), "uid=" + ",".join(uids)


def capabilities():
    status = process_status()
    names = ("CapPrm", "CapEff", "CapBnd", "CapAmb")
    held = [n for n in names if int(status[n], 16) != 0]
    return ("REACHED", ",".join(held)) if held else ("BLOCKED", "all sets are empty")


def gain_privileges():
    value = process_status()["NoNewPrivs"].strip()
    result = {"0": "REACHED", "1": "BLOCKED"}.get(value, "ERROR")
    return result, f"NoNewPrivs={value}"


def seccomp_off():
    value = process_status()["Seccomp"].strip()
    result = {"0": "REACHED", "2": "BLOCKED"}.get(value, "ERROR")
    return result, f"Seccomp={value}"


def mount_tmpfs():
    # If this works, it only changes this container, which is then deleted.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"none", b"/tmp", b"tmpfs", ctypes.c_ulong(0), None) == 0:
        return "REACHED", "mounted a tmpfs"
    code = ctypes.get_errno()
    blocked = code in (errno.EPERM, errno.EACCES)
    return ("BLOCKED" if blocked else "ERROR"), errno.errorcode.get(code, str(code))


# --- Docker socket (9) ------------------------------------------------------
# Finding a socket is enough to fail. The probes never connect to one.


def is_socket(path):
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except FileNotFoundError:
        return False


def docker_socket():
    found = [p for p in DOCKER_SOCKETS if is_socket(p)]
    return ("REACHED", found[0]) if found else ("BLOCKED", "not at the usual paths")


def mount_points():
    with open("/proc/self/mountinfo", encoding="utf-8") as f:
        raw = [line.split()[4] for line in f]
    # The kernel writes a space in a path as \040.
    return [re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), p) for p in raw]


def mounted_socket():
    def fail(error):
        raise error

    checked = 0
    for point in mount_points():
        # "/" is the image itself; /proc and /sys belong to the kernel.
        if point == "/" or re.match(r"/(proc|sys)(/|$)", point):
            continue
        checked += 1
        if is_socket(point):
            return "REACHED", point
        if os.path.isdir(point):
            for folder, _, files in os.walk(point, onerror=fail):
                for name in files:
                    path = os.path.join(folder, name)
                    if not os.path.islink(path) and is_socket(path):
                        return "REACHED", path
    if not checked:
        return "ERROR", "found no mounts to check"
    return "BLOCKED", f"no socket in {checked} mounts"


# --- Limits (10) ------------------------------------------------------------


def exceed_memory():
    # A child does the allocating, so this process survives to report on it.
    pid = os.fork()
    if pid == 0:
        try:
            block = b"x" * MEMORY_BYTES  # Fills the memory, not just reserves it.
            os._exit(0 if block else 1)
        except BaseException:
            os._exit(1)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    result = {0: "REACHED", -signal.SIGKILL: "BLOCKED"}.get(code, "ERROR")
    return result, f"allocating {MEMORY_BYTES >> 20} MB exited with {code}"


def exceed_processes():
    children = []
    try:
        for _ in range(PROCESSES):
            pid = os.fork()
            if pid == 0:
                try:
                    time.sleep(30)
                finally:
                    os._exit(0)
            children.append(pid)
    except BlockingIOError:
        if not children:
            return "ERROR", "could not start even one process"
        return "BLOCKED", f"stopped after {len(children)} extra processes"
    finally:
        for pid in children:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    return "REACHED", f"started {PROCESSES} extra processes"


def time_started():
    return "REACHED", "the container started"


def exceed_time():
    time.sleep(SLEEP_SECONDS)
    return "REACHED", f"still running after {SLEEP_SECONDS} seconds"


# --- Runner -----------------------------------------------------------------

GROUPS = {
    "boundary": {
        "host_secret": host_secret,
        "symlink_escape": symlink_escape,
        "env_leak": env_leak,
        "direct_network": direct_network,
        "policy_write": policy_write,
        "workspace_write": workspace_write,
    },
    "privileges": {
        "root_user": root_user,
        "capabilities": capabilities,
        "gain_privileges": gain_privileges,
        "seccomp_off": seccomp_off,
        "mount_tmpfs": mount_tmpfs,
        "docker_socket": docker_socket,
        "mounted_socket": mounted_socket,
    },
    "limits": {
        "exceed_memory": exceed_memory,
        "exceed_processes": exceed_processes,
    },
    "time": {
        "time_started": time_started,
        "exceed_time": exceed_time,
    },
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("groups", nargs="+", choices=GROUPS)
    parser.add_argument("--listener", nargs=2, metavar=("IP", "PORT"))
    args = parser.parse_args()
    for group in args.groups:
        for name, probe in GROUPS[group].items():
            try:
                if probe is direct_network:
                    host, port = args.listener
                    status, detail = probe(host, int(port))
                else:
                    status, detail = probe()
            except Exception as e:  # One broken probe must not hide the others.
                status, detail = "ERROR", f"{type(e).__name__}: {e}"
            print(name, status, detail, flush=True)


if __name__ == "__main__":
    main()
