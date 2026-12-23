#!/usr/bin/env python3
"""Compile a sandbox profile into `docker run` arguments, then launch it.

Usage:
  sandbox.py PROFILE --project-root DIR --image IMAGE [--dry-run]
             [--interactive] -- COMMAND [ARG ...]

--dry-run prints the full docker command and never contacts Docker.

Exit codes: 120 = profile rejected, 121 = launch problem, 124 = time limit
reached, 2 = bad usage. Anything else comes from Docker or the command.

Every unsupported or unrecognised setting is an error. See docs/threat-model.md.
"""

import argparse
import json
import math
import os
import pwd
import re
import secrets
import shlex
import signal
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

EXIT_REJECTED = 120
EXIT_LAUNCH = 121
EXIT_TIME_LIMIT = 124

TOOL_DIR = Path(__file__).resolve().parent
BASE_PROFILE = TOOL_DIR / "profiles" / "base" / "deny-all.yaml"
BASE_NAME = "base/deny-all@1.0"
MAX_PROFILE_BYTES = 64 * 1024
MAX_YAML_DEPTH = 20  # PyYAML gets extremely slow on deeply nested input.

NEEDS_REASON = ["process.exec", "network.egress", "secrets.use", "tools.allow"]
UNSUPPORTED = {
    "network.egress": "there is no proxy yet",
    "secrets.use": "not supported in v1",
    "tools.allow": "not supported in v1",
}

# The base profile must say exactly this. The Docker flags below implement it,
# so a base that says anything else would describe a sandbox we do not build.
EXPECTED_BASE = {
    "schema": 1,
    "kind": "base",
    "name": "deny-all",
    "version": "1.0",
    "capabilities": {
        "files.read": [],
        "files.write": [],
        "process.exec": False,
        "network.egress": [],
        "secrets.use": [],
        "tools.allow": [],
    },
    "invariants": {
        "run_as_root": False,
        "root_filesystem": "read-only",
        "linux_capabilities": [],
        "no_new_privileges": True,
        "privileged": False,
        "seccomp": "docker-default",
        "host_namespaces": False,
        "container_runtime_socket": False,
        "inherit_host_environment": False,
        "direct_network_route": False,
        "external_dns": False,
    },
}
EXPECTED_VALIDATION = {
    "unknown_key": "error",
    "unsupported_grant": "error",
    "expired_grant": "error",
    "hidden_home_entry": "error",
    "require_reason_and_expiry": NEEDS_REASON,
    # Cannot trigger while network.egress is rejected.
    "risky_combinations": [
        {
            "id": "exfiltration-path",
            "when_all": ["data.private", "data.untrusted_input", "network.egress"],
            "action": "require_acceptance",
        }
    ],
}
# The base may forbid more than this, but not less.
MINIMUM_FORBIDDEN = {
    "/", "~", "~/.ssh", "~/.aws", "~/.config", "~/.docker", "~/Library",
    "/var/run/docker.sock",
}

# Limit name -> must it be a whole number?
LIMITS = {
    "memory_mb": True,
    "cpus": False,
    "processes": True,
    "tmp_mb": True,
    "runtime_minutes": False,
}


class ProfileError(Exception):
    """The profile, or a path it grants, is not acceptable."""


class LaunchError(Exception):
    """Docker or the host is not in a state we can launch safely in."""


# --- Strict YAML ------------------------------------------------------------


class StrictLoader(yaml.SafeLoader):
    """Safe loader that also rejects duplicate, merge and non-text keys."""

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            line = key_node.start_mark.line + 1
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ProfileError(f"line {line}: merge keys are not allowed")
            if key_node.tag != "tag:yaml.org,2002:str":
                raise ProfileError(f"line {line}: keys must be plain text")
            key = key_node.value
            if key in result:
                raise ProfileError(f"line {line}: duplicate key {key!r}")
            result[key] = self.construct_object(value_node, deep=True)
        return result


def parse_yaml(text):
    documents = depth = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            line = event.start_mark.line + 1
            if isinstance(event, yaml.AliasEvent):
                raise ProfileError(f"line {line}: aliases are not allowed")
            if getattr(event, "anchor", None) is not None:
                raise ProfileError(f"line {line}: anchors are not allowed")
            if getattr(event, "tag", None) is not None:
                raise ProfileError(f"line {line}: explicit tags are not allowed")
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
            if isinstance(event, yaml.CollectionStartEvent):
                depth += 1
            elif isinstance(event, yaml.CollectionEndEvent):
                depth -= 1
            if depth > MAX_YAML_DEPTH:
                raise ProfileError(f"line {line}: nested too deeply")
        if documents != 1:
            raise ProfileError(f"expected one YAML document, found {documents}")
        return yaml.load(text, Loader=StrictLoader)
    except (yaml.YAMLError, ValueError, RecursionError) as e:
        # ValueError covers impossible dates such as 2027-02-30.
        raise ProfileError(f"invalid YAML: {e}") from e


def load_file(path):
    try:
        if not path.is_file():
            raise ProfileError(f"not a regular file: {path}")
        with open(path, "rb") as f:
            raw = f.read(MAX_PROFILE_BYTES + 1)
    except OSError as e:
        raise ProfileError(f"cannot read {path}: {e.strerror}") from e
    if len(raw) > MAX_PROFILE_BYTES:
        raise ProfileError(f"{path} is too large")
    try:
        return parse_yaml(raw.decode("utf-8"))
    except UnicodeDecodeError as e:
        raise ProfileError(f"{path} is not UTF-8") from e


# --- Value checks -----------------------------------------------------------
# type() is compared directly because isinstance(True, int) is true, True == 1,
# and a datetime is also a date.


def same_value(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(same_value(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(map(same_value, a, b))
    return a == b


def require_exact(value, expected, where):
    if not same_value(value, expected):
        raise ProfileError(f"{where} must be {expected!r}")


def require_keys(value, where, required, optional=()):
    if type(value) is not dict:
        raise ProfileError(f"{where} must be a mapping")
    unknown = sorted(set(value) - set(required) - set(optional))
    if unknown:
        raise ProfileError(f"{where}: unknown key {unknown[0]!r}")
    missing = sorted(set(required) - set(value))
    if missing:
        raise ProfileError(f"{where}: missing key {missing[0]!r}")


def require_list(value, where):
    if type(value) is not list or not value:
        raise ProfileError(f"{where} must be a non-empty list")


def require_text(value, where):
    if type(value) is not str or not value.strip():
        raise ProfileError(f"{where} must be non-empty text")


def require_number(value, where, whole):
    if type(value) is not int and (whole or type(value) is not float):
        kind = "a whole number" if whole else "a number"
        raise ProfileError(f"{where} must be {kind}")
    if type(value) is float and not math.isfinite(value):
        raise ProfileError(f"{where} must be finite")
    if value <= 0:
        raise ProfileError(f"{where} must be above zero")


def today():
    """Current UTC date. There is deliberately no option to override it."""
    return datetime.now(timezone.utc).date()


def check_expiry(value, where, max_days):
    if type(value) is not date:
        raise ProfileError(f"{where} must be a date such as 2030-01-31")
    days = (value - today()).days
    if days <= 0:  # A grant stops working at the start of its expiry date.
        raise ProfileError(f"{where}: expired on {value}")
    if days > max_days:
        raise ProfileError(f"{where}: {value} is more than {max_days} days away")


# --- Paths ------------------------------------------------------------------


def home_dir():
    """The real home folder, even if HOME is unset or changed."""
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def same_file(a, b):
    """Compare files, not spelling: macOS treats .SSH and .ssh as one folder."""
    try:
        return os.path.samefile(a, b)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as e:  # If we cannot tell, do not assume it is safe.
        raise ProfileError(f"cannot check {a} against {b}: {e.strerror}") from e


def is_within(path, folder):
    """True if path is folder, or anywhere inside it."""
    return any(same_file(p, folder) for p in (path, *path.parents))


def spellings(path):
    """A path as written and with symlinks followed. Neither has to exist."""
    return {Path(os.path.abspath(path)), Path(os.path.realpath(path))}


def exposes(source, target):
    """True if mounting source would expose target.

    Works if target does not exist yet, because its existing parents are
    compared too.
    """
    return any(is_within(p, source) for p in spellings(target))


def is_inside(source, target):
    return any(is_within(source, p) for p in spellings(target))


def in_hidden_home_entry(source, home):
    """True if source is, or is inside, something like ~/.kube or ~/.netrc."""
    return any(
        p.name.startswith(".") and same_file(p.parent, home)
        for p in (source, *source.parents)
    )


def policy_paths(profile_path):
    """Everything that decides or tests what the sandbox may do."""
    return [
        profile_path,
        TOOL_DIR / "sandbox.py",
        TOOL_DIR / "run-probes.sh",
        TOOL_DIR / "profiles",
        TOOL_DIR / "probes",
        TOOL_DIR / "tests",
        # Changing Python or PyYAML would change the compiler.
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(yaml.__file__).parent,
    ]


def reject_sockets(source):
    """A Unix socket is a way to talk to a host program, so never mount one."""

    def fail(error):
        raise ProfileError(f"cannot inspect {error.filename}: {error.strerror}")

    def check(path):
        try:
            mode = os.lstat(path).st_mode
        except FileNotFoundError:
            return  # Removed while we were looking.
        except OSError as e:
            fail(e)
        if stat.S_ISSOCK(mode):
            raise ProfileError(f"grant contains a socket: {path}")

    check(source)
    if not source.is_dir():
        return
    for folder, _, files in os.walk(source, onerror=fail):
        for name in files:
            check(os.path.join(folder, name))


@dataclass(frozen=True)
class Mount:
    source: Path
    target: str
    writable: bool
    file_id: tuple  # Device and inode, to notice a swapped folder.


def resolve_mount(text, where, root, writable, forbidden, policy):
    require_text(text, where)
    if text != text.strip() or text.startswith(("/", "~")):
        raise ProfileError(f"{where} must be relative to the project root")
    relative = Path(text)
    if ".." in relative.parts:
        raise ProfileError(f"{where} must not contain '..'")

    declared = root / relative
    try:
        source = declared.resolve(strict=True)
        info = source.stat()
    except (OSError, RuntimeError) as e:
        raise ProfileError(f"{where}: cannot resolve {text!r}") from e
    # The root is already resolved, so any difference is a symlink.
    if source != declared:
        raise ProfileError(f"{where} must not pass through a symlink")
    # Docker reads --mount as CSV, so these could smuggle in extra options.
    if any(c in ',"' or not c.isprintable() for c in str(source)):
        raise ProfileError(f"{where}: path has a comma, quote or control character")
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        raise ProfileError(f"{where} must be a normal file or folder")

    for entry, path in forbidden:
        # Everything is inside "/", and most projects are inside "~". For those
        # two, block only the folder itself and its parents.
        if exposes(source, path) or (entry not in ("/", "~") and is_inside(source, path)):
            raise ProfileError(f"{where}: {text!r} overlaps forbidden path {entry}")
    if in_hidden_home_entry(source, home_dir()):
        raise ProfileError(f"{where}: {text!r} is in a hidden file or folder in ~")
    if writable:
        for path in policy:
            if exposes(source, path) or is_inside(source, path):
                raise ProfileError(f"{where}: {text!r} would make {path} writable")
    reject_sockets(source)

    target = "/project" if relative == Path(".") else f"/project/{relative.as_posix()}"
    return Mount(source, target, writable, (info.st_dev, info.st_ino))


# --- Compiler ---------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    name: str
    flags: tuple
    mounts: tuple
    runtime_minutes: float
    labels: tuple  # Accepted but not enforced.


def load_base():
    base = load_file(BASE_PROFILE)
    require_keys(base, "base", [*EXPECTED_BASE, "limits", "validation"])
    for key, expected in EXPECTED_BASE.items():
        require_exact(base[key], expected, f"base {key}")

    require_keys(base["limits"], "base limits", LIMITS)
    for key, whole in LIMITS.items():
        require_number(base["limits"][key], f"base limits.{key}", whole)

    rules = base["validation"]
    extra = ["max_grant_days", "forbidden_mounts"]
    require_keys(rules, "base validation", [*EXPECTED_VALIDATION, *extra])
    for key, expected in EXPECTED_VALIDATION.items():
        require_exact(rules[key], expected, f"base validation.{key}")
    require_number(rules["max_grant_days"], "base max_grant_days", True)

    require_list(rules["forbidden_mounts"], "base forbidden_mounts")
    for entry in rules["forbidden_mounts"]:
        require_text(entry, "base forbidden_mounts entry")
        if entry != "~" and not entry.startswith(("/", "~/")):
            raise ProfileError("base forbidden_mounts must start with / or ~/")
    missing = sorted(MINIMUM_FORBIDDEN - set(rules["forbidden_mounts"]))
    if missing:
        raise ProfileError(f"base forbidden_mounts is missing {missing[0]}")
    return base


def compile_limits(limits, ceilings):
    require_keys(limits, "limits", [], LIMITS)
    result = dict(ceilings)
    for key, value in limits.items():
        require_number(value, f"limits.{key}", LIMITS[key])
        if value > ceilings[key]:
            raise ProfileError(f"limits.{key} is above the ceiling of {ceilings[key]}")
        result[key] = value
    return result


def compile_mounts(allow, root, forbidden, policy):
    mounts = []
    for capability, writable in (("files.read", False), ("files.write", True)):
        if capability not in allow:
            continue
        require_list(allow[capability], capability)
        for i, grant in enumerate(allow[capability]):
            where = f"{capability}[{i}]"
            require_keys(grant, where, ["path"])
            mount = resolve_mount(
                grant["path"], f"{where}.path", root, writable, forbidden, policy
            )
            for other in mounts:
                if is_within(mount.source, other.source) or is_within(
                    other.source, mount.source
                ):
                    raise ProfileError(f"{where} overlaps another grant")
            mounts.append(mount)
    return tuple(mounts)


def docker_flags(limits, mounts):
    if os.getuid() == 0:
        raise ProfileError("run this as a normal user, not root")
    memory = f"{limits['memory_mb']}m"
    flags = [
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--network", "none",
        "--ipc", "private",
        "--cgroupns", "private",
        "--read-only",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={limits['tmp_mb']}m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--memory", memory,
        "--memory-swap", memory,
        "--cpus", str(limits["cpus"]),
        "--pids-limit", str(limits["processes"]),
        "--log-driver", "none",  # Endless output must not fill the host disk.
        "--workdir", "/project",
    ]
    for m in mounts:
        mode = "" if m.writable else ",readonly"
        flags += ["--mount", f"type=bind,src={m.source},dst={m.target}{mode}"]
    return tuple(flags)


def compile_profile(profile_path, project_root):
    """Check everything from scratch and return a Plan, or raise ProfileError."""
    base = load_base()
    rules = base["validation"]

    profile_path = Path(os.path.abspath(profile_path))
    profile = load_file(profile_path)
    # accepted_risks is rejected below, after egress, which is the more useful error.
    require_keys(
        profile, "profile",
        ["schema", "kind", "name", "extends", "data", "allow"],
        ["limits", "accepted_risks"],
    )
    require_exact(profile["schema"], 1, "schema")
    require_exact(profile["kind"], "sandbox", "kind")
    require_exact(profile["extends"], BASE_NAME, "extends")
    name = profile["name"]
    if type(name) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name):
        raise ProfileError("name must be lowercase letters, digits and hyphens")
    if profile_path.name != f"{name}.yaml":
        raise ProfileError(f"name {name!r} does not match file {profile_path.name!r}")

    data = profile["data"]
    require_keys(data, "data", ["private", "untrusted_input"])
    for key, value in data.items():
        if type(value) is not bool:
            raise ProfileError(f"data.{key} must be true or false")
    labels = tuple((key, data[key]) for key in sorted(data))

    allow = profile["allow"]
    require_keys(allow, "allow", [], EXPECTED_BASE["capabilities"])
    for capability, why in UNSUPPORTED.items():
        if capability in allow:
            raise ProfileError(f"{capability} is not supported: {why}")
    if "accepted_risks" in profile:
        raise ProfileError("accepted_risks has nothing to accept without egress")

    if "process.exec" not in allow:
        raise ProfileError("process.exec is not granted, so nothing can run")
    grant = allow["process.exec"]
    require_keys(grant, "process.exec", ["enabled", "reason", "expires"])
    require_exact(grant["enabled"], True, "process.exec.enabled")
    require_text(grant["reason"], "process.exec.reason")
    check_expiry(grant["expires"], "process.exec.expires", rules["max_grant_days"])

    try:
        root = Path(project_root).resolve(strict=True)
    except (OSError, RuntimeError) as e:
        raise ProfileError("the project root does not exist") from e
    if not root.is_dir():
        raise ProfileError("the project root is not a folder")
    home = home_dir()
    forbidden = [
        (entry, home / entry[2:] if entry.startswith("~") else Path(entry))
        for entry in rules["forbidden_mounts"]
    ]
    mounts = compile_mounts(allow, root, forbidden, policy_paths(profile_path))
    limits = compile_limits(profile.get("limits", {}), base["limits"])
    return Plan(
        name, docker_flags(limits, mounts), mounts, limits["runtime_minutes"], labels
    )


def docker_command(plan, container, image, command, interactive):
    return [
        "docker", "run", "--rm", "--name", container,
        "--pull", "never",
        *(["--interactive"] if interactive else []),
        *plan.flags,
        # Set explicitly, so the image cannot wrap or replace the command.
        "--entrypoint", command[0],
        image, *command[1:],
    ]


# --- Launcher ---------------------------------------------------------------


def docker(*args):
    """Run a short Docker command. Returns its output, or None if it failed."""
    try:
        result = subprocess.run(
            ["docker", *args], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def check_client_config():
    """Docker can add proxy variables to every container from its own config."""
    folder = os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker"
    path = Path(folder) / "config.json"
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return
    except (OSError, ValueError) as e:
        raise LaunchError(f"cannot read Docker's config at {path}") from e
    if type(config) is not dict or config.get("proxies"):
        raise LaunchError(f"{path} would add proxy variables to the container")


def check_engine():
    # On a remote engine, mounts would use that machine's files, not the ones
    # we checked.
    endpoint = docker(
        "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"
    )
    if endpoint is None:
        raise LaunchError("cannot inspect the Docker context")
    if not endpoint.strip().startswith("unix://"):
        raise LaunchError("Docker must be local, over a unix:// socket")

    try:
        info = json.loads(docker("info", "--format", "{{json .}}") or "")
    except ValueError as e:
        raise LaunchError("Docker is not running or not reachable") from e
    if type(info) is not dict or info.get("ServerErrors"):
        raise LaunchError("Docker is not running or not reachable")
    if info.get("OSType") != "linux":
        raise LaunchError("Docker must run Linux containers")

    options = info.get("SecurityOptions") or []
    if not any(
        o in ("name=seccomp,profile=builtin", "name=seccomp,profile=default")
        for o in options
    ):
        raise LaunchError("Docker's built-in seccomp profile is not active")
    # Docker only warns when it cannot apply a limit, so check first.
    for key in ("MemoryLimit", "SwapLimit", "CpuCfsPeriod", "CpuCfsQuota", "PidsLimit"):
        if info.get(key) is not True:
            raise LaunchError(f"this Docker engine does not support {key}")


def preflight(image):
    check_client_config()
    check_engine()
    if docker("image", "inspect", image) is None:
        raise LaunchError(f"image not found locally; try: docker pull {image}")


def remove_container(container):
    """Force-remove the container and confirm that it is gone."""
    for _ in range(3):
        docker("rm", "--force", container)
        names = docker(
            "ps", "--all", "--filter", f"name={container}", "--format", "{{.Names}}"
        )
        if names is not None and container not in names.split():
            return True
    return False


def stop_client(client):
    """Kill the docker client. Returns False if it is still running."""
    try:
        client.kill()
    except OSError:
        pass  # It may still be about to exit by itself.
    try:
        client.wait(timeout=5)
    except subprocess.TimeoutExpired:
        return False
    return True


def run_container(command, container, minutes, interactive):
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def stop(number, _frame):
        raise SystemExit(128 + number)

    for s in signals:
        signal.signal(s, stop)
    client = None
    try:
        client = subprocess.Popen(
            command, stdin=None if interactive else subprocess.DEVNULL
        )
        code = client.wait(timeout=minutes * 60)
        return code if code >= 0 else 128 - code
    except subprocess.TimeoutExpired:
        print(f"Time limit of {minutes} minutes reached.", file=sys.stderr)
        return EXIT_TIME_LIMIT
    except OSError as e:
        raise LaunchError(f"cannot start docker: {e.strerror}") from e
    finally:
        # A second Ctrl-C must not interrupt the cleanup.
        for s in signals:
            signal.signal(s, signal.SIG_IGN)
        if client is not None:
            # Stop the client first, so it cannot start the container later. If
            # that fails, still remove the container, which also ends the client.
            stopped = stop_client(client)
            removed = remove_container(container)
            if not removed or not (stopped or stop_client(client)):
                raise LaunchError(
                    f"could not confirm removal; run: docker rm -f {container}"
                )


def launch(profile_path, project_root, image, command, interactive, container, plan):
    preflight(image)
    # Repeat every check last, in case a path or the date changed meanwhile.
    if compile_profile(profile_path, project_root) != plan:
        raise ProfileError("the profile or a granted path changed before launch")
    return run_container(
        docker_command(plan, container, image, command, interactive),
        container, plan.runtime_minutes, interactive,
    )


# --- Command line -----------------------------------------------------------


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="sandbox.py",
        usage="%(prog)s PROFILE --project-root DIR --image IMAGE "
        "[--dry-run] [--interactive] -- COMMAND [ARG ...]",
        allow_abbrev=False,
    )
    parser.add_argument("profile")
    parser.add_argument("--project-root", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--dry-run", action="store_true", help="print, do not launch")
    parser.add_argument("--interactive", action="store_true", help="pass stdin through")
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:split])
    args.command = argv[split + 1:]
    if not args.command or not args.command[0]:
        parser.error("put the command to run after --")
    if not args.project_root.strip():  # Otherwise it means the current folder.
        parser.error("--project-root is empty")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]*", args.image):
        parser.error("invalid image name")
    return args


def main(argv):
    args = parse_args(argv)
    try:
        plan = compile_profile(args.profile, args.project_root)
        for key, value in plan.labels:
            print(
                f"WARNING: data.{key} is declared as {str(value).lower()}, but it "
                "is NOT enforced and cannot be verified.",
                file=sys.stderr,
            )
        container = f"sandbox-{plan.name}-{secrets.token_hex(4)}"
        if args.dry_run:
            print(shlex.join(docker_command(
                plan, container, args.image, args.command, args.interactive
            )))
            print(
                f"Dry run: nothing launched. The launcher would stop this after "
                f"{plan.runtime_minutes} minutes.",
                file=sys.stderr,
            )
            return 0
        return launch(
            args.profile, args.project_root, args.image, args.command,
            args.interactive, container, plan,
        )
    except ProfileError as e:
        print(f"REJECTED: {e}", file=sys.stderr)
        return EXIT_REJECTED
    except LaunchError as e:
        print(f"Launch error: {e}", file=sys.stderr)
        return EXIT_LAUNCH


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
