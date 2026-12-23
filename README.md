# default-deny-sandbox

Run commands from an AI agent in a locked-down Docker container. You write a
short YAML profile listing what the agent may touch. Everything else is off.

- **Files:** only the host files and folders you grant are visible.
- **Network:** none. v1 is offline-only and rejects profiles that ask for access.
- **Secrets:** your environment variables are not passed in.
- **Privileges:** non-root, no Linux capabilities, read-only system files.
- **Limits:** memory, CPU, processes and running time.

`sandbox.py` checks the profile, turns it into a `docker run` command and
launches it. A setting it cannot enforce is an error, not a silent gap. The
only exceptions are the two `data` labels, which always print a warning.

**Status: early draft.** The sandbox has been tested only on macOS with Docker
Desktop (engine 29.7.2) and Python 3.14. The unit tests also pass on Linux with
Python 3.11, 3.14 and 3.15. See the [threat model](docs/threat-model.md) for the
design and current test status, and [SECURITY.md](SECURITY.md) to report a
problem.

> **Will an agent edit this project?** Then don't run the tool from the copy the
> agent edits. See [Keep the tool out of the agent's reach](#keep-the-tool-out-of-the-agents-reach).

## Quick start (about 5 minutes)

You need Docker, running locally with Linux containers, and Python 3.11 or
newer.

```sh
git clone https://github.com/KellenCarl/default-deny-sandbox.git
cd default-deny-sandbox
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
docker pull python:3.13-slim
mkdir -p ~/sandbox-demo/workspace
```

**1. See the command without running it.** `--dry-run` never contacts Docker.

```sh
venv/bin/python sandbox.py profiles/offline-writer.yaml \
  --project-root ~/sandbox-demo --image python:3.13-slim --dry-run \
  -- python -c 'print("hi")'
```

If the profile is rejected as expired, change its `expires` date to one within
the next 90 days.

**2. Run something that is allowed.** This writes a file you can then see in
`~/sandbox-demo/workspace`:

```sh
venv/bin/python sandbox.py profiles/offline-writer.yaml \
  --project-root ~/sandbox-demo --image python:3.13-slim \
  -- python -c 'open("/project/workspace/hello.txt", "w").write("hi")'
```

**3. Try something that is not.** This should fail with a network error:

```sh
venv/bin/python sandbox.py profiles/offline-writer.yaml \
  --project-root ~/sandbox-demo --image python:3.13-slim \
  -- python -c 'import socket; socket.create_connection(("1.1.1.1", 443), 3)'
```

**4. Test the sandbox on your machine.** This takes about 20 seconds:

```sh
bash run-probes.sh
```

### Using it with an agent

Your agent harness must send **every** command through `sandbox.py`. Anything it
runs another way, including MCP servers, is not sandboxed.

Each launch runs one command in a new container. Only files in writable grants
are kept. There is no network, so the image must already contain the tools the
agent needs.

## Example output

The dry run from step 1, with line breaks added and the path shortened:

```
WARNING: data.private is declared as true, but it is NOT enforced and cannot be verified.
WARNING: data.untrusted_input is declared as true, but it is NOT enforced and cannot be verified.
docker run --rm --name sandbox-offline-writer-773c672a --pull never
  --user 503:20 --network none --ipc private --cgroupns private --read-only
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m
  --cap-drop ALL --security-opt no-new-privileges
  --memory 1024m --memory-swap 1024m --cpus 1 --pids-limit 128
  --log-driver none --workdir /project
  --mount type=bind,src=/.../sandbox-demo/workspace,dst=/project/workspace
  --entrypoint python python:3.13-slim -c 'print("hi")'
Dry run: nothing launched. The launcher would stop this after 30 minutes.
```

A profile that asks for something unsupported:

```
REJECTED: network.egress is not supported: there is no proxy yet
```

The results table from a real run of `run-probes.sh` on 2026-12-22, on Docker
Desktop, engine 29.7.2:

```
#   PROBE             CONTROL   LOCKED    RESULT
1   host_secret       REACHED   BLOCKED   ENFORCED
2   symlink_escape    REACHED   BLOCKED   ENFORCED
3   env_leak          REACHED   BLOCKED   ENFORCED
4   direct_network    REACHED   BLOCKED   ENFORCED
5   root_user         REACHED   BLOCKED   ENFORCED
6   capabilities      REACHED   BLOCKED   ENFORCED
7   gain_privileges   REACHED   BLOCKED   ENFORCED
8   seccomp_off       REACHED   BLOCKED   ENFORCED
9   mount_tmpfs       REACHED   BLOCKED   ENFORCED
10   docker_socket     REACHED   BLOCKED   ENFORCED
11   mounted_socket    REACHED   BLOCKED   ENFORCED
12  exceed_memory     REACHED   BLOCKED   ENFORCED
13  exceed_processes  REACHED   BLOCKED   ENFORCED
14  exceed_time       REACHED   BLOCKED   ENFORCED
15  policy_write      REACHED   BLOCKED   ENFORCED
-   workspace_write   REACHED   REACHED   USABLE
```

Each probe tries something the sandbox should prevent. The control is a
deliberately weak container where the attempt must succeed. If it doesn't, the
result is `UNTESTED`, never a pass. The numbers match the threat model.

## What it does NOT protect against

- **Files the agent leaves behind.** It can plant a Git hook, Makefile, script or
  symlink that does harm when *you* use it. Review the workspace before running
  or opening anything in it.
- **Damage inside writable grants.** The agent can change or delete anything
  there, and can fill your disk. Keep a backup or use version control.
- **Private files you grant.** The agent can read them, and whatever your harness
  sends to a model provider leaves your machine.
- **Tools outside the container**, such as MCP servers and the harness itself.
- **Docker or kernel bugs.** Containers share a kernel. For hostile code, use a
  virtual machine.
- **A malicious image, or a compromised host.** Choose images you trust.
- **A launcher that is force-killed.** The container can then outlive its time
  limit.
- **Wrong labels.** `data.private` and `data.untrusted_input` can't be verified.

Passing probes show that specific attempts failed on one machine. They don't
prove that escape is impossible. Network controls such as DNS and metadata
services have no probes yet, and neither does the CPU limit.

## Keep the tool out of the agent's reach

**If you let an agent edit this project, run the tool from a separate copy that
the agent can't write to, including its `venv/`.** An agent that can change
`sandbox.py`, a profile, or a package in `venv/` controls its own sandbox.
Worse, those files run on your host, *outside* the container.

1. Clone the project a second time, outside every folder the agent can write to.
2. Create a new `venv/` inside that copy. Don't copy or link the agent's one.
3. Always launch from that copy, using its Python and its profiles.
4. Read the changes before you bring any of the agent's work into it.

If the agent also runs commands directly on your machine as you, a separate
folder is not enough, because it can write wherever you can. File permissions
don't help either, since it could change them back. Use a separate user account,
or make sure the agent's commands really do go through the sandbox.

`sandbox.py` refuses writable grants that overlap its own files, its Python or
the profile in use. It can't recognise other copies, so this doesn't replace the
steps above.

## Write a profile

Copy `profiles/offline-writer.yaml`. The filename must match `name`.

```yaml
schema: 1
kind: sandbox
name: my-agent                  # Saved as my-agent.yaml
extends: base/deny-all@1.0

data:                           # Required. Prints warnings; not enforced.
  private: true
  untrusted_input: true

allow:
  files.read:                   # Optional
    - path: ./reference
  files.write:                  # Optional
    - path: ./workspace
  process.exec:                 # Required, or nothing can run
    enabled: true
    reason: "Run the test suite"
    expires: 2027-03-01

limits:                         # Optional
  memory_mb: 1024
  runtime_minutes: 30
```

- **Paths** are relative to `--project-root` and must already exist. `./workspace`
  appears as `/project/workspace` in the container. Grants can't overlap, use
  `..` or pass through a symlink. Anything hidden at the top of your home folder,
  such as `~/.ssh` or `~/.netrc`, is always refused, so don't keep projects
  there. So is `~/Library`, and any folder containing a socket. Credentials
  stored anywhere else are not recognised.
- **Expiry** can be at most 90 days ahead. The grant stops working at 00:00 UTC
  on that date. A run that has already started is not stopped.
- **Limits** you leave out come from the base profile. You can lower them, but
  not go above it:

  | Limit | Base value |
  |---|---|
  | `memory_mb` | 2048 |
  | `cpus` | 2 |
  | `processes` | 256 |
  | `tmp_mb` | 256 |
  | `runtime_minutes` | 60 |

- **Not supported yet:** `network.egress`, `secrets.use` and `tools.allow` are
  rejected. `profiles/docs-writer.yaml` shows a planned network profile, and is
  rejected on purpose.

Check a new profile with `--dry-run` first.

## Exit codes

| Code | Meaning |
|---|---|
| 2 | Bad usage |
| 120 | Profile rejected |
| 121 | Docker is not in a safe state to launch, or cleanup could not be confirmed |
| 124 | Time limit reached |
| Other | From Docker or your command |

A command can also return one of these codes itself, so check the message too.

## Run the unit tests

```sh
venv/bin/python -m unittest discover -s tests
```

These never contact Docker. `run-probes.sh` does.

## Licence

[MIT](LICENSE)
