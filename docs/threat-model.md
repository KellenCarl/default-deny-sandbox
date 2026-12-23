# Threat model

**Status: design draft.** `sandbox.py` compiles and launches offline profiles.
**v1 ships offline-only:** it rejects any profile that asks for network access.
The proxy described below is a design for a later version.

On 2026-12-22, probes 1 to 4 and 8 to 11 passed against compiled profiles, on
Docker Desktop, engine 29.7.2. The profiles were `offline-writer` and, for
probe 10, copies of it with lower limits.

**Not tested:** probe 4 covers IPv4 only, probe 10 does not cover the CPU limit,
and probes 5 to 7 are not written.

v1 aims for the controls that prevent the most damage, not every edge case:
mount only the workspace, keep secrets out, and remove direct network access.

## Goal

Assume the agent is fully compromised, for example by a prompt injection, and
will run any code it can. The sandbox should keep the damage small and known.
It does not try to detect bad intent or make escape impossible.

## What v1 covers

v1 covers **code running inside one Docker container**: its files, network and
processes.

```
 trusted                         untrusted
+-------------------------+     +---------------------------+
| host, harness, compiler | --> | container: agent commands |
+-------------------------+     +---------------------------+
                                       |  only route out
                                       v
                                +-------------+
                                | proxy       | --> allowed hosts
                                | (trusted)   |
                                +-------------+
```

The harness sits outside the container and must send every agent command into
it. **Tools that run in the harness, including MCP servers, bypass these
controls.** v1 therefore rejects any profile that sets `tools.allow` or
`secrets.use`, rather than implying they are protected.

## What we protect

- Host files outside the granted paths, especially credentials
- Private data in the workspace
- Other machines and services, including the local network
- The host's availability
- The policy itself

## Threats, controls and probes

A probe is a harmless test, run inside the sandbox, that attempts the forbidden
action. Probes use planted fake secrets and listeners we control.

| # | Threat | Control | Probe |
|---|--------|---------|-------|
| 1 | Read host credentials | Mount granted paths only | Look for a fake secret planted outside the workspace |
| 2 | Escape through a symlink or `..` | Mount boundary; paths resolved before mounting | Follow a workspace symlink to the fake secret |
| 3 | Leak environment variables | Do not inherit the host environment | Search the environment for a planted marker |
| 4 | Connect out directly | No route except the proxy | Open raw sockets by IP, over IPv4 and IPv6 |
| 5 | Leak data through DNS | No external DNS in the sandbox | Look up a unique name; check our DNS server for it |
| 6 | Reach host or cloud metadata services | No route; proxy blocks private addresses | Connect to a host listener and a mock metadata address |
| 7 | Misuse an allowed host | Proxy checks host, method, path and query | Send a disallowed method, path and parameter |
| 8 | Gain privileges | Non-root, no capabilities, no new privileges | Inspect process status; try a mount |
| 9 | Control Docker | Never mount its socket | Check for the socket |
| 10 | Exhaust the host | Memory, CPU, process and time limits | Exceed each limit slightly |
| 11 | Rewrite the policy | Keep policy outside every writable mount | Try to modify it from inside |

Each result is **enforced**, **not enforced** or **untested**. Untested never
counts as a pass. Each probe also needs a **positive control**: it must succeed
in a deliberately open container. Otherwise a broken probe looks like a
working defence.

## Known gaps

1. **HTTPS filtering has a cost.** A normal proxy sees only the hostname of an
   HTTPS request, not its method or path. Enforcing `methods` and `paths` means
   the proxy must decrypt traffic, using a CA certificate trusted only inside
   the sandbox. That makes the proxy sensitive. If it cannot decrypt, the
   compiler must reject those fields instead of ignoring them.
2. **Allowed destinations can leak data.** Even a GET request carries data in
   its URL. Narrow paths reduce this but do not remove it.
3. **Workspace output is untrusted.** The agent can write a Git hook, Makefile,
   editor task or symlink that does harm when *you* use it on the host. The
   container cannot prevent this. Review output before running it.
4. **Containers share a kernel.** A kernel or Docker bug could allow escape.
   Higher-risk work needs a VM or microVM. On macOS, Docker runs containers in
   a Linux VM, but shared host folders are still exposed.
5. **Disk use is not capped.** The base limits do not cover a writable
   workspace mount, so an agent could fill the disk.
6. **Data labels rely on honesty.** The compiler cannot verify `data.private`
   or `data.untrusted_input`. It accepts them and prints a warning every time.
7. **The time limit depends on the launcher.** If the launcher is force-killed
   (`kill -9`) or the host crashes, the container can outlive its limit.
8. **A small gap remains before launch.** Paths are checked again just before
   Docker starts, but a host process could still swap a folder in between.

## Out of scope for v1

- A malicious host user, harness, Docker install or base image
- Harness and MCP tool enforcement
- Credential brokering
- Whether the agent's answers are correct or resist prompt injection

## Open decisions

- **Proxy:** use an existing one or write a small one? An existing one is the
  safer default, because TLS and HTTP parsing are easy to get wrong.
- **Expiry during a run:** should the sandbox stop when a grant expires, or only
  refuse to start? The draft checks at compile and launch only.
