# Security policy

This is an early draft, maintained by one person in their spare time. Only the
latest commit on `main` is supported.

## Report a problem

Please report anything that weakens the sandbox **privately**, not in a public
issue: [report a vulnerability](https://github.com/KellenCarl/default-deny-sandbox/security/advisories/new).

Include the profile, the command, your operating system and your Docker version.
Use fake secrets, and remove personal paths from any output.

## What counts

- A container reaching files, variables, networks or privileges that its profile
  did not grant
- `sandbox.py` accepting a setting that it does not enforce
- A probe reporting `ENFORCED` when the control does not work

The README lists [what this does not protect against](README.md#what-it-does-not-protect-against).
Those are known limits, but reports that make one worse than described are
welcome. Report bugs in Docker itself to Docker.
