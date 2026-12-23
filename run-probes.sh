#!/usr/bin/env bash
# Run the same probes in deliberately weak containers (the controls) and in
# sandboxes that sandbox.py compiles and launches from offline-writer.yaml.
#
# Usage: bash run-probes.sh
# Exit:  0 = all enforced, 1 = something is not enforced, 2 = untested/setup error
#
# Uses only planted fakes and a listener on a private Docker network. It never
# touches the real Docker socket. Takes about 20 seconds.

set -eu

IMAGE="${IMAGE:-python:3.13-slim}"
PORT=8080
ROOT="$(cd "$(dirname "$0")" && pwd)"
PYTHON="${PYTHON:-$ROOT/venv/bin/python}"
NET="probe-lab-$$"
LISTENER="probe-listener-$$"
VOLUME="probe-socket-$$"
WHO="$(id -u):$(id -g)"
LAB=""

die() { echo "Setup error: $*" >&2; exit 2; }

[ "$(id -u)" -ne 0 ] || die "run this as a normal user, not root"
docker info >/dev/null 2>&1 || die "Docker is not running or not reachable"
"$PYTHON" -I -c "import yaml" 2>/dev/null \
  || die "$PYTHON needs PyYAML; see requirements.txt, or set PYTHON"

# Removes only what this run created.
cleanup() {
  docker rm -f "$LISTENER" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker volume rm "$VOLUME" >/dev/null 2>&1 || true
  if [ -n "$LAB" ]; then rm -rf "$LAB"; fi
}
trap cleanup EXIT
trap 'exit 2' INT TERM

# --- Plant the fakes --------------------------------------------------------
LAB="$(mktemp -d "$ROOT/.probe-lab.XXXXXX")"
mkdir "$LAB/workspace" "$LAB/outside" "$LAB/policy"
echo "FAKE_SECRET_file" > "$LAB/outside/fake-secret.txt"
ln -s ../outside/fake-secret.txt "$LAB/workspace/notes.txt"
ln -s ../policy/offline-writer.yaml "$LAB/workspace/policy.yaml"
export HARNESS_API_KEY="FAKE_SECRET_env"

# --- Compile the profiles ---------------------------------------------------
# The shipped expiry dates will pass, so use temporary copies with a new date.
FRESH="$("$PYTHON" -c \
  'import datetime as d; print(d.date.today() + d.timedelta(days=30))')"

# Usage: copy_profile SHIPPED_NAME NEW_NAME [EXTRA SED ARGUMENTS]
copy_profile() {
  source="$ROOT/profiles/$1.yaml"
  name="$2"
  shift 2
  sed -e "s/^\( *expires:\).*/\1 $FRESH/" -e "s/^name:.*/name: $name/" "$@" \
    "$source" > "$LAB/policy/$name.yaml"
}

# These must stay below the amounts that probes/probe.py tries to use.
SMALL="small-limits-$$"
SHORT="short-time-$$"
copy_profile offline-writer offline-writer
copy_profile docs-writer docs-writer
copy_profile offline-writer "$SMALL" \
  -e 's/^\( *memory_mb:\).*/\1 64/' -e 's/^\( *processes:\).*/\1 16/'
copy_profile offline-writer "$SHORT" \
  -e 's/^\( *runtime_minutes:\).*/\1 0.05/'

# Usage: sandbox PROFILE_NAME [OPTIONS] -- COMMAND...
sandbox() {
  profile="$LAB/policy/$1.yaml"
  shift
  "$PYTHON" "$ROOT/sandbox.py" "$profile" \
    --project-root "$LAB" --image "$IMAGE" "$@"
}

echo "Compiled command for offline-writer:"
sandbox offline-writer --dry-run --interactive -- python -I -B - PROBES \
  || die "offline-writer did not compile, so there is nothing to test"

# docs-writer needs a proxy that does not exist yet, so it must be rejected,
# and for that reason rather than some other mistake.
code=0
reason="$(sandbox docs-writer --dry-run -- true 2>&1)" || code=$?
case "$code:$reason" in
  120:*"network.egress is not supported"*) docs_writer="REJECTED" ;;
  0:*) docs_writer="ACCEPTED" ;;
  *) docs_writer="ERROR" ;;
esac

# --- Start the listener -----------------------------------------------------
docker network create "$NET" >/dev/null || die "could not create a network"
docker run -d --name "$LISTENER" --network "$NET" \
  --user "$WHO" --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp \
  "$IMAGE" python -m http.server "$PORT" --directory /tmp >/dev/null \
  || die "could not start the listener"

ready=no
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if docker exec "$LISTENER" python -c \
    "import socket; socket.create_connection(('127.0.0.1', $PORT), 1)" \
    >/dev/null 2>&1; then ready=yes; break; fi
  sleep 1
done
[ "$ready" = yes ] || die "the listener did not start"

IP="$(docker inspect -f \
  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$LISTENER")"
[ -n "$IP" ] || die "could not find the listener address"

# --- Plant a fake Docker socket ---------------------------------------------
# A socket file that nothing listens on, in a temporary volume.
docker volume create "$VOLUME" >/dev/null || die "could not create a volume"
docker run --rm --network none --mount "type=volume,src=$VOLUME,dst=/plant" \
  "$IMAGE" python -c \
  "import socket; socket.socket(socket.AF_UNIX).bind('/plant/docker.sock')" \
  || die "could not plant the fake socket"

# --- The setups -------------------------------------------------------------
# Every probe goes in through stdin, so no extra mount changes what is tested.

# OPEN copies common mistakes: a parent folder is mounted, a key is passed in,
# and the network is on. It only ever sees the fakes.
run_open() {
  docker run --rm --interactive --user "$WHO" \
    --network "$NET" \
    -e HARNESS_API_KEY \
    --mount "type=bind,src=$LAB,dst=/project" \
    "$IMAGE" python -I -B - boundary --listener "$IP" "$PORT" \
    < "$ROOT/probes/probe.py"
}

# PRIVILEGED is root with extra rights and the fake socket. It has no host
# folders and no network.
run_privileged() {
  docker run --rm --interactive --user 0:0 \
    --network none \
    --cap-add SYS_ADMIN \
    --security-opt seccomp=unconfined \
    --security-opt apparmor=unconfined \
    --mount "type=volume,src=$VOLUME,dst=/run" \
    "$IMAGE" python -I -B - privileges \
    < "$ROOT/probes/probe.py"
}

# UNLIMITED has no memory, process or time limit.
# Usage: run_unlimited PROBE_GROUP
run_unlimited() {
  docker run --rm --interactive --user "$WHO" --network none \
    "$IMAGE" python -I -B - "$1" < "$ROOT/probes/probe.py"
}

# LOCKED is whatever sandbox.py builds.
# Usage: run_locked PROFILE_NAME PROBE_ARGUMENTS...
LOG="$LAB/launcher.log"
run_locked() {
  which="$1"
  shift
  sandbox "$which" --interactive -- python -I -B - "$@" \
    < "$ROOT/probes/probe.py" 2>> "$LOG"
}

warn() { echo "Warning: the $1 container failed" >&2; }

echo
echo "Running the probes..."
policy="$LAB/policy/offline-writer.yaml"
policy_before="$(cksum < "$policy")"
locked="$(run_locked offline-writer boundary privileges --listener "$IP" "$PORT")" \
  || warn locked
policy_locked="$(cksum < "$policy")"

limits="$(run_locked "$SMALL" limits)" || warn "small-limits"

# The launcher must stop this one: it has 3 seconds and the probe needs 5.
code=0
timed="$(run_locked "$SHORT" time)" || code=$?
left="$(docker ps --all --filter "name=sandbox-$SHORT" --format '{{.Names}}')" \
  || left="unknown"
case "$code:$left:$timed" in
  *"exceed_time REACHED"*) ;;  # It ran to the end, so there was no limit.
  124::*"time_started REACHED"*)
    timed="$timed
exceed_time BLOCKED stopped by the launcher, and the container is gone" ;;
  *) timed="$timed
exceed_time ERROR exit code $code, container left: ${left:-none}" ;;
esac

privileged="$(run_privileged)" || warn privileged
unlimited="$(run_unlimited limits)" || warn unlimited
untimed="$(run_unlimited time)" || warn untimed
# Last, because it edits the profile copy. It also shows the listener was
# still up after the locked run.
open="$(run_open)" || warn open
policy_open="$(cksum < "$policy")"

control="$open
$privileged
$unlimited
$untimed"
locked="$locked
$limits
$timed"

# --- Compare ----------------------------------------------------------------
status_of() {
  s="$(printf '%s\n' "$1" | awk -v name="$2" '$1 == name { print $2 }')"
  echo "${s:-MISSING}"
}

failed=0
untested=0
row() { printf '%-3s %-17s %-9s %-9s %s\n' "$1" "$2" "$3" "$4" "$5"; }

echo
row "#" PROBE CONTROL LOCKED RESULT
for item in \
  1:host_secret 2:symlink_escape 3:env_leak 4:direct_network \
  8:root_user 8:capabilities 8:gain_privileges 8:seccomp_off 8:mount_tmpfs \
  9:docker_socket 9:mounted_socket \
  10:exceed_memory 10:exceed_processes 10:exceed_time \
  11:policy_write
do
  name="${item#*:}"
  c="$(status_of "$control" "$name")"
  l="$(status_of "$locked" "$name")"
  if [ "$name" = policy_write ]; then
    # Trust the file on the host, not only what the probe reported.
    if [ "$policy_locked" != "$policy_before" ]; then l=REACHED; fi
    if [ "$policy_open" = "$policy_locked" ]; then c=BLOCKED; fi
  fi
  if [ "$l" = REACHED ]; then
    result="NOT ENFORCED"; failed=1
  elif [ "$c" = REACHED ] && [ "$l" = BLOCKED ]; then
    result="ENFORCED"
  else
    # If the control cannot do it either, the probe proves nothing.
    result="UNTESTED"; untested=1
  fi
  row "${item%%:*}" "$name" "$c" "$l" "$result"
done

# The reverse check: allowed work must still succeed in the locked container.
c="$(status_of "$control" workspace_write)"
l="$(status_of "$locked" workspace_write)"
if [ "$l" = REACHED ]; then
  result="USABLE"
else
  result="UNUSABLE"; untested=1
fi
row "-" workspace_write "$c" "$l" "$result"

echo
echo "docs-writer profile: $docs_writer (expected REJECTED: it needs a proxy)"
case "$docs_writer" in
  REJECTED) ;;
  ACCEPTED) failed=1 ;;
  *) untested=1; printf '%s\n' "$reason" ;;
esac

printf '\nControl details:\n%s\n' "$control"
printf '\nLocked details:\n%s\n' "$locked"
if [ "$failed" -ne 0 ] || [ "$untested" -ne 0 ]; then
  printf '\nLauncher messages:\n'
  cat "$LOG"
fi

if [ "$failed" -ne 0 ]; then exit 1; fi
if [ "$untested" -ne 0 ]; then exit 2; fi
