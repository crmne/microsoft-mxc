#!/bin/bash
# Bubblewrap process isolation.
#
# A default sandbox runs as the caller's user, so only namespaces keep it from
# the caller's other processes: without a PID namespace and a procfs of its own
# it could read their command lines and signal, or kill, them; without an IPC
# namespace it could attach their System V shared memory. This starts a marked
# process and a shared memory segment outside, then asserts the sandbox sees
# neither, cannot signal the process, and has its own PID, IPC, UTS, and cgroup
# namespaces with a fresh /proc.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$SCRIPT_DIR")")"
LXC_EXEC="$REPO_DIR/src/target/release/lxc-exec"
[ -f "$LXC_EXEC" ] || LXC_EXEC="$REPO_DIR/src/target/debug/lxc-exec"
[ -f "$LXC_EXEC" ] || { echo "Error: lxc-exec not found. Run build.sh first."; exit 1; }
command -v ipcmk >/dev/null || { echo "SKIP: ipcmk (util-linux) is not installed"; exit 0; }

PASS_COUNT=0
fail() { echo "FAIL: $1"; echo "--- output ---"; echo "$OUT"; echo "--------------"; exit 1; }
pass() { echo "PASS: $1"; PASS_COUNT=$((PASS_COUNT + 1)); }

WORK="$(mktemp -d)"
MARKER="mxc-isolation-outside-$$"
bash -c "exec -a $MARKER sleep 300" &
OUTSIDE=$!
SHM_ID="$(ipcmk -M 4096 | grep -oE '[0-9]+$')"
cleanup() { kill "$OUTSIDE" 2>/dev/null; ipcrm -m "$SHM_ID" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

cat > "$WORK/probe.sh" <<PROBE
# "[m]xc..." so grep does not find the marker in its own command line.
for p in /proc/[0-9]*; do tr '\0' ' ' < "\$p/cmdline" 2>/dev/null; echo; done | grep -q "[m]${MARKER#m}" && echo SEES-OUTSIDE
kill -0 $OUTSIDE 2>/dev/null && echo SIGNALS-OUTSIDE
ipcs -m | grep -qw "$SHM_ID" && echo SEES-SHM
echo "nspid=\$(awk '/^NSpid/{print NF-1}' /proc/self/status)"
for ns in pid ipc uts cgroup; do echo "\$ns=\$(readlink /proc/self/ns/\$ns)"; done
echo PROBE-DONE
PROBE
cat > "$WORK/config.json" <<JSON
{ "version": "1.0.0", "containment": "bubblewrap",
  "filesystem": { "readonlyPaths": ["$WORK"] },
  "process": { "commandLine": "/bin/bash $WORK/probe.sh" } }
JSON

RC=0
OUT=$("$LXC_EXEC" --experimental "$WORK/config.json" 2>&1) || RC=$?
[ "$RC" = 0 ] && grep -q PROBE-DONE <<<"$OUT" || fail "the probe ran (exit $RC)"
pass "the probe ran"

! grep -q SEES-OUTSIDE <<<"$OUT" || fail "the sandbox lists a process outside it"
pass "processes outside are not listed"
! grep -q SIGNALS-OUTSIDE <<<"$OUT" || fail "the sandbox can signal a process outside it"
pass "processes outside cannot be signalled"
kill -0 "$OUTSIDE" 2>/dev/null || fail "the outside process died"
! grep -q SEES-SHM <<<"$OUT" || fail "the sandbox sees shared memory outside it"
pass "System V shared memory outside is not visible"
grep -q '^nspid=1$' <<<"$OUT" || fail "/proc is not the sandbox's own (NSpid has more than one level)"
pass "/proc is mounted fresh for the sandbox's PID namespace"
for ns in pid ipc uts cgroup; do
    inside="$(grep "^$ns=" <<<"$OUT" | cut -d= -f2)"
    outside="$(readlink "/proc/self/ns/$ns")"
    [ -n "$inside" ] && [ "$inside" != "$outside" ] || fail "the sandbox shares the $ns namespace ($inside)"
    pass "the sandbox has its own $ns namespace"
done

echo "All $PASS_COUNT isolation checks passed."
