# Sourced by a prove script. Proves a gate refuses what it claims to: each fault goes into a throwaway
# worktree as a commit, and the gate must stop at the step that should catch it, showing the evidence
# that it caught the fault and did not merely crash there. Language-free: the caller supplies the gate
# command and the faults. The gate must print "✗ GATE FAILED at: <step>" when it stops.
#
#   source scripts/prove_lib.sh
#   prove_begin scripts/gate.sh             # the gate, relative to the repo root
#   reset_wt; <write a fault into "$wt">; commit_wt
#   expect "what the fault is" "step name" ["evidence in the output"]
#   prove_end
set -uo pipefail
root=$(git rev-parse --show-toplevel)
fails=0

prove_begin() {
	gate=$1
	tmp=$(mktemp -d)
	wt=$tmp/wt
	git -C "$root" worktree add -q --detach "$wt" HEAD || exit 1
	trap prove_cleanup EXIT
}

prove_cleanup() {
	git -C "$root" worktree remove --force "$wt" 2>/dev/null
	git -C "$root" worktree prune
	rm -rf "$tmp"
}

reset_wt() { git -C "$wt" reset -q --hard "$(git -C "$root" rev-parse HEAD)" && git -C "$wt" clean -qfd -e .venv; }
commit_wt() { git -C "$wt" add -A && git -C "$wt" -c user.email=p@p -c user.name=p commit -qm fault --no-verify; }

# expect NAME STEP [EVIDENCE]
expect() {
	local name=$1 want=$2 evidence=${3:-} log got
	log=$tmp/$(echo "$name" | tr -c 'a-zA-Z0-9' '_').log
	if (cd "$wt" && $gate) >"$log" 2>&1; then
		echo "FAIL  $name: the gate PASSED"
		fails=1
		return
	fi
	got=$(sed -n 's/^✗ GATE FAILED at: //p' "$log" | tail -1)
	if [ "$got" = "$want" ] && { [ -z "$evidence" ] || grep -q -- "$evidence" "$log"; }; then
		echo "ok    $name → stopped at: $got"
	else
		echo "FAIL  $name → stopped at '$got', expected '$want'${evidence:+ with \"$evidence\"}"
		tail -5 "$log"
		fails=1
	fi
}

# prove_hook FAULT_FN: the pre-push hook must let an ordinary branch push through untouched, and
# must keep a tag on a faulty commit off the remote. FAULT_FN writes the fault into "$wt".
prove_hook() {
	local fault=$1
	reset_wt
	git init -q --bare "$tmp/remote.git"
	git -C "$wt" remote add prove "$tmp/remote.git" 2>/dev/null || git -C "$wt" remote set-url prove "$tmp/remote.git"
	if git -C "$wt" push -q prove HEAD:refs/heads/side >/dev/null 2>&1; then
		echo "ok    hook: a non-release push passes straight through"
	else
		echo "FAIL  hook: a non-release push was blocked"
		fails=1
	fi
	"$fault"
	commit_wt
	git -C "$wt" tag -a v0.0.98 -m prove
	if git -C "$wt" push -q prove refs/tags/v0.0.98 >"$tmp/hook.log" 2>&1; then
		echo "FAIL  hook: a tag on a failing commit reached the remote"
		fails=1
	elif grep -q "push blocked" "$tmp/hook.log" && [ -z "$(git -C "$tmp/remote.git" tag)" ]; then
		echo "ok    hook: a tag on a failing commit was blocked, and the remote has no tag"
	else
		echo "FAIL  hook: the push failed for some other reason"
		tail -5 "$tmp/hook.log"
		fails=1
	fi
	git -C "$wt" tag -d v0.0.98 >/dev/null
	git -C "$wt" remote remove prove
}

prove_end() {
	if [ "$fails" = 0 ]; then echo && echo "✓ every fault stopped the gate"; else echo "✗ the gate has a hole"; fi
	exit "$fails"
}
