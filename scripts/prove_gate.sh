#!/usr/bin/env bash
# Prove the gate refuses what it claims to: each fault goes into a throwaway worktree as a commit, and
# the gate must stop at the step that should catch it. Finishes by proving the hook blocks a tag.
# The method (worktree, expect, prove_hook) is scripts/prove_lib.sh.
source "$(dirname "$0")/prove_lib.sh"
prove_begin scripts/gate.sh

reset_wt
cat >>"$wt/cmd/debuff/main.go" <<'GO'

func unchecked() { os.Remove("x") }

var _ = unchecked
GO
commit_wt
expect "lint violation (an unchecked error)" "lint" "errcheck"

reset_wt
cat >"$wt/internal/state/fault_test.go" <<'GO'
package state

import "testing"

func TestFault(t *testing.T) { t.Fatal("deliberately failing") }
GO
commit_wt
expect "failing test" "tests (-race, version consistency)" "deliberately failing"

reset_wt
printf 'package state\n\nfunc   badlyFormatted( ) {}\n\nvar _ = badlyFormatted\n' >"$wt/internal/state/fault.go"
commit_wt
expect "bad formatting" "format"

reset_wt
echo "0.0.99" >"$wt/internal/version/VERSION"
commit_wt
expect "version bump with no changelog entry" "tests (-race, version consistency)" "CHANGELOG leads with"

# A dependency with published vulnerabilities, two ways: the vulnerable function called, and imported
# but never called. The second is the one scanners wave through by default.
vuln_dep() {
	(cd "$wt" && GOFLAGS=-mod=mod GOTOOLCHAIN=local go get golang.org/x/text@v0.3.7 >/dev/null 2>&1)
	cat >"$wt/cmd/debuff/fault.go" <<GO
package main

import "golang.org/x/text/language"

func init() { _, _, _ = language.$1 }
GO
	(cd "$wt" && GOFLAGS=-mod=mod GOTOOLCHAIN=local go mod tidy >/dev/null 2>&1)
	commit_wt
}
reset_wt
vuln_dep 'ParseAcceptLanguage("en")'
expect "vulnerable dependency, called" "vulnerability scan" "GO-2022-1059"

reset_wt
vuln_dep 'ParseBase("en")'
sed -i '' 's/_, _, _ = language/_, _ = language/' "$wt/cmd/debuff/fault.go"
commit_wt
expect "vulnerable dependency, not called" "vulnerability scan" "GO-2022-1059"

reset_wt
echo "stray" >"$wt/stray.txt"
expect "dirty tree" "clean tree"

# The hook: a tag on a bad commit must not reach the remote; a normal push must pass untouched.
failing_test() {
	cat >"$wt/internal/state/fault_test.go" <<'GO'
package state

import "testing"

func TestFault(t *testing.T) { t.Fatal("deliberately failing") }
GO
}
prove_hook failing_test

prove_end
