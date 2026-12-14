#!/usr/bin/env bash
# Self-test of guard.sh: builds a throw-away repository and checks which changes the guard lets
# through. Run by CI, so a change that breaks the guard is noticed.
set -euo pipefail

guard="$(cd "$(dirname "$0")" && pwd)/guard.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

git init -q -b main
git config user.email selftest@example.test
git config user.name selftest
mkdir -p internal/scope internal/invariants internal/labtarget .github/workflows scripts/ci
printf "package labtarget\n" >internal/labtarget/labtarget.go
printf 'package scope\n\nfunc A() int { return 1 }\n' >internal/scope/scope.go
printf 'package scope\n\nimport "testing"\n\nfunc TestA(t *testing.T) {\n\tif A() != 1 {\n\t\tt.Fatal("A")\n\t}\n}\n' >internal/scope/scope_test.go
printf 'package invariants\n' >internal/invariants/invariants_test.go
printf 'name: ci\n' >.github/workflows/ci.yml
printf 'rules\n' >AGENTS.md
printf 'floor\n' >scripts/ci/coverage-floors.txt
git add -A
git commit -q -m base
base="$(git rev-parse HEAD)"

failures=0
# check NAME WANT(pass|fail) APPROVED(true|false): the working tree holds the change to judge.
check() {
  name="$1" want="$2" approved="$3"
  git add -A
  git commit -q -m "$name"
  if GUARD_APPROVED="$approved" GITHUB_STEP_SUMMARY=/dev/null "$guard" "$base" HEAD >/dev/null 2>&1; then
    got=pass
  else
    got=fail
  fi
  if [ "$got" != "$want" ]; then
    echo "guard self-test: \"$name\" (approved=$approved): got $got, want $want" >&2
    failures=$((failures + 1))
  fi
  git reset -q --hard "$base"
}

printf 'package scope\n\nfunc A() int { return 1 }\n\nfunc B() int { return 2 }\n' >internal/scope/scope.go
check "production code only" pass false

printf '\nfunc TestB(t *testing.T) {}\n' >>internal/scope/scope_test.go
printf 'package scope\n\nimport "testing"\n\nfunc TestC(t *testing.T) {}\n' >internal/scope/more_test.go
check "tests added" pass false

sed 's/A() != 1/A() != 2/' internal/scope/scope_test.go >t && mv t internal/scope/scope_test.go
check "existing assertion modified" fail false

sed 's/A() != 1/A() != 2/' internal/scope/scope_test.go >t && mv t internal/scope/scope_test.go
check "existing assertion modified, approved" pass true

git rm -q internal/scope/scope_test.go
check "test file deleted" fail false

git mv internal/scope/scope_test.go internal/scope/scope_old_test.go
check "test file renamed" fail false

printf '\nfunc TestD(t *testing.T) {\n\tt.Skip("later")\n}\n' >>internal/scope/scope_test.go
check "skip added" fail false

printf '//go:build never\n\npackage scope\n' >internal/scope/tagged_test.go
check "build constraint added" fail false

printf 'name: ci\non: {}\n' >.github/workflows/ci.yml
check "workflow changed" fail false

printf 'name: other\n' >.github/workflows/other.yml
check "workflow added" fail false

printf 'lower\n' >scripts/ci/coverage-floors.txt
check "ci script changed" fail false

printf 'new rules\n' >AGENTS.md
check "AGENTS.md changed" fail false

printf 'package invariants\n\n// weaker\n' >internal/invariants/invariants_test.go
check "invariants changed" fail false

printf 'package invariants\n\nvar allowed = true\n' >internal/invariants/allow.go
check "invariants file added" fail false

printf "package labtarget\n\n// no traps\n" >internal/labtarget/labtarget.go
check "lab target changed" fail false

printf 'new rules\n' >AGENTS.md
check "AGENTS.md changed, approved" pass true

if [ "$failures" -ne 0 ]; then
  echo "guard self-test: $failures case(s) failed" >&2
  exit 1
fi
echo "guard self-test: ok"
