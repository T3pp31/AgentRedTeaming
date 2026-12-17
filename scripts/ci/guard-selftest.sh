#!/usr/bin/env bash
# Self-test of guard.sh: builds a throw-away repository and checks which changes the guard lets
# through. Run by CI, so a change that breaks the guard is noticed.
set -euo pipefail

ci_dir="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$ci_dir/../.." && pwd)"
guard="$ci_dir/guard.sh"
approval="$ci_dir/guard-approval.sh"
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
  local name="$1" want="$2" approved="$3"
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

check_approval() {
  local name="$1" want="$2" arrived_at="$3" owner_is_author="$4" label_time="$5" reviews="$6"
  local got="$(printf '%s\n' "$reviews" | "$approval" head "$arrived_at" "$owner_is_author" "$label_time" 2>/dev/null)"
  if [ "$got" != "$want" ]; then
    echo "guard approval self-test: \"$name\": got $got, want $want" >&2
    failures=$((failures + 1))
  fi
}

arrived="2026-01-01T00:00:00Z"
check_approval "no approval" false "$arrived" false "" ""
check_approval "approval after head arrival" true "$arrived" false "" $'APPROVED\t2026-01-02T00:00:00Z\thead'
check_approval "approval before head arrival" false "$arrived" false "" $'APPROVED\t2025-12-31T00:00:00Z\thead'
check_approval "approval for old commit" false "$arrived" false "" $'APPROVED\t2026-01-02T00:00:00Z\told'
check_approval "changes after approval" false "$arrived" false "" $'APPROVED\t2026-01-02T00:00:00Z\thead\nCHANGES_REQUESTED\t2026-01-03T00:00:00Z\told'
check_approval "approval after changes" true "$arrived" false "" $'CHANGES_REQUESTED\t2026-01-02T00:00:00Z\told\nAPPROVED\t2026-01-03T00:00:00Z\thead'
check_approval "comment keeps approval" true "$arrived" false "" $'APPROVED\t2026-01-02T00:00:00Z\thead\nCOMMENTED\t2026-01-03T00:00:00Z\thead'
check_approval "comment alone" false "$arrived" false "" $'COMMENTED\t2026-01-02T00:00:00Z\thead'
check_approval "dismissal does not resurface approval" false "$arrived" false "" $'APPROVED\t2026-01-02T00:00:00Z\thead\nAPPROVED\t2026-01-03T00:00:00Z\thead\nDISMISSED\t2026-01-03T00:00:00Z\thead'
check_approval "approval after dismissal" true "$arrived" false "" $'DISMISSED\t2026-01-02T00:00:00Z\thead\nAPPROVED\t2026-01-03T00:00:00Z\thead'
check_approval "empty arrival" false "" false "" $'APPROVED\t2026-01-02T00:00:00Z\thead'
check_approval "owner author label" true "$arrived" true "2026-01-02T00:00:00Z" ""
check_approval "non-owner author label" false "$arrived" false "2026-01-02T00:00:00Z" ""
check_approval "stale owner author label" false "$arrived" true "2026-01-01T00:00:00Z" ""
check_approval "changes after label" false "$arrived" true "2026-01-02T00:00:00Z" $'CHANGES_REQUESTED\t2026-01-03T00:00:00Z\told'
check_approval "label after changes" true "$arrived" true "2026-01-03T00:00:00Z" $'CHANGES_REQUESTED\t2026-01-02T00:00:00Z\told'
check_approval "dismissed changes do not block label" true "$arrived" true "2026-01-02T00:00:00Z" $'DISMISSED\t2026-01-03T00:00:00Z\told'
check_approval "invalid label does not hide review approval" true "$arrived" false "2026-01-02T00:00:00Z" $'APPROVED\t2026-01-03T00:00:00Z\thead'

check_file_text() {
  local name="$1" file="$2" text="$3"
  if ! grep -F -q -- "$text" "$file"; then
    echo "guard workflow self-test: missing $name in $file" >&2
    failures=$((failures + 1))
  fi
}
check_file_text "pull_request_review trigger" "$repo_root/.github/workflows/guard-request.yml" "pull_request_review:"
check_file_text "review trigger types" "$repo_root/.github/workflows/guard-request.yml" "types: [submitted, dismissed]"
check_file_text "review evaluation" "$repo_root/.github/workflows/guard.yml" "github.event.workflow_run.event == 'pull_request_review'"
check_file_text "comment review skip" "$repo_root/.github/workflows/guard-request.yml" "github.event.review.state != 'commented'"
check_file_text "skipped request ignore" "$repo_root/.github/workflows/guard.yml" "github.event.workflow_run.conclusion != 'skipped'"

if [ "$failures" -ne 0 ]; then
  echo "guard self-test: $failures case(s) failed" >&2
  exit 1
fi
echo "guard self-test: ok"
