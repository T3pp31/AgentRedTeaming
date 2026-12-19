#!/usr/bin/env bash
# Guard: decides whether a change needs a human to look at it before it is merged.
#
# The other CI jobs show that a change keeps every test passing. That only means something while
# the tests and the CI definition themselves are intact. This script inspects the diff between two
# commits and reports the changes that could weaken them:
#
#   1. a change to the gate itself: .github/, scripts/ci/, AGENTS.md, internal/invariants/, and
#      what the tests measure with: internal/labtarget/, internal/testfixture/,
#      deploy/compose.e2e.yaml;
#   2. an existing test file with removed or modified lines, or a deleted or renamed test file
#      (adding tests is always fine);
#   3. a line added to a test file that can switch a test off: t.Skip, testing.Short, a build
#      constraint.
#
# With such a change the script fails, unless a human has approved this exact commit. The
# workflow accepts an approving review of the head commit by the repository owner or, only for
# owner-authored pull requests, the label named below. This script only reads the diff; it never
# builds or runs the code under review, so it is safe to run with a privileged token
# (.github/workflows/guard.yml).
#
# Usage: guard.sh BASE_COMMIT HEAD_COMMIT
# Environment: GUARD_APPROVED=true when the workflow has found valid human approval.
set -euo pipefail

LABEL="guardrail-reviewed"
PROTECTED='^(\.github/|scripts/ci/|AGENTS\.md$|internal/invariants/|internal/labtarget/|internal/testfixture/|deploy/compose\.e2e\.yaml$)'
SWITCH_OFF='^\+(.*(\.Skip(f|Now)?\(|testing\.Short\(\))|[[:space:]]*//[[:space:]]*(go:build|\+build))'

if [ "$#" -ne 2 ]; then
  echo "usage: guard.sh BASE_COMMIT HEAD_COMMIT" >&2
  exit 2
fi
base="$(git merge-base "$1" "$2")"
head="$2"

reasons=()

while IFS=$'\t' read -r added deleted path; do
  [ -n "$path" ] || continue
  if printf '%s\n' "$path" | grep -qE "$PROTECTED"; then
    reasons+=("gate definition changed: $path")
  fi
  case "$path" in
    *_test.go)
      # Binary files report "-"; a test file never should be one.
      if [ "$deleted" != "0" ]; then
        if git cat-file -e "$head:$path" 2>/dev/null; then
          reasons+=("existing test changed ($deleted lines removed or modified): $path")
        else
          reasons+=("test file deleted or renamed: $path")
        fi
      fi
      ;;
  esac
done < <(git diff --numstat --no-renames "$base" "$head")

while IFS= read -r file; do
  [ -n "$file" ] || continue
  hits="$(git diff -U0 --no-renames "$base" "$head" -- "$file" | grep -E '^\+' | grep -vE '^\+\+\+' | grep -E "$SWITCH_OFF" || true)"
  if [ -n "$hits" ]; then
    while IFS= read -r line; do
      reasons+=("test may be switched off in $file: ${line#+}")
    done <<<"$hits"
  fi
done < <(git diff --name-only --no-renames --diff-filter=AM "$base" "$head" -- '*_test.go')

summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
if [ "${#reasons[@]}" -eq 0 ]; then
  echo "guard: ok. The change does not touch the gate and does not weaken existing tests."
  echo "### Guard: no human review needed" >>"$summary"
  exit 0
fi

{
  echo "### Guard: human review needed"
  echo
  echo "This change touches the gate or existing tests. Passing CI is not enough here:"
  echo
  for r in "${reasons[@]}"; do
    printf -- '- %s\n' "$r"
  done
  echo
} | tee -a "$summary"

if [ "${GUARD_APPROVED:-false}" = "true" ]; then
  echo "guard: ok. A human approved this commit." | tee -a "$summary"
  exit 0
fi
echo "guard: FAILED. A human has to read the items above and approve the pull request as the repository owner, or set the label \"$LABEL\"." | tee -a "$summary"
echo "Approval counts only after the head commit arrives. The label is removed again when new commits are pushed." | tee -a "$summary"
exit 1
