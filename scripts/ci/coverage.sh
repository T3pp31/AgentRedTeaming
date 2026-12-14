#!/usr/bin/env bash
# Coverage floor check. Reads a Go cover profile made with -coverpkg=./... and compares the
# statement coverage of every package with its floor in coverage-floors.txt. A package that the
# file does not list has to reach the default floor, so new code cannot arrive without tests.
#
# Usage: coverage.sh COVER_PROFILE
#        coverage.sh --print COVER_PROFILE   (print the measured values, check nothing)
set -euo pipefail

floors="$(dirname "$0")/coverage-floors.txt"
mode=check
if [ "${1:-}" = "--print" ]; then
  mode=print
  shift
fi
profile="${1:?usage: coverage.sh [--print] COVER_PROFILE}"

# A profile with -coverpkg lists a block once per test binary; a block counts as covered when any
# of them executed it.
awk -v mode="$mode" -v floors="$floors" '
BEGIN {
  default_floor = -1
  while ((getline line < floors) > 0) {
    sub(/#.*/, "", line)
    n = split(line, f, " ")
    if (n < 2) continue
    if (f[1] == "default") default_floor = f[2] + 0
    else if (f[2] == "skip") skip[f[1]] = 1
    else floor[f[1]] = f[2] + 0
  }
  if (default_floor < 0) { print "coverage: no default floor in " floors > "/dev/stderr"; exit 2 }
}
FNR == 1 { next }   # "mode: ..." line
{
  # github.com/owner/repo/internal/pkg/file.go:12.34,15.2 3 1
  block = $1; stmts = $2; hit = $3
  file = block; sub(/:.*/, "", file)
  pkg = file; sub(/\/[^\/]*$/, "", pkg); sub(/^([^\/]*\/){3}/, "", pkg)
  if (!(block in seen)) { seen[block] = 1; total[pkg] += stmts; owner[block] = pkg; size[block] = stmts }
  if (hit > 0 && !(block in covered)) { covered[block] = 1; cov[pkg] += stmts }
}
END {
  bad = 0
  n = 0
  for (p in total) names[++n] = p
  # insertion sort: package lists are short
  for (i = 2; i <= n; i++) { v = names[i]; for (j = i - 1; j >= 1 && names[j] > v; j--) names[j + 1] = names[j]; names[j + 1] = v }
  for (i = 1; i <= n; i++) {
    p = names[i]
    pct = total[p] ? 100 * cov[p] / total[p] : 100
    if (mode == "print") { printf "%-28s %5.1f\n", p, pct; continue }
    if (p in skip) { printf "%-28s %5.1f%%  (not checked)\n", p, pct; continue }
    want = (p in floor) ? floor[p] : default_floor
    status = "ok"
    if (pct < want) { status = "BELOW FLOOR"; bad++ }
    printf "%-28s %5.1f%%  floor %d%%%s  %s\n", p, pct, want, (p in floor) ? "" : " (default)", status
  }
  for (p in floor) if (!(p in total)) { printf "%-28s listed in %s but not in the profile\n", p, floors; bad++ }
  if (bad) { print "coverage: FAILED. Add tests; do not lower a floor without a human decision." > "/dev/stderr"; exit 1 }
  if (mode != "print") print "coverage: ok"
}' "$profile"
