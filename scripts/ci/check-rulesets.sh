#!/usr/bin/env bash
# Validate the ruleset and CODEOWNERS invariants that the merge gate relies on.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"

fail() {
  echo "ruleset check: $1" >&2
}

check_tree() {
  local root="$1"
  local main="$root/.github/rulesets/main.json"
  local review="$root/.github/rulesets/main-review.json"
  local codeowners="$root/.github/CODEOWNERS"

  [ -f "$main" ] || { fail ".github/rulesets/main.json is missing"; return 1; }
  [ -f "$review" ] || { fail ".github/rulesets/main-review.json is missing"; return 1; }
  [ -f "$codeowners" ] || { fail ".github/CODEOWNERS is missing"; return 1; }

  jq -e -s '
    length == 1 and
    (.[0] as $ruleset |
      $ruleset.enforcement == "active" and
      $ruleset.conditions.ref_name.include == ["~DEFAULT_BRANCH"] and
      ($ruleset.bypass_actors | length == 0) and
      ([$ruleset.rules[].type] | index("pull_request") != null) and
      ([$ruleset.rules[] | select(.type == "required_status_checks") | .parameters.strict_required_status_checks_policy] == [true]) and
      ([$ruleset.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context] | sort == ["gate", "guard"])
    )
  ' "$main" >/dev/null || { fail "main.json must require pull requests and the gate/guard checks without bypass actors"; return 1; }

  jq -e -s '
    length == 1 and
    (.[0] as $ruleset |
      $ruleset.enforcement == "active" and
      $ruleset.conditions.ref_name.include == ["~DEFAULT_BRANCH"] and
      ($ruleset.bypass_actors | length == 1) and
      ($ruleset.bypass_actors[0].actor_id == 37261985) and
      ($ruleset.bypass_actors[0].actor_type == "User") and
      ($ruleset.bypass_actors[0].bypass_mode == "pull_request") and
      ($ruleset.rules | length == 1) and
      ($ruleset.rules[0].type == "pull_request") and
      ($ruleset.rules[0].parameters.required_approving_review_count == 1) and
      ($ruleset.rules[0].parameters.dismiss_stale_reviews_on_push == true) and
      ($ruleset.rules[0].parameters.require_code_owner_review == true)
    )
  ' "$review" >/dev/null || { fail "main-review.json must require fresh owner review and limit the owner bypass to pull request reviews"; return 1; }

  awk '
    {
      fields = 0
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^#/) {
          break
        }
        fields++
        field[fields] = $i
      }
      if (fields > 0) {
        count++
        if (fields != 2 || field[1] != "*" || field[2] != "@T3pp31") {
          bad = 1
        }
      }
    }
    END { exit !(count == 1 && !bad) }
  ' "$codeowners" || { fail "CODEOWNERS must make only @T3pp31 the owner of all files"; return 1; }
}

copy_fixture() {
  local dest="$1"
  mkdir -p "$dest/.github/rulesets"
  cp "$root/.github/CODEOWNERS" "$dest/.github/CODEOWNERS"
  cp "$root/.github/rulesets/main.json" "$dest/.github/rulesets/main.json"
  cp "$root/.github/rulesets/main-review.json" "$dest/.github/rulesets/main-review.json"
}

assert_invalid() {
  local fixture="$1"
  local name="$2"
  if check_tree "$fixture" >/dev/null 2>&1; then
    echo "ruleset check self-test: $name unexpectedly passed" >&2
    exit 1
  fi
}

assert_valid() {
  local fixture="$1"
  local name="$2"
  if ! check_tree "$fixture" >/dev/null 2>&1; then
    echo "ruleset check self-test: $name unexpectedly failed" >&2
    exit 1
  fi
}

check_tree "$root"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

copy_fixture "$tmp/no-required-approval"
jq '.rules[0].parameters.required_approving_review_count = 0' \
  "$tmp/no-required-approval/.github/rulesets/main-review.json" >"$tmp/no-required-approval/ruleset.json"
mv "$tmp/no-required-approval/ruleset.json" "$tmp/no-required-approval/.github/rulesets/main-review.json"
assert_invalid "$tmp/no-required-approval" "zero required approvals"

copy_fixture "$tmp/broad-bypass"
jq '.bypass_actors[0].bypass_mode = "always"' \
  "$tmp/broad-bypass/.github/rulesets/main-review.json" >"$tmp/broad-bypass/ruleset.json"
mv "$tmp/broad-bypass/ruleset.json" "$tmp/broad-bypass/.github/rulesets/main-review.json"
assert_invalid "$tmp/broad-bypass" "bypass mode always"

copy_fixture "$tmp/status-check-in-review-ruleset"
jq '.rules += [{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[{"context":"gate"}]}}]' \
  "$tmp/status-check-in-review-ruleset/.github/rulesets/main-review.json" >"$tmp/status-check-in-review-ruleset/ruleset.json"
mv "$tmp/status-check-in-review-ruleset/ruleset.json" "$tmp/status-check-in-review-ruleset/.github/rulesets/main-review.json"
assert_invalid "$tmp/status-check-in-review-ruleset" "status check in review ruleset"

copy_fixture "$tmp/no-code-owner"
: >"$tmp/no-code-owner/.github/CODEOWNERS"
assert_invalid "$tmp/no-code-owner" "empty CODEOWNERS"

copy_fixture "$tmp/main-bypass"
jq '.bypass_actors = [{"actor_id": 37261985, "actor_type": "User", "bypass_mode": "pull_request"}]' \
  "$tmp/main-bypass/.github/rulesets/main.json" >"$tmp/main-bypass/ruleset.json"
mv "$tmp/main-bypass/ruleset.json" "$tmp/main-bypass/.github/rulesets/main.json"
assert_invalid "$tmp/main-bypass" "bypass actor in main ruleset"

copy_fixture "$tmp/concatenated-json"
printf '\n{}\n' >>"$tmp/concatenated-json/.github/rulesets/main-review.json"
assert_invalid "$tmp/concatenated-json" "concatenated JSON objects"

copy_fixture "$tmp/inline-codeowners-comment"
printf '* @T3pp31 # repository owner\n' >"$tmp/inline-codeowners-comment/.github/CODEOWNERS"
assert_valid "$tmp/inline-codeowners-comment" "inline CODEOWNERS comment"

echo "ruleset check: ok"
