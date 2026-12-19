#!/usr/bin/env bash
# Decides whether the guard's human-approval requirement is met.
#
# Usage: guard-approval.sh HEAD_SHA HEAD_ARRIVED_AT OWNER_IS_AUTHOR LABEL_SET_AT < reviews.tsv
# reviews.tsv contains one owner review per line in the GitHub API's chronological order:
# STATE<TAB>SUBMITTED_AT<TAB>COMMIT_ID
# OWNER_IS_AUTHOR is true or false. LABEL_SET_AT is empty when the fallback label is absent.
# The script prints true or false on stdout and diagnostics on stderr.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: guard-approval.sh HEAD_SHA HEAD_ARRIVED_AT OWNER_IS_AUTHOR LABEL_SET_AT < reviews.tsv" >&2
  exit 2
fi

head_sha="$1"
arrived="$2"
owner_is_author="$3"
label_time="$4"

case "$owner_is_author" in
  true|false) ;;
  *)
    echo "OWNER_IS_AUTHOR must be true or false, got: $owner_is_author" >&2
    exit 2
    ;;
esac

label_valid=false
if [ "$owner_is_author" = "true" ] && [ -n "$label_time" ] && [ -n "$arrived" ] && [[ "$label_time" > "$arrived" ]]; then
  label_valid=true
fi

review_state=""
review_commit=""
review_time=""
while IFS=$'\t' read -r state submitted commit; do
  [ -n "$state" ] || continue
  case "$state" in
    APPROVED|CHANGES_REQUESTED)
      review_state="$state"
      review_commit="$commit"
      review_time="$submitted"
      ;;
    DISMISSED)
      review_state=""
      review_commit=""
      review_time=""
      ;;
  esac
done

if [ "$review_state" = "CHANGES_REQUESTED" ] && [ -n "$label_time" ] && [[ "$review_time" > "$label_time" ]]; then
  label_valid=false
fi

review_valid=false
if [ "$review_state" = "APPROVED" ] && [ "$review_commit" = "$head_sha" ] && [ -n "$arrived" ] && [[ "$review_time" > "$arrived" ]]; then
  review_valid=true
fi

approved=false
if [ "$review_valid" = "true" ] || [ "$label_valid" = "true" ]; then
  approved=true
fi

echo "owner review: ${review_state:-none} on ${review_commit:-none} at ${review_time:-unknown}" >&2
echo "owner review approved: $review_valid; owner-author label approved: $label_valid" >&2
printf '%s\n' "$approved"
