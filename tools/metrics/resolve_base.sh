#!/usr/bin/env bash
# Finds the base revision whose accuracy baseline
# .github/workflows/accuracy-baseline.yml compares against, and copies
# that baseline to "$RUNNER_TEMP/base_baseline.json".  Writes
# found=true|false (and sha=<base>) to "$GITHUB_OUTPUT".  Tested by
# tools/metrics/test_resolve_base.sh.
#
# Usage: resolve_base.sh <event-name> [<before-sha>]
#
# A PR is checked out as its merge commit, whose first parent is the base
# branch tip it was merged onto.  A push compares with main as it was
# before the push.  After a force push that commit is no longer on a
# branch: fetch it by SHA and compare with its merge-base with the pushed
# tip, so every rewritten commit is checked (and scanned for the
# trailer).  Only if it can't be fetched, fall back to the pushed tip's
# first parent.
set -eu
event=$1
before=${2-}
: "${GITHUB_OUTPUT:?}" "${RUNNER_TEMP:?}"

if [ "$event" = pull_request ]; then
  # Fail closed: without the first parent (e.g. a shallow checkout) the
  # check must not pass as "skipping".
  if ! base=$(git rev-parse -q --verify 'HEAD^1^{commit}'); then
    echo "::error::The PR merge commit has no first parent to compare with (shallow checkout?)."
    exit 1
  fi
else
  base=$before
  if [ -n "$base" ] && ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    git fetch -q --no-tags origin "$base" 2>/dev/null || true
  fi
  if [ -n "$base" ] && git cat-file -e "$base^{commit}" 2>/dev/null \
     && ! git merge-base --is-ancestor "$base" HEAD; then
    mb=$(git merge-base "$base" HEAD || true)
    if [ -n "$mb" ]; then
      echo "::notice::$base is not an ancestor of the pushed tip (force push); comparing with their merge-base $mb."
      base=$mb
    fi
  elif [ -n "$base" ] && ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    echo "::warning::The pre-push revision $base can't be fetched; comparing with HEAD^ only (just the last commit is checked)."
    base=$(git rev-parse -q --verify HEAD^ || true)
  fi
fi
f=tools/metrics/accuracy_baseline.json
if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  echo "No base revision to compare with; skipping."
  echo "found=false" >> "$GITHUB_OUTPUT"
elif ! git show "$base:$f" > "$RUNNER_TEMP/base_baseline.json" 2>/dev/null; then
  echo "The base revision ($base) has no $f yet; skipping."
  echo "found=false" >> "$GITHUB_OUTPUT"
else
  echo "Comparing $f with $base."
  echo "found=true" >> "$GITHUB_OUTPUT"
  echo "sha=$base" >> "$GITHUB_OUTPUT"
fi
