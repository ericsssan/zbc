#!/usr/bin/env bash
# Tests tools/metrics/resolve_base.sh against throwaway repos: a PR merge
# commit, a fast-forward push, a force push whose old tip is fetchable
# (merge-base), one whose old tip is gone (HEAD^ fallback), a new-branch
# push, and a base without a baseline file.
set -eu
script=$(cd "$(dirname "$0")" && pwd)/resolve_base.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
fail=0
f=tools/metrics/accuracy_baseline.json

commit() { # commit <msg> [baseline-content]
  if [ $# -gt 1 ]; then mkdir -p tools/metrics; echo "$2" > $f; git add $f; fi
  git commit -q --allow-empty -m "$1"; git rev-parse HEAD
}
run() { # run <name> <expect-found> <expect-sha> <event> [before]
  # expect-found "error" means the script must exit non-zero and write
  # no found= line; otherwise it must exit 0.
  local name=$1 found=$2 sha=$3; shift 3
  : > "$tmp/out"; rm -f "$tmp/base_baseline.json"
  local status=0
  GITHUB_OUTPUT=$tmp/out RUNNER_TEMP=$tmp bash "$script" "$@" > "$tmp/log" 2>&1 || status=$?
  local got_found got_sha want_status=0
  got_found=$(sed -n 's/^found=//p' "$tmp/out"); got_sha=$(sed -n 's/^sha=//p' "$tmp/out")
  if [ "$found" = error ]; then want_status=fail; found=; fi
  local status_ok=false
  if [ "$want_status" = fail ]; then [ "$status" -ne 0 ] && status_ok=true
  else [ "$status" -eq 0 ] && status_ok=true; fi
  if [ "$status_ok" = true ] && [ "$got_found" = "$found" ] && [ "$got_sha" = "$sha" ] \
     && { [ "$found" != true ] || [ "$(cat "$tmp/base_baseline.json")" = "$(git show "$sha:$f")" ]; }; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit=$status found=$got_found sha=$got_sha, want exit=$want_status found=$found sha=$sha"; sed 's/^/     /' "$tmp/log"; fail=1
  fi
}

# Upstream: a bare repo standing in for origin.
git init -q --bare "$tmp/origin.git"
git clone -q "$tmp/origin.git" "$tmp/w" 2>/dev/null
cd "$tmp/w"
git checkout -q -b main
c0=$(commit c0)                 # no baseline yet
c1=$(commit c1 '{"v":1}')
c2=$(commit c2 '{"v":2}')
git push -q origin main

# Fast-forward push: before is an ancestor of the tip.
c3=$(commit c3 '{"v":3}')
run "fast-forward push" true "$c2" push "$c2"

# PR: merge commit's first parent.
git checkout -q -b pr "$c2"; p1=$(commit p1)
git checkout -q main; git merge -q --no-ff -m merge pr
run "pull_request merge commit" true "$c3" pull_request
git reset -q --hard "$c3"

# Force push, old tip still fetchable from origin but not local:
# rewrite c1..c2 so the old main ($c2) is off-branch.
git push -q origin "$c2:refs/keep/old"   # origin keeps the object
git checkout -q -b rewritten "$c1"
r2=$(commit r2 '{"v":"r2"}'); r3=$(commit r3 '{"v":"r3"}')
git branch -q -D main pr
git update-ref -d refs/remotes/origin/main
git reflog expire --expire=now --all; git gc -q --prune=now
git cat-file -e "$c2^{commit}" 2>/dev/null && { echo "FAIL setup: $c2 still local"; fail=1; }
run "force push, old tip fetched by SHA -> merge-base" true "$c1" push "$c2"

# Force push, old tip gone everywhere: HEAD^ fallback.
gone=0123456789abcdef0123456789abcdef01234567
run "force push, old tip unfetchable -> HEAD^" true "$r2" push "$gone"

# New branch push (before is all zeros): HEAD^ fallback, not a crash.
run "zero before -> HEAD^" true "$r2" push 0000000000000000000000000000000000000000

# Empty before, and a base with no baseline file.
run "empty before -> skip" false "" push ""
git checkout -q -b nobase "$c0"; commit n1 >/dev/null
run "base has no baseline -> skip" false "" push "$c0"

# PR whose merge commit has no first parent (shallow checkout): fail
# closed, not skip.
git checkout -q --orphan root; git rm -rfq . 2>/dev/null || true; commit root >/dev/null
run "pull_request without HEAD^1 -> error" error "" pull_request

exit $fail
