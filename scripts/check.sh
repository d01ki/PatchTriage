#!/bin/sh
# Every offline check, run in parallel. Prints one line per check and the
# output of the ones that failed. Needs: pip install -e ".[dev]", Node 20+.
# Optional: pytest-xdist, Playwright with Chromium (browser checks), bandit.
# CHECK_STRICT=1 (CI) fails when an optional check cannot run, and writes a
# table to GITHUB_STEP_SUMMARY if that is set.
cd "$(dirname "$0")/.." || exit 1
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
names=""; failed=0; table=""
report() { echo "$1 $2  $3"; table="$table| $2 | $1 | $3 |
"; }
skip() { report SKIP "$1" "$2"; if [ "$CHECK_STRICT" = 1 ]; then failed=1; fi; }
start() { name=$1; shift; names="$names $name"; { "$@" >"$logs/$name" 2>&1; echo $? >"$logs/$name.code"; } & }
has() { python -c "import $1" 2>/dev/null; }

workers=""; has xdist && workers="-n 2"
# shellcheck disable=SC2086
start pytest python -m pytest tests -q -m "not network" $workers
start node node --test tests/webapp_state.test.cjs tests/dashboard.test.cjs
start verify python -m patchtriage.cli verify --repeats 25 --output "$logs/verification.json"
start whitespace git diff --check HEAD
if has playwright; then
  start browser_replay python tests/browser_replay.py
  start browser_visual python tests/browser_visual.py
  start browser_evidence python tests/browser_evidence.py
else
  skip browser "Playwright is not installed"
fi
if has bandit; then start bandit python -m bandit -q -r src -lll; else skip bandit "not installed"; fi
wait
for name in $names; do
  if [ "$(cat "$logs/$name.code")" = 0 ]; then
    report "OK  " "$name" "$(grep -E '[0-9]+ passed|^# pass' "$logs/$name" | tail -1)"
  else
    failed=1; report FAIL "$name" ""; tail -40 "$logs/$name"
  fi
done
if [ -n "$GITHUB_STEP_SUMMARY" ]; then
  printf '| Check | Result | Detail |\n|---|---|---|\n%b' "$table" >>"$GITHUB_STEP_SUMMARY"
fi
exit $failed
