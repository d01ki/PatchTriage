#!/bin/sh
# Every offline check, run in parallel. Prints one line per check and the
# output of the ones that failed. Needs: pip install -e ".[dev]", Node 20+.
# Optional: pytest-xdist, Playwright with Chromium (browser checks), bandit.
cd "$(dirname "$0")/.." || exit 1
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
names=""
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
else
  echo "SKIP browser checks (Playwright is not installed)"
fi
if has bandit; then start bandit python -m bandit -q -r src -lll; else echo "SKIP bandit (not installed)"; fi
wait
failed=0
for name in $names; do
  if [ "$(cat "$logs/$name.code")" = 0 ]; then
    echo "OK   $name  $(grep -E '[0-9]+ passed|^# pass' "$logs/$name" | tail -1)"
  else
    failed=1; echo "FAIL $name"; tail -40 "$logs/$name"
  fi
done
exit $failed
