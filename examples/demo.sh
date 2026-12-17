#!/usr/bin/env bash
# End-to-end demo over a fictitious tailnet. Makes no network call and reads no credentials:
# the key files are metadata (id, dates, flags), never an auth key secret.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=${BIN:-bin}
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT

echo "== default policy + untagged key =="
"$BIN/copilot-tailnet-check" -today 2026-12-17 -policy examples/default-policy.hujson -key examples/key-untagged.json | tee "$OUT"
grep -q "^FAIL  every-device .*acls\[0\]" "$OUT"
grep -q "^FAIL  untagged-key .*user who generated the key" "$OUT"
grep -q "^WARN  not-ephemeral" "$OUT"
grep -q "^WARN  key-expiring .*2026-12-24 (7 days)" "$OUT"
grep -q "^WARN  no-test" "$OUT"

echo
echo "== scoped policy + tagged ephemeral key =="
"$BIN/copilot-tailnet-check" -today 2026-12-17 -policy examples/scoped-policy.hujson -key examples/key-tagged.json | tee "$OUT"
grep -q "tag:registry .*tcp:443 .*grants\[2\]" "$OUT"
grep -q "tag:staging .*tcp:443,tcp:5432 .*grants\[3\]" "$OUT"
grep -q "^OK    scoped .*2 destination" "$OUT"
grep -q "^OK    tests" "$OUT"
grep -q "^OK    tagged-key" "$OUT"
if grep -q "tag:prod" <(grep "via" "$OUT"); then echo "agent must not reach tag:prod"; exit 1; fi
if grep -q "^FAIL" "$OUT"; then echo "scoped example must have no FAIL"; exit 1; fi

set +e
"$BIN/copilot-tailnet-check" -ci -today 2026-12-17 -policy examples/default-policy.hujson >/dev/null
code=$?
"$BIN/copilot-tailnet-check" -ci -today 2026-12-17 -policy examples/scoped-policy.hujson -key examples/key-tagged.json >/dev/null
code2=$?
set -e
if [ "$code" != 2 ]; then echo "expected exit 2 in -ci mode, got $code"; exit 1; fi
if [ "$code2" != 0 ]; then echo "expected exit 0 for the scoped example, got $code2"; exit 1; fi

echo
echo "demo OK: allow-all and untagged key fail, scoped grants with tests and a tagged ephemeral key pass, -ci exits 2"
