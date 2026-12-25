#!/usr/bin/env bash
# GitHub Action runner for remmap-rpki-check.
set -uo pipefail

mode="${RC_MODE:-audit}"
path="${RC_PATH:-.}"
roas="${RC_ROAS:-}"
prefix="${RC_PREFIX:-}"
origin="${RC_ORIGIN:-}"
fail_on="${RC_FAIL_ON:-error}"
sarif="${RC_SARIF:-}"

case "$mode" in
  audit)
    args=(audit "$path")
    if [ -n "$roas" ]; then args+=(--roas "$roas"); fi ;;
  check)
    if [ -z "$prefix" ] || [ -z "$origin" ]; then
      echo "remmap-rpki-check action: prefix and origin are required in check mode" >&2
      exit 1
    fi
    args=(check "$prefix" "$origin") ;;
  *) echo "remmap-rpki-check action: mode must be 'audit' or 'check'" >&2; exit 1 ;;
esac

remmap-rpki-check "${args[@]}" --fail-on "$fail_on" --format text
code=$?

json_report="$(mktemp)"
remmap-rpki-check "${args[@]}" --format json --output "$json_report" >/dev/null 2>&1 || true

if [ -n "$sarif" ]; then
  remmap-rpki-check "${args[@]}" --format sarif --output "$sarif" >/dev/null 2>&1 || true
fi

set_out() { if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >> "$GITHUB_OUTPUT"; fi; }
set_out exit-code "$code"
if [ -n "$sarif" ] && [ -s "$sarif" ]; then set_out sarif-file "$sarif"; else set_out sarif-file ""; fi

if [ -s "$json_report" ]; then
  python - "$json_report" "$mode" <<'PY'
import json, os, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    data = {"findings": [], "summary": {}}
count = len(data.get("findings", []))
s = data.get("summary", {})
out = os.environ.get("GITHUB_OUTPUT")
if out:
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(f"findings={count}\n")
        for k in ("valid", "invalid", "unknown"):
            fh.write(f"{k}={s.get(k, 0)}\n")
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a", encoding="utf-8") as fh:
        fh.write(f"### remmap-rpki-check ({sys.argv[2]})\n\n")
        fh.write(f"{count} finding(s): " + ", ".join(f"{k}: {v}" for k, v in s.items()) + "\n\n")
        for f in data.get("findings", [])[:50]:
            fh.write(f"- **{f['severity']}** {f['rule_id']} `{f['path']}`: {f['message']}\n")
PY
fi
exit "$code"
