#!/usr/bin/env bash
# Run a command; if it fails, publish its relevant output as workflow error annotations.
# Annotations are readable through the public API without signing in, unlike raw job logs.
#
# usage: annotate-on-failure.sh <title> <command> [args...]
set -uo pipefail

title="$1"
shift
log="$(mktemp)"
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}

if [ "$status" -ne 0 ]; then
  # For cargo test, the "failures:" section holds each failing test's captured output.
  if grep -q '^failures:$' "$log"; then
    body="$(sed -n '/^failures:$/,$p' "$log")"
  else
    body="$(tail -n 150 "$log")"
  fi
  # GitHub caps annotations per step; send up to 10 chunks of ~3500 characters.
  chunk=3500
  for ((i = 0; i < 10 && i * chunk < ${#body}; i++)); do
    part="${body:i*chunk:chunk}"
    part="${part//'%'/'%25'}"
    part="${part//$'\r'/'%0D'}"
    part="${part//$'\n'/'%0A'}"
    echo "::error title=${title} ($((i + 1)))::${part}"
  done
fi
exit "$status"
