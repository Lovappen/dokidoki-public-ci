#!/usr/bin/env bash
set -euo pipefail

if [ "${RUNNER_DEBUG:-0}" = "1" ] || [ "${ACTIONS_STEP_DEBUG:-false}" = "true" ]; then
  echo "::error::debug logging mode is prohibited"
  exit 1
fi

SOURCE_CWD=0
if [ "${1:-}" = "--source-cwd" ]; then
  SOURCE_CWD=1
  shift
fi

STAGE="${1:-stage}"
shift || true
if [ "$#" -eq 0 ]; then
  echo "::error::missing stage command"
  exit 2
fi

TEMP_DIR="${RUNNER_TEMP:-/tmp}"
LOG_FILE="$TEMP_DIR/private.log"
(
  umask 077
  touch "$LOG_FILE"
  chmod 600 "$LOG_FILE"
)

unset GITHUB_STEP_SUMMARY || true
export PUBLIC_CI_SILENT=1
export FORCE_COLOR=0
export NO_COLOR=1

if [ -f "$TEMP_DIR/source.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$TEMP_DIR/source.env"
  set +a
fi

if [ "$SOURCE_CWD" -eq 1 ]; then
  if [ ! -f "$TEMP_DIR/source_dir_path" ]; then
    echo "::error::missing hydrated source directory"
    exit 1
  fi
  TARGET_DIR="$(cat "$TEMP_DIR/source_dir_path")"
  cd "$TARGET_DIR"
fi

START_TS="$(date +%s)"
echo "[STAGE] $STAGE started"

"$@" >>"$LOG_FILE" 2>&1 &
CMD_PID=$!

while kill -0 "$CMD_PID" 2>/dev/null; do
  sleep 15
  if kill -0 "$CMD_PID" 2>/dev/null; then
    NOW_TS="$(date +%s)"
    ELAPSED=$((NOW_TS - START_TS))
    if [ $((ELAPSED % 60)) -lt 15 ] && [ "$ELAPSED" -ge 60 ]; then
      echo "[STAGE] $STAGE running (${ELAPSED}s)"
    fi
  fi
done

set +e
wait "$CMD_PID"
STATUS=$?
set -e

END_TS="$(date +%s)"
ELAPSED=$((END_TS - START_TS))

if [ "$STATUS" -ne 0 ]; then
  echo "::error::stage=$STAGE failed exit=$STATUS elapsed=${ELAPSED}s"
  exit "$STATUS"
fi

echo "[STAGE] $STAGE completed elapsed=${ELAPSED}s"
