#!/usr/bin/env bash
set -euo pipefail

TEMP_DIR="${RUNNER_TEMP:-/tmp}"

if [ -f "$TEMP_DIR/source_dir_path" ]; then
  SRC_PATH="$(cat "$TEMP_DIR/source_dir_path" 2>/dev/null || true)"
  if [ -n "$SRC_PATH" ] && [ -d "$SRC_PATH" ]; then
    rm -rf "$SRC_PATH" || true
  fi
  rm -f "$TEMP_DIR/source_dir_path" || true
fi

rm -rf "$TEMP_DIR/src" "$TEMP_DIR/source.env" "$TEMP_DIR/private.log" || true

if command -v docker >/dev/null 2>&1; then
  docker image prune -af >/dev/null 2>&1 || true
fi

echo "[STAGE] cleanup completed"
