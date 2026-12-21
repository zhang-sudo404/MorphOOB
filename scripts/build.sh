#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${MORPHOOB_GO:-go}"
OUT_BIN="$ROOT/go-core/bin/morphoobd"

mkdir -p "$ROOT/go-core/bin"
(
  cd "$ROOT/go-core"
  "$GO_BIN" build -trimpath -o "$OUT_BIN" ./cmd/morphoobd
  if [[ "${1:-}" == "--test" || "${1:-}" == "-t" ]]; then
    "$GO_BIN" vet ./...
    "$GO_BIN" test ./... -count=1
  fi
)

echo "built: $OUT_BIN"
"$OUT_BIN" --version
