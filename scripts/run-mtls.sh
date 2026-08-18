#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
go run ./cmd/tlslab init-pki
echo "\n=== Terminal 1 ==="
echo "go run ./demo/mtls/payment-service"
echo "\n=== Terminal 2 ==="
echo "go run ./demo/mtls/order-service"
