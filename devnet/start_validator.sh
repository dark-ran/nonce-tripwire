#!/bin/bash
# Local validator with the real Squads v4 program + ProgramConfig cloned from mainnet (devnet faucet was closed).
cd "$(dirname "$0")/.."
exec systemd-run --user --scope -p MemoryMax=4G solana-test-validator --reset --quiet --ledger tmp/ledger --rpc-port 8899 \
  --url https://api.mainnet-beta.solana.com \
  --clone-upgradeable-program SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf \
  --clone BSTq9w3kZwNwpBXJEvTZz2G9ZTNyKBvoSeXMvwb4cNZr
