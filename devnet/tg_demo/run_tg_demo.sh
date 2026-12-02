#!/bin/bash
# Telegram live alert demo on a local validator (preparation-stage only; no pre-signed tx).
# usage: TRIPWIRE_TG_TOKEN=<bot token> TRIPWIRE_TG_CHAT=<chat id> bash devnet/tg_demo/run_tg_demo.sh
#   needs solana-test-validator, node (npx tsx) and python3 on PATH; sends 2 real Telegram messages to that chat.
set -u
: "${TRIPWIRE_TG_TOKEN:?set TRIPWIRE_TG_TOKEN (Telegram bot token)}"
: "${TRIPWIRE_TG_CHAT:?set TRIPWIRE_TG_CHAT (Telegram chat id)}"
export TRIPWIRE_TG_TOKEN TRIPWIRE_TG_CHAT
cd "$(dirname "$0")/../.."
D=devnet/tg_demo; mkdir -p $D/bak
for f in demo_events.jsonl webhook_received.jsonl state_alert_demo.json; do [ -f devnet/$f ] && cp devnet/$f $D/bak/; done
: > devnet/demo_events.jsonl; : > devnet/webhook_received.jsonl
bash devnet/start_validator.sh > $D/validator.log 2>&1 & VP=$!
for i in $(seq 60); do solana -u http://127.0.0.1:8899 cluster-version >/dev/null 2>&1 && break; sleep 2; done
(cd devnet && npx tsx alert_demo.ts setup) > $D/setup.log 2>&1; MS=$(tail -1 $D/setup.log)
python3 devnet/webhook_receiver.py --out devnet/webhook_received.jsonl > $D/recv.log 2>&1 & RP=$!
python3 -m tripwire watch "$MS" --rpc http://127.0.0.1:8899 --interval 3 --webhook http://127.0.0.1:18787/alert --jsonl $D/alerts.jsonl --max-polls 80 > $D/watch.log 2>&1 & WP=$!
sleep 8
(cd devnet && npx tsx alert_demo.ts attack) > $D/attack.log 2>&1
sleep 10
kill $WP $RP 2>/dev/null; pkill -P $VP 2>/dev/null; kill $VP 2>/dev/null
P=$(ss -ltnp 2>/dev/null | grep ':8899 ' | grep -o 'pid=[0-9]*' | cut -d= -f2); [ -n "$P" ] && kill $P
sleep 3
cp devnet/demo_events.jsonl $D/demo_events.jsonl; cp devnet/webhook_received.jsonl $D/webhook_received.jsonl
for f in demo_events.jsonl webhook_received.jsonl state_alert_demo.json; do [ -f $D/bak/$f ] && cp $D/bak/$f devnet/$f; done
echo "multisig=$MS"; grep -c . $D/alerts.jsonl; grep -i "telegram" $D/watch.log | head -3; ss -ltn | grep -c ':8899 '
