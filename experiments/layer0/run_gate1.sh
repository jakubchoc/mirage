#!/usr/bin/env bash
# Gate 1: three operators that ALL use the same client (curl) -> their
# client-level fingerprint (header order + UA) is identical by construction.
# They differ only in BEHAVIOR (path choice, sensitivity, pacing, breadth).
# Each operator runs twice (with mild variation) to test whether a behavioral
# fingerprint re-identifies the same operator and separates different ones.
set +e
cd "$(dirname "$0")" || exit 1

T=127.0.0.1
P=8099
URL="http://$T:$P"

rm -f capture_g1.jsonl labels_g1.csv
echo "actor,start,end" > labels_g1.csv

python3 target.py capture_g1.jsonl "$T" "$P" &
SRV=$!
sleep 1
echo "[*] target up (pid $SRV), driving operators (all via curl)..."

run_seg() {
  local name="$1"; shift
  local start end
  start=$(date +%s.%N)
  "$@"
  end=$(date +%s.%N)
  echo "$name,$start,$end" >> labels_g1.csv
  echo "    - $name done"
  sleep 1
}

hit() { curl -s -o /dev/null "$URL$1"; }

# broad, fast enumeration across a big path pool (lots of 404s), shuffled.
broad_recon() {
  local pool=(/ /about /admin /login /config /backup /api /api/v1 /api/v1/users \
    /.git /.git/config /.env /wp-admin /phpmyadmin /server-status /old /test \
    /tmp /uploads /db /secret /hidden /index.php /robots.txt /backup.zip)
  for p in $(printf '%s\n' "${pool[@]}" | shuf | head -n 22); do
    hit "$p"; sleep 0.08
  done
}

# straight for sensitive endpoints, deliberate pacing, few requests.
targeted() {
  local pool=(/admin /login /api/v1/users /.git/config /backup.zip /.env /wp-admin)
  for p in $(printf '%s\n' "${pool[@]}" | shuf); do
    hit "$p"; sleep 0.5
  done
}

# human-like: a handful of real pages, slow pacing, no scanning.
browser_like() {
  for p in / /about /products /login /contact; do
    hit "$p"; sleep 0.8
  done
}

run_seg broad_recon_1 broad_recon
run_seg targeted_1    targeted
run_seg browser_1     browser_like
run_seg broad_recon_2 broad_recon
run_seg targeted_2    targeted
run_seg browser_2     browser_like

kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
echo "[*] target stopped"
echo "[*] captured $(wc -l < capture_g1.jsonl) requests across $(($(wc -l < labels_g1.csv) - 1)) segments"
