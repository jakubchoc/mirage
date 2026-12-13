#!/usr/bin/env bash
# Layer-0 capture: start the logging target, drive several distinct real
# clients ("actors") against it on localhost, label each by time window,
# then stop the target. Two actors are repeated to test fingerprint stability.
set +e
cd "$(dirname "$0")" || exit 1

T=127.0.0.1
P=8099
URL="http://$T:$P"

rm -f capture.jsonl labels.csv
echo "actor,start,end" > labels.csv

python3 target.py capture.jsonl "$T" "$P" &
SRV=$!
sleep 1
echo "[*] target up (pid $SRV), driving actors..."

run_seg() {
  local name="$1"; shift
  local start end
  start=$(date +%s.%N)
  "$@"
  end=$(date +%s.%N)
  echo "$name,$start,$end" >> labels.csv
  echo "    - $name done"
  sleep 1
}

# like run_seg but only labels the segment if the actor actually ran (rc 0)
run_seg_if() {
  local name="$1"; shift
  local start end
  start=$(date +%s.%N)
  if "$@"; then
    end=$(date +%s.%N)
    echo "$name,$start,$end" >> labels.csv
    echo "    - $name done"
    sleep 1
  fi
}

# ---- actor definitions (each a genuinely different HTTP client) ----

browserish() {
  local ua='Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'
  for p in / /about /products /login /contact; do
    curl -s -o /dev/null \
      -H "User-Agent: $ua" \
      -H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' \
      -H 'Accept-Language: en-US,en;q=0.5' \
      -H 'Accept-Encoding: gzip, deflate' \
      -H 'Connection: keep-alive' \
      -H 'Upgrade-Insecure-Requests: 1' \
      "$URL$p"
    sleep 0.8   # human-ish pacing
  done
}

curl_default() {
  for p in / /about /nonexistent; do
    curl -s -o /dev/null "$URL$p"
    sleep 0.2
  done
}

wget_actor() {
  for p in / /robots.txt; do
    wget -q -O /dev/null "$URL$p" 2>/dev/null
    sleep 0.2
  done
}

python_actor() {
  python3 - "$URL" <<'PY'
import sys, urllib.request, time
base = sys.argv[1]
for p in ["/", "/about", "/api/v1/users"]:
    try:
        urllib.request.urlopen(base + p, timeout=3).read()
    except Exception:
        pass
    time.sleep(0.2)
PY
}

nmap_actor() {
  nmap -Pn -p "$P" --script http-enum,http-headers,http-title "$T" >/dev/null 2>&1
}

nikto_actor() {
  if command -v nikto >/dev/null 2>&1; then
    timeout 30 nikto -host "$URL" -maxtime 20s >/dev/null 2>&1
    return 0
  fi
  echo "    (nikto not installed, skipping)"
  return 1
}

# ---- run them (order matters only for labelling; sequential, no overlap) ----
run_seg browser_1 browserish
run_seg curl_1    curl_default
run_seg wget_1    wget_actor
run_seg python_1  python_actor
run_seg nmap_1    nmap_actor
run_seg_if nikto_1 nikto_actor
# stability repeats (same actor type, later in time):
run_seg browser_2 browserish
run_seg curl_2    curl_default

kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
echo "[*] target stopped"
echo "[*] captured $(wc -l < capture.jsonl) requests across $(($(wc -l < labels.csv) - 1)) labelled segments"
