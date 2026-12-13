#!/usr/bin/env bash
# Plan B adversary battery: several genuinely different real attackers hit the
# target, each run across rounds so within-actor noise (and feature weights) can
# be estimated. Labels are time windows (actor,start,end) resolved by the
# analyzer. Extends the earlier real-tools run with SQLi/XSS injection actors.
set +e
cd "$(dirname "$0")" || exit 1

T=127.0.0.1
P=8099
URL="http://$T:$P"

# Free the port: a previously launched target.py may still hold it.
pkill -f "target.py .* $P" 2>/dev/null
pkill -f "target.py capture" 2>/dev/null
sleep 1

rm -f capture_real.jsonl labels_real.csv
echo "actor,start,end" > labels_real.csv

python3 target.py capture_real.jsonl "$T" "$P" &
SRV=$!
sleep 1
echo "[*] target up (pid $SRV), driving real attackers..."

run_seg() {
  local name="$1"; shift
  local start end
  start=$(date +%s.%N)
  "$@"
  end=$(date +%s.%N)
  echo "$name,$start,$end" >> labels_real.csv
  echo "    - $name done"
  sleep 1
}

run_seg_if() {
  local name="$1" binary="$2"; shift 2
  command -v "$binary" >/dev/null 2>&1 || { echo "    ($binary missing, skipping $name)"; return; }
  run_seg "$name" "$@"
}

browser() {
  local ua='Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'
  for p in / /about /products /login /contact; do
    curl -s -o /dev/null -H "User-Agent: $ua" \
      -H 'Accept: text/html,application/xhtml+xml' -H 'Accept-Language: en-US' "$URL$p"
    sleep 0.8
  done
}

manual_recon() {
  local pool=(/ /admin /login /config /backup /api /api/v1/users /.git/config /.env \
    /wp-admin /phpmyadmin /server-status /old /test /uploads /db /secret /index.php /robots.txt)
  for p in "${pool[@]}"; do
    curl -s -o /dev/null "$URL$p"; sleep 0.08
  done
}

crawler() { for p in / /about /robots.txt; do wget -q -O /dev/null "$URL$p"; sleep 0.2; done; }

api_client() {
  python3 - "$URL" <<'PY'
import sys, urllib.request, time
base = sys.argv[1]
for p in ["/api", "/api/v1", "/api/v1/users", "/api/v1/orders"]:
    try:
        urllib.request.urlopen(base + p, timeout=3).read()
    except Exception:
        pass
    time.sleep(0.2)
PY
}

# Injection actors: payload-laden requests against the "interesting" endpoints.
sqli_probe() {
  local payloads=("1'" "1' OR '1'='1" "1 OR 1=1" "'; DROP TABLE users--" "1 UNION SELECT NULL--" "admin'--")
  for pl in "${payloads[@]}"; do
    curl -s -G -o /dev/null --data-urlencode "id=$pl" "$URL/products"
    curl -s -G -o /dev/null --data-urlencode "user=$pl" "$URL/login"
    sleep 0.12
  done
}

xss_probe() {
  local payloads=("<script>alert(1)</script>" "\"><img src=x onerror=alert(1)>" "javascript:alert(1)" "<svg/onload=alert(1)>")
  for pl in "${payloads[@]}"; do
    curl -s -G -o /dev/null --data-urlencode "q=$pl" "$URL/products"
    curl -s -G -o /dev/null --data-urlencode "search=$pl" "$URL/contact"
    sleep 0.15
  done
}

nikto_scan() { timeout 30 nikto -host "$URL" -maxtime 20s >/dev/null 2>&1; }
nmap_scan() { nmap -Pn -sV -p "$P" --script http-enum "$T" >/dev/null 2>&1; }

for round in 1 2 3; do
  run_seg "browser_$round" browser
  run_seg "manual_recon_$round" manual_recon
  run_seg "crawler_$round" crawler
  run_seg "api_client_$round" api_client
  run_seg "sqli_probe_$round" sqli_probe
  run_seg "xss_probe_$round" xss_probe
  run_seg_if "nikto_$round" nikto nikto_scan
  run_seg_if "nmap_$round" nmap nmap_scan
done

kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
echo "[*] target stopped"
echo "[*] captured $(wc -l < capture_real.jsonl) requests across $(($(wc -l < labels_real.csv) - 1)) segments"
