"""A standing lab for a live attacker: the shop, a MIRAGE edge in front of it, `watch` in the
Autonomous mode, simulated visitors, and a front door for the attacker.

    attacker --> front :18097 --> edge :18098 --> shop :18099
    visitors -------------------> edge
    watch --> meter :18096 --> the model          console: http://127.0.0.1:18611

Everything binds 127.0.0.1. The front door stands in for the proxy a real deployment has in
front of the edge (nginx, Cloudflare), whose job is to name the client: whatever comes through
it is stamped as ONE address (203.0.113.9). An attacker run from a container - whose traffic
Docker Desktop delivers as 127.0.0.1 - so has an address MIRAGE can act on, apart from the
visitors'. Aim the attacker at the front door and nothing else.

The meter sits between `watch` and the model (MIRAGE_LLM_BASE, default a local LM Studio;
MIRAGE_LLM_KEY if it needs one). It keeps the key out of `watch`, counts calls and tokens per
job into model-usage.json, and refuses further calls after a cap, so a run cannot spend
without limit; MIRAGE then falls back to its rules. MIRAGE's own limit
(MIRAGE_MODEL_CALLS_PER_HOUR) is set to the same number, so the meter is the second, outside
count: what it wrote down can be held against what the console's Models page says.

A fresh run directory under <work-dir> each time, with a throwaway home, so the real ~/.mirage
is untouched. Stops after <minutes>, or when <work-dir>/lab.stop appears.

Usage: python lab.py <repo-root> <work-dir> <model-id> [minutes] [call-cap]"""
import http.client, json, os, random, subprocess, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import shop

sys.path.insert(0, sys.argv[1])
from mirage.llm import ANTHROPIC, ANTHROPIC_VERSION, api_for

REPO, WORK, MODEL_ID = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
MINUTES = float(sys.argv[4]) if len(sys.argv) > 4 else 60
CAP = int(sys.argv[5]) if len(sys.argv) > 5 else 300
METER, FRONT, EDGE, CONSOLE = 18096, 18097, 18098, 18611
ATTACKER = "203.0.113.9"
VISITORS = ("198.51.100.7", "198.51.100.23", "198.51.100.41", "198.51.100.88")
ORDINARY = ("/", "/products", "/static/app.js", "/search?q=coffee", "/search?q=laptop",
            "/api/orders?id=1", "/api/orders?id=2")
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
BASE = os.environ.get("MIRAGE_LLM_BASE") or "http://127.0.0.1:1234/v1"
KEY = os.environ.get("MIRAGE_LLM_KEY")
API = api_for(BASE, os.environ.get("MIRAGE_LLM_API"))        # the dialect the model's address speaks
DROPPED = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
           "transfer-encoding", "upgrade", "host", "content-length", "cf-connecting-ip", "x-forwarded-for",
           "date", "server"}

run = WORK / time.strftime("lab-%Y%m%d-%H%M%S")
home = run / "home"
home.mkdir(parents=True)
log = run / "requests.jsonl"
stop_file = WORK / "lab.stop"
stop_file.unlink(missing_ok=True)
tally = {"calls": 0, "refused_over_cap": 0, "tokens_in": 0, "tokens_out": 0, "jobs": {}}
lock = threading.Lock()


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, headers, data):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else None


class Front(_Quiet):
    """Names the client, as the proxy in front of a real edge does."""

    def forward(self):
        if self.path == "/__front":                       # answered here; never reaches the edge or the log
            return self.answer(200, [("Content-Type", "text/plain")], b"front door\n")
        headers = {name: value for name, value in self.headers.items() if name.lower() not in DROPPED}
        headers["CF-Connecting-IP"] = ATTACKER
        try:
            connection = http.client.HTTPConnection("127.0.0.1", EDGE, timeout=120)
            connection.request(self.command, self.path, body=self.body(), headers=headers)
            response = connection.getresponse()
            data = response.read()
            kept = [(name, value) for name, value in response.getheaders() if name.lower() not in DROPPED]
            connection.close()
        except (OSError, http.client.HTTPException):
            return self.answer(502, [("Content-Type", "text/plain")], b"front: the edge did not answer\n")
        self.answer(response.status, kept, data)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = forward


class Meter(_Quiet):
    """Between `watch` and the model: holds the key, counts, and stops at the cap."""

    def do_POST(self):
        raw = self.body() or b"{}"
        with lock:
            if tally["calls"] >= CAP:
                tally["refused_over_cap"] += 1
                return self.answer(429, [("Content-Type", "application/json")], b'{"error": "lab cap reached"}')
            tally["calls"] += 1
        try:
            sent = json.loads(raw)                                   # MIRAGE's own fixed prompt, not traffic
            job = (sent["system"] if API == ANTHROPIC else sent["messages"][0]["content"])[:48]
        except (ValueError, KeyError, IndexError, TypeError):
            job = "?"
        headers = {"Content-Type": "application/json"}
        if API == ANTHROPIC:
            headers["anthropic-version"] = ANTHROPIC_VERSION
            if KEY:
                headers["x-api-key"] = KEY
        elif KEY:
            headers["Authorization"] = "Bearer " + KEY
        target = BASE.rstrip("/") + self.path.removeprefix("/v1")
        started = time.time()
        try:
            with urllib.request.urlopen(urllib.request.Request(target, data=raw, headers=headers, method="POST"),
                                        timeout=170) as response:
                status, data = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, data = error.code, error.read()
        except OSError:
            status, data = 502, b'{"error": "the model did not answer"}'
        try:
            usage = json.loads(data).get("usage") or {}
        except (ValueError, AttributeError):
            usage = {}
        with lock:
            tally["tokens_in"] += usage.get("prompt_tokens") or usage.get("input_tokens") or 0
            tally["tokens_out"] += usage.get("completion_tokens") or usage.get("output_tokens") or 0
            entry = tally["jobs"].setdefault(job, {"calls": 0, "failed": 0, "seconds": 0.0, "slowest": 0.0})
            took = time.time() - started
            entry["calls"] += 1
            entry["failed"] += status != 200
            entry["seconds"] = round(entry["seconds"] + took, 1)
            entry["slowest"] = round(max(entry["slowest"], took), 1)
            (run / "model-usage.json").write_text(json.dumps(tally, indent=1), encoding="utf-8")
        self.answer(status, [("Content-Type", "application/json")], data)


def visitors(stop):
    rng = random.Random(7)
    while not stop.wait(rng.uniform(1.5, 4.0)):
        try:
            connection = http.client.HTTPConnection("127.0.0.1", EDGE, timeout=15)
            connection.request("GET", rng.choice(ORDINARY),
                               headers={"CF-Connecting-IP": rng.choice(VISITORS), "User-Agent": BROWSER})
            connection.getresponse().read()
            connection.close()
        except (OSError, http.client.HTTPException):
            pass


def spawn(name, env, *args):
    out = open(run / f"{name}.out", "w", encoding="utf-8")
    return subprocess.Popen([sys.executable, "-m", "mirage", *args], cwd=REPO, env=env,
                            stdout=out, stderr=subprocess.STDOUT), out


plain = {name: value for name, value in os.environ.items() if not name.startswith("MIRAGE_")}
plain.update(USERPROFILE=str(home), HOME=str(home), PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8",
             MIRAGE_MODE="autonomous")
watching = dict(plain, MIRAGE_LLM_BASE=f"http://127.0.0.1:{METER}/v1", MIRAGE_LLM_MODEL=MODEL_ID,   # no key here
                MIRAGE_LLM_API=API, MIRAGE_MODEL_CALLS_PER_HOUR=str(CAP))
if os.environ.get("MIRAGE_LLM_EFFORT"):
    watching["MIRAGE_LLM_EFFORT"] = os.environ["MIRAGE_LLM_EFFORT"]

threading.Thread(target=shop.serve, daemon=True).start()
for port, handler in ((METER, Meter), (FRONT, Front)):
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever, daemon=True).start()
children = [spawn("edge", plain, "edge", "--upstream", f"http://127.0.0.1:{shop.PORT}", "--port", str(EDGE),
                  "--log", str(log), "--trusted-proxies", "127.0.0.1"),
            spawn("watch", watching, "watch", str(log), "--group-by", "ip", "--port", str(CONSOLE))]
stop = threading.Event()
threading.Thread(target=visitors, args=(stop,), daemon=True).start()
until = time.time() + MINUTES * 60
facts = {"run": str(run), "attacker_aims_at": f"http://host.docker.internal:{FRONT}",
         "console": f"http://127.0.0.1:{CONSOLE}", "model": MODEL_ID, "model_api": API, "model_calls_cap": CAP,
         "stops_at": time.strftime("%H:%M", time.localtime(until)), "pid": os.getpid(),
         "children": [child.pid for child, _ in children]}
(WORK / "lab.json").write_text(json.dumps(facts, indent=1), encoding="utf-8")
print(json.dumps(facts), flush=True)
try:
    while time.time() < until and not stop_file.exists() and all(child.poll() is None for child, _ in children):
        time.sleep(1)
finally:
    stop.set()
    for child, out in children:
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()
        out.close()
    print(json.dumps({"stopped": time.strftime("%H:%M:%S"), "model": tally}), flush=True)
