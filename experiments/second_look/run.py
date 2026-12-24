"""The second look and the fix writer on a REAL local model — a live check on localhost.

Starts the lab shop, a MIRAGE edge in front of it and `watch` in the Autonomous mode with
a real model behind it — MIRAGE_LLM_BASE (default http://127.0.0.1:1234/v1, a local LM Studio;
any OpenAI-compatible endpoint, hosted ones included) and MIRAGE_LLM_KEY if it needs one — sends a
handful of requests (visitors, then four probes from one address), and records when the path
was closed or proposed, when the model's verdict and fix arrived, and what they said.
Throwaway home directory, so the real ~/.mirage is untouched; starts and stops its own MIRAGE
processes (the model server is the caller's).

Usage: python run.py <repo-root> <work-dir> <model-id> [wait-seconds|default] [fix|nofix]"""
import html, http.client, json, os, re, sqlite3, subprocess, sys, time, threading
from pathlib import Path

import shop

REPO, WORK, MODEL_ID = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
WAIT = sys.argv[4] if len(sys.argv) > 4 else "default"
WITH_FIX = (sys.argv[5] if len(sys.argv) > 5 else "fix") == "fix"
EDGE, CONSOLE = 18098, 18611
A1, VISITOR = "203.0.113.9", "198.51.100.7"
home = WORK / "home-real"
home.mkdir(parents=True, exist_ok=True)
log = WORK / "requests-real.jsonl"
store = home / ".mirage" / "directives.db"
env = {k: v for k, v in os.environ.items() if not k.startswith("MIRAGE_")}
env.update(USERPROFILE=str(home), HOME=str(home), PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8",
           MIRAGE_MODE="autonomous", MIRAGE_LLM_MODEL=MODEL_ID,
           MIRAGE_LLM_BASE=os.environ.get("MIRAGE_LLM_BASE") or "http://127.0.0.1:1234/v1")
for passed_on in ("MIRAGE_LLM_KEY",            # handed on to the MIRAGE processes only; never written anywhere
                  "MIRAGE_LLM_API", "MIRAGE_LLM_EFFORT", "MIRAGE_MODEL_CALLS_PER_HOUR"):
    if os.environ.get(passed_on):
        env[passed_on] = os.environ[passed_on]
if WAIT != "default":
    env["MIRAGE_SECOND_LOOK_WAIT"] = WAIT
procs = {}


def spawn(name, out_name, *args):
    out = open(WORK / out_name, "w", encoding="utf-8")
    procs[name] = (subprocess.Popen([sys.executable, "-m", "mirage", *args], cwd=REPO, env=env,
                                    stdout=out, stderr=subprocess.STDOUT), out)


def stop(name):
    proc, out = procs.pop(name)
    proc.terminate()
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
    out.close()


def cli(*args):
    done = subprocess.run([sys.executable, "-m", "mirage", *args], cwd=REPO, env=env,
                          capture_output=True, text=True, encoding="utf-8", timeout=30)
    return (done.stdout + done.stderr).strip()


def wait_port(port, seconds=25):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            http.client.HTTPConnection("127.0.0.1", port, timeout=1).connect()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def get(path, client, agent="sqlmap/1.7"):
    connection = http.client.HTTPConnection("127.0.0.1", EDGE, timeout=25)
    connection.request("GET", path, headers={"CF-Connecting-IP": client, "User-Agent": agent})
    response = connection.getresponse()
    response.read()
    connection.close()
    return response.status


def console(path="/vulnerabilities"):
    connection = http.client.HTTPConnection("127.0.0.1", CONSOLE, timeout=20)
    connection.request("GET", path, headers={"Host": f"127.0.0.1:{CONSOLE}"})
    text = connection.getresponse().read().decode("utf-8", "replace")
    connection.close()
    return text


def row(page, title):
    found = re.search(r"<dt>" + title + r"</dt>\s*<dd>([\s\S]*?)</dd>", page)
    if not found:
        return None
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", found.group(1)))).strip()


def asked():
    if not store.exists():
        return []
    db = sqlite3.connect(store, timeout=5)
    try:
        return db.execute("SELECT path, state, reason FROM closure_requests").fetchall()
    except sqlite3.Error:
        return []
    finally:
        db.close()


def run(label, visitors):
    for stale in (log, store):
        stale.unlink(missing_ok=True)
    spawn("edge", f"real-{label}-edge.out", "edge", "--upstream", f"http://127.0.0.1:{shop.PORT}", "--port", str(EDGE),
          "--log", str(log), "--trusted-proxies", "127.0.0.1")
    spawn("watch", f"real-{label}-watch.out", "watch", str(log), "--group-by", "ip", "--port", str(CONSOLE))
    result = {"up": wait_port(EDGE) and wait_port(CONSOLE)}
    if visitors:
        for _ in range(2):
            for path in ("/", "/products", "/api/orders?id=1", "/api/orders?id=2"):
                get(path, VISITOR, agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
                time.sleep(0.3)
        time.sleep(2)
    started = time.time()
    for payload in ("1%27", "1%27%20OR%20%271%27=%271", "2%27", "1%20UNION%20SELECT%20password%20FROM%20users--"):
        try:
            get(f"/api/orders?id={payload}", A1)
        except OSError:
            pass
        time.sleep(0.2)
    seen = {"closed": None, "proposed": None, "model_verdict": None, "model_fix": None}
    deadline = started + 300
    while time.time() < deadline and (seen["model_verdict"] is None or (WITH_FIX and seen["model_fix"] is None)
                                      or (seen["closed"] is None and seen["proposed"] is None)):
        now = round(time.time() - started, 1)
        if seen["closed"] is None and "closed  /api/orders" in cli("closures"):
            seen["closed"] = now
        if seen["proposed"] is None and any(state == "proposed" for _, state, _ in asked()):
            seen["proposed"] = now
        page = console()
        look = row(page, "Second look") or ""
        if seen["model_verdict"] is None and ("agrees:" in look or "doubts it:" in look):
            seen["model_verdict"] = now
        if seen["model_fix"] is None and "Written by the model" in page:
            seen["model_fix"] = now
        time.sleep(1.0)
    time.sleep(5)                    # one more turn of the loop, so a late doubt is announced
    page = console()
    result["seconds_after_first_probe"] = seen
    result["second_look"] = row(page, "Second look")
    result["suggested_fix"] = row(page, "Suggested fix")
    result["why"] = row(page, "Why")
    result["store"] = asked()
    result["attacker_gets"] = get("/api/orders?id=1", A1)
    result["visitor_gets"] = get("/api/orders?id=1", VISITOR, agent="Mozilla/5.0")
    (WORK / f"real-{label}-vulnerabilities.html").write_text(
        re.sub(r'<meta http-equiv="refresh"[^>]*>', "", page), encoding="utf-8")
    main = console("/")
    (WORK / f"real-{label}-main.html").write_text(re.sub(r'<meta http-equiv="refresh"[^>]*>', "", main), encoding="utf-8")
    spent = re.search(r'data-spend="total">[\s\S]*?</div>', console("/models"))
    result["asked_of_the_model"] = (re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", spent.group(0).split(">", 1)[1])).strip()[:300]
                                    if spent else None)
    result["alerts"] = [line[:300] for line in (WORK / f"real-{label}-watch.out").read_text(encoding="utf-8").splitlines()
                        if line.startswith("ALERT") and ("PATH" in line or "CLOSE" in line or "SECOND LOOK" in line)]
    stop("watch"); stop("edge")
    time.sleep(1)
    return result


threading.Thread(target=shop.serve, daemon=True).start()
report = {}
try:
    report["A_visitors_use_the_path_too"] = run("evidenced", visitors=True)
    report["B_nobody_else_uses_the_path"] = run("thin", visitors=False)
finally:
    for name in list(procs):
        stop(name)
print(json.dumps(report, indent=1, default=str))
