from dotenv import load_dotenv
load_dotenv()

import json
import os
import threading
import time
from collections import deque
from flask import Flask, request, jsonify, send_from_directory, abort, Response
from groq import Groq


class AlertStore:
    def __init__(self, maxlen=50):
        self._items = deque(maxlen=maxlen)

    def __len__(self):
        return len(self._items)

    def append(self, item):
        if not item:
            return
        if any(existing.get("msg") == item.get("msg") and existing.get("time") == item.get("time") for existing in self._items):
            return
        self._items.appendleft(item)

    def list(self, limit=None):
        items = list(self._items)
        if limit is not None:
            return items[:limit]
        return items

    def load(self, items):
        self._items = deque(items, maxlen=self._items.maxlen)

    def clear(self):
        self._items.clear()

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(BASE_DIR, "data", "state.json")

LOCAL_ADDRESSES = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}

latest_snapshot = {}
last_received = 0.0
history = deque(maxlen=120)
snapshots = deque(maxlen=20)
alerts = AlertStore(maxlen=50)
_state_lock = threading.Lock()

AI_CACHE_SECONDS = 60
_ai_cache = {}  # mode -> (timestamp, explanation)
_groq_client = None

SUSPICIOUS_PORTS = {
    "9001": "Tor relay",
    "4444": "Metasploit default",
    "31337": "Back Orifice",
    "1080": "SOCKS proxy",
    "6667": "IRC botnet",
    "23": "Telnet (unencrypted)",
}

PROMPTS = {
    "security": "You are a security analyst reviewing this machine's own diagnostics for its "
                "owner. In under 200 words, respond in exactly this structure:\n"
                "WHAT IS SUSPICIOUS: the specific ports, processes, or connections that stand "
                "out, each rated HIGH / MED / LOW (or say nothing stands out).\n"
                "WHY IT MATTERS: what each finding could mean in plain terms.\n"
                "WHAT TO DO NOW: one concrete action to take right now.\n"
                "Use actual process names and port numbers from the data. Be direct.",
    "performance": "You are a performance engineer. In under 200 words, respond in exactly "
                   "this structure:\n"
                   "TOP CONSUMERS: what is using the most CPU, memory, or disk, with the "
                   "actual numbers from the data.\n"
                   "IS IT NORMAL: whether this is typical for a developer machine.\n"
                   "FIX FIRST: the one change that would speed things up the most.",
    "learn": "You are a patient teacher explaining to a beginner. In under 200 words: "
             "pick 2-3 things visible in this data. Explain what each one IS and why "
             "it exists on this machine. Make it feel interesting. Use plain English — "
             "no jargon without explanation.",
}


@app.before_request
def restrict_to_localhost():
    if (request.remote_addr or "") not in LOCAL_ADDRESSES:
        abort(403)


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            state = json.load(f)
    except FileNotFoundError:
        return
    except Exception as exc:
        print(f"Could not load saved state: {exc}")
        return
    history.extend(state.get("history", [])[-history.maxlen:])
    alerts.load(state.get("alerts", []))


def save_state():
    try:
        with _state_lock:
            os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
            tmp = STATE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"history": list(history), "alerts": alerts.list()}, f)
            os.replace(tmp, STATE_FILE)
    except Exception as exc:
        print(f"Could not save state: {exc}")


def detect_alerts(snapshot):
    if not isinstance(snapshot, dict):
        return

    timestamp = snapshot.get("timestamp", "")
    cpu_percent = snapshot.get("cpu_percent", 0)
    mem_percent = snapshot.get("mem_percent", 0)
    disk_percent = snapshot.get("disk_percent", 0)

    listening = snapshot.get("listening_ports")
    if isinstance(listening, list):
        open_ports = {str(p) for p in listening}
    else:
        # Older collectors only send raw netstat text; fall back to containment.
        text = snapshot.get("ports", "") or ""
        open_ports = {port for port in SUSPICIOUS_PORTS if port in text}

    for port, label in SUSPICIOUS_PORTS.items():
        if port in open_ports:
            alerts.append({
                "time": timestamp,
                "severity": "HIGH",
                "msg": f"Suspicious port {port} open — {label}",
            })

    if cpu_percent > 80:
        alerts.append({
            "time": timestamp,
            "severity": "HIGH",
            "msg": f"CPU at {cpu_percent}% — system under heavy load",
        })
    elif cpu_percent > 60:
        alerts.append({
            "time": timestamp,
            "severity": "MED",
            "msg": f"CPU at {cpu_percent}% — elevated usage",
        })

    if mem_percent > 90:
        alerts.append({
            "time": timestamp,
            "severity": "HIGH",
            "msg": f"Memory critical: {mem_percent}% used",
        })

    if disk_percent > 90:
        alerts.append({
            "time": timestamp,
            "severity": "MED",
            "msg": f"Disk almost full: {disk_percent}% used",
        })


@app.route("/snapshot", methods=["POST"])
def receive_snapshot():
    global latest_snapshot, last_received
    snapshot = request.get_json(silent=True)
    if not isinstance(snapshot, dict):
        return jsonify({"status": "error", "reason": "expected a JSON object"}), 400

    latest_snapshot = snapshot
    last_received = time.time()
    snapshots.append(snapshot)

    history.append({
        "time": snapshot.get("timestamp"),
        "cpu": snapshot.get("cpu_percent"),
        "mem": snapshot.get("mem_percent"),
    })

    detect_alerts(snapshot)
    save_state()

    return jsonify({"status": "ok"})


@app.route("/metrics")
def metrics():
    current = {}
    if latest_snapshot:
        current = {
            "cpu": latest_snapshot.get("cpu_percent"),
            "mem": latest_snapshot.get("mem_percent"),
            "mem_used": latest_snapshot.get("mem_used_gb"),
            "mem_total": latest_snapshot.get("mem_total_gb"),
            "disk": latest_snapshot.get("disk_percent"),
            "ports": latest_snapshot.get("ports"),
            "timestamp": latest_snapshot.get("timestamp"),
            "age_seconds": round(time.time() - last_received) if last_received else None,
        }

    return jsonify({
        "history": list(history)[-30:],
        "alerts": alerts.list(10),
        "current": current,
    })


@app.route("/export")
def export():
    payload = json.dumps({
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "history": list(history),
        "alerts": alerts.list(),
        "snapshots": list(snapshots),
    }, indent=2)
    return Response(payload, mimetype="application/json", headers={
        "Content-Disposition": "attachment; filename=thewire-export.json",
    })


def get_groq_client():
    global _groq_client
    if _groq_client is None:
        _groq_client = Groq()
    return _groq_client


@app.route("/explain/<mode>")
def explain(mode):
    if mode not in PROMPTS:
        return jsonify({"explanation": "Unknown mode."}), 400

    if not latest_snapshot:
        return jsonify({"explanation": "No data yet. Is collector.py running?"})

    cached = _ai_cache.get(mode)
    if cached and time.time() - cached[0] < AI_CACHE_SECONDS:
        return jsonify({"explanation": cached[1], "cached": True})

    ports = (latest_snapshot.get("ports") or "")[:800]
    processes = (latest_snapshot.get("processes") or "")[:600]
    disk = latest_snapshot.get("disk", "no data")
    cpu_percent = latest_snapshot.get("cpu_percent")
    mem_percent = latest_snapshot.get("mem_percent")

    base_context = f"""System data:
PORTS: {ports}
PROCESSES: {processes}
DISK: {disk}
CPU: {cpu_percent}%  MEM: {mem_percent}%"""

    prompt = f"{base_context}\n\n{PROMPTS[mode]}"

    try:
        chat = get_groq_client().chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=1024,
        )
        explanation = chat.choices[0].message.content
        _ai_cache[mode] = (time.time(), explanation)
    except Exception:
        explanation = "AI analysis unavailable right now. Please check your Groq credentials or service status."

    return jsonify({"explanation": explanation})


@app.route("/")
def dashboard():
    return send_from_directory(BASE_DIR, "dashboard.html")


if __name__ == "__main__":
    load_state()
    print("Starting The Wire v2 on http://localhost:8080")
    app.run(host="127.0.0.1", port=8080, debug=False)
