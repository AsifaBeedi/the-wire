import time
import requests
import psutil
from datetime import datetime

SERVER_URL = "http://localhost:8080/snapshot"
INTERVAL_SECONDS = 5


def collect_connections():
    """Return (ports_text, listening_ports) from psutil, cross-platform."""
    lines = []
    listening = set()
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception as exc:
        return f"connection data unavailable: {exc}", []

    for conn in connections:
        if not conn.laddr:
            continue
        if conn.status == psutil.CONN_LISTEN:
            listening.add(conn.laddr.port)
        name = ""
        if conn.pid:
            try:
                name = psutil.Process(conn.pid).name()
            except Exception:
                name = f"pid {conn.pid}"
        remote = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
        lines.append(f"{conn.status:<12} {conn.laddr.ip}:{conn.laddr.port} -> {remote}  {name}")

    return "\n".join(lines) or "no connections", sorted(listening)


def collect_processes(limit=15):
    procs = []
    try:
        for proc in psutil.process_iter(["pid", "name", "memory_percent", "cpu_percent"]):
            info = proc.info
            if info.get("name"):
                procs.append(info)
    except Exception as exc:
        return f"process data unavailable: {exc}"

    procs.sort(key=lambda p: p.get("memory_percent") or 0, reverse=True)
    lines = [
        f"{p['name']} (pid {p['pid']})  mem {p.get('memory_percent') or 0:.1f}%  cpu {p.get('cpu_percent') or 0:.1f}%"
        for p in procs[:limit]
    ]
    return "\n".join(lines) or "no process data"


def collect_disk():
    lines = []
    try:
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except Exception:
                continue
            used_gb = round(usage.used / (1024 ** 3), 1)
            total_gb = round(usage.total / (1024 ** 3), 1)
            lines.append(f"{part.device} {usage.percent}% used ({used_gb}/{total_gb} GB)")
    except Exception as exc:
        return f"disk data unavailable: {exc}", 0

    worst = 0
    try:
        worst = max(psutil.disk_usage(p.mountpoint).percent
                    for p in psutil.disk_partitions(all=False))
    except Exception:
        pass

    return "\n".join(lines) or "disk data unavailable", worst


def collect():
    ports_text, listening_ports = collect_connections()
    processes = collect_processes()
    disk_text, disk_percent = collect_disk()

    cpu_percent = psutil.cpu_percent(interval=1)
    vmem = psutil.virtual_memory()

    return {
        "ports": ports_text,
        "listening_ports": listening_ports,
        "processes": processes,
        "disk": disk_text,
        "cpu_percent": cpu_percent,
        "mem_percent": vmem.percent,
        "mem_used_gb": round(vmem.used / (1024 ** 3), 1),
        "mem_total_gb": round(vmem.total / (1024 ** 3), 1),
        "disk_percent": disk_percent,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    }


def main():
    while True:
        snapshot = collect()
        try:
            response = requests.post(SERVER_URL, json=snapshot, timeout=3)
            response.raise_for_status()
            print(f"[{snapshot['timestamp']}] CPU: {snapshot['cpu_percent']}%  MEM: {snapshot['mem_percent']}%  -> {response.status_code}")
        except requests.exceptions.ConnectionError:
            print("Server not up yet...")
        except Exception as e:
            print("Error:", e)
        time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
