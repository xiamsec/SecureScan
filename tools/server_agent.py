#!/usr/bin/env python3
"""
SecureScan server agent — optional, for the Load & Stress test's live server panel.

Run it ON THE SERVER you are load-testing (only your own). Standard library only,
read-only: CPU %, RAM %, load average from /proc, plus PHP-FPM workers when you
give it a status command. Every request must carry the token.

  python3 server_agent.py --token "$(openssl rand -hex 16)" --port 9101 \
      --fpm-cmd "docker compose -p ancbd exec -T app sh -c 'SCRIPT_NAME=/status SCRIPT_FILENAME=/status REQUEST_METHOD=GET cgi-fcgi -bind -connect 127.0.0.1:9000'"

Then in SecureScan → Load test settings → Server agent URL:
  http://<server-ip>:9101/metrics?token=<the token>

Open the port only to the machine running SecureScan (e.g. `ufw allow from <mac-ip> to any port 9101`),
and stop the agent (Ctrl+C) when the test is over.
"""
import argparse
import hmac
import json
import os
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

_last_cpu = None


def cpu_pct():
    global _last_cpu
    with open("/proc/stat") as f:
        vals = [int(x) for x in f.readline().split()[1:]]
    idle, total = vals[3] + vals[4], sum(vals)
    prev, _last_cpu = _last_cpu, (idle, total)
    if not prev or total == prev[1]:
        return None
    return round(100 * (1 - (idle - prev[0]) / (total - prev[1])), 1)


def mem_pct():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k] = int(v.split()[0])
    return round(100 * (1 - info.get("MemAvailable", 0) / max(info.get("MemTotal", 1), 1)), 1)


def fpm(cmd):
    if not cmd:
        return None
    try:
        out = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=3).stdout
    except subprocess.TimeoutExpired:
        return {"error": "fpm status timeout"}
    num = lambda label: int((re.search(rf"{label}:\s+(\d+)", out) or [0, 0])[1])
    return {"active": num("active processes"), "total": num("total processes"), "queue": num("listen queue"),
            "max_reached": num("max children reached")}


def main():
    ap = argparse.ArgumentParser(description="Read-only metrics for SecureScan load tests")
    ap.add_argument("--token", required=True, help="shared secret; requests need ?token=…")
    ap.add_argument("--port", type=int, default=9101)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--fpm-cmd", default="", help="command printing the PHP-FPM status page (optional)")
    args = ap.parse_args()
    cpu_pct()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urlparse(self.path)
            token = (parse_qs(u.query).get("token") or [""])[0]
            if u.path != "/metrics" or not hmac.compare_digest(token, args.token):
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps({"ts": time.time(), "cpu_pct": cpu_pct(), "mem_pct": mem_pct(),
                               "load1": round(os.getloadavg()[0], 2), "cpus": os.cpu_count(), "fpm": fpm(args.fpm_cmd)}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    print(f"SecureScan agent on {args.bind}:{args.port} — GET /metrics?token=… (Ctrl+C to stop)")
    ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
