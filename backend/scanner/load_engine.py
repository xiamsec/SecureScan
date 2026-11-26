# scanner/load_engine.py
# Load & Stress category: a multi-process load generator.
#
#   parent (FastAPI loop)  ── control queue per worker ──▶  worker processes (one per CPU core)
#          ▲                                                   each: asyncio + aiohttp, N virtual visitors,
#          └──────────── 1-second stats (count, errors, latency histogram) ┘   own cookies per visitor
#
# Read-only: GET requests to same-site pages only. Limits: visitors, RPS cap,
# total requests, duration — plus auto-stop on error rate / p95 and the scan's
# Cancel button (emergency stop reaches every worker within ~1 s).
from __future__ import annotations

import asyncio
import bisect
import json
import multiprocessing as mp
import os
import queue as queue_mod
import random
import time
from collections import Counter
from typing import Dict, List, Optional

from config.settings import settings
from scanner.core import FindingObj

# Latency histogram: log-spaced bucket edges in ms (1 ms … 120 s, +10 % each).
EDGES: List[float] = []
_e = 1.0
while _e < 120_000:
    EDGES.append(round(_e, 2))
    _e *= 1.1
EDGES.append(float("inf"))


def bucket(ms: float) -> int:
    return bisect.bisect_left(EDGES, ms)


def hist_pct(hist: Dict[int, int], q: float) -> float:
    total = sum(hist.values())
    if not total:
        return 0.0
    need, run = q / 100 * total, 0
    for i in sorted(hist):
        run += hist[i]
        if run >= need:
            return EDGES[min(i, len(EDGES) - 2)]
    return EDGES[-2]


def F(vuln_type, severity, url, evidence, confidence="info", payload=""):
    return FindingObj(vuln_type, severity, url, payload, evidence, category="load", confidence=confidence)


# ───────────────────────────── worker process ─────────────────────────────
def worker_main(wid: int, cfg: dict, ctrl, out, stop) -> None:
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65_536), hard))  # macOS default is 256 sockets
    except (ImportError, ValueError, OSError):
        pass
    try:
        import uvloop  # optional, ~2x throughput
        uvloop.install()
    except ImportError:
        pass
    asyncio.run(_worker(wid, cfg, ctrl, out, stop))


async def _worker(wid, cfg, ctrl, out, stop) -> None:
    import aiohttp

    base, paths, timeout, think = cfg["base"], cfg["paths"], cfg["timeout"], cfg["think"]
    headers = {"User-Agent": cfg["ua"], "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Encoding": "gzip, deflate"}
    if cfg.get("host_header"):
        headers.update({"Host": cfg["host_header"], "X-Forwarded-Proto": "https"})
    connector = aiohttp.TCPConnector(limit=0, ssl=None if cfg["verify_tls"] else False, ttl_dns_cache=300, enable_cleanup_closed=True)
    state = {"users": 0, "rps": 0.0, "next_slot": 0.0}
    win = {"count": 0, "ok": 0, "bytes": 0, "errors": Counter(), "hist": Counter()}
    tasks: Dict[int, asyncio.Task] = {}

    async def slot():
        if state["rps"] <= 0:
            return
        now = time.monotonic()
        at = max(now, state["next_slot"])
        state["next_slot"] = at + 1.0 / state["rps"]
        if at > now:
            await asyncio.sleep(at - now)

    async def visitor(uid: int):
        jar = aiohttp.CookieJar(unsafe=True)
        async with aiohttp.ClientSession(connector=connector, connector_owner=False, cookie_jar=jar, headers=headers,
                                         timeout=aiohttp.ClientTimeout(total=timeout)) as s:
            while not stop.is_set() and uid < state["users"]:
                await slot()
                if stop.is_set():
                    break
                path = paths[0] if random.random() < 0.2 else random.choice(paths)
                t0 = time.perf_counter()
                err = None
                try:
                    async with s.get(base + path, allow_redirects=True, max_redirects=5) as r:
                        body = await r.read()
                        st = r.status
                        if st >= 500:
                            err = f"HTTP {st}"
                        elif st in (403, 429, 503) and (r.headers.get("cf-mitigated") or b"Just a moment" in body[:3000]):
                            err = "blocked by CDN/WAF"
                        elif st >= 400:
                            err = f"HTTP {st}"
                        win["bytes"] += len(body)
                except asyncio.TimeoutError:
                    err = "timeout"
                except aiohttp.ClientError as e:
                    err = "connection: " + e.__class__.__name__
                ms = (time.perf_counter() - t0) * 1000
                win["count"] += 1
                if err:
                    win["errors"][err] += 1
                else:
                    win["ok"] += 1
                    win["hist"][bucket(ms)] += 1
                if think > 0:
                    await asyncio.sleep(random.uniform(0, 2 * think))
        tasks.pop(uid, None)

    last = time.monotonic()
    while not stop.is_set():
        try:
            while True:
                msg = ctrl.get_nowait()
                state["users"], state["rps"] = int(msg["users"]), float(msg["rps"])
        except queue_mod.Empty:
            pass
        # start missing visitors gradually (≤ 50 per 100 ms tick) — visitors above the target exit on their own
        for uid in [u for u in range(state["users"]) if u not in tasks][:50]:
            tasks[uid] = asyncio.create_task(visitor(uid))
        await asyncio.sleep(0.1)
        if time.monotonic() - last >= 1.0:
            last = time.monotonic()
            out.put({"wid": wid, "count": win["count"], "ok": win["ok"], "bytes": win["bytes"], "active": len(tasks),
                     "errors": dict(win["errors"]), "hist": dict(win["hist"])})
            win.update(count=0, ok=0, bytes=0, errors=Counter(), hist=Counter())
    for t in list(tasks.values()):
        t.cancel()
    await asyncio.gather(*tasks.values(), return_exceptions=True)
    await connector.close()


# ───────────────────────────── parent / controller ─────────────────────────────
def clamp_options(opts: dict) -> dict:
    """UI options → the server's hard caps (config.settings)."""
    o = dict(opts)
    cap = settings.LOAD_MAX_USERS
    o["steps"] = sorted({max(1, min(cap, int(x))) for x in (o.get("steps") or [1, 5, 10]) if str(x).strip()})[:20] or [1]
    o["step_seconds"] = max(5, min(600, int(o.get("step_seconds") or 30)))
    o["think_seconds"] = max(0.0, min(30.0, float(o.get("think_seconds") or 0)))
    o["max_rps"] = max(0, min(settings.LOAD_MAX_RPS, int(o.get("max_rps") or 0)))
    o["max_requests"] = max(100, min(settings.LOAD_MAX_REQUESTS, int(o.get("max_requests") or 200_000)))
    o["spike_users"] = max(1, min(cap, int(o.get("spike_users") or 50)))
    o["spike_seconds"] = max(5, min(300, int(o.get("spike_seconds") or 20)))
    o["soak_users"] = max(1, min(cap, int(o.get("soak_users") or 10)))
    o["soak_minutes"] = max(1, min(settings.LOAD_MAX_DURATION_SECONDS // 60, int(o.get("soak_minutes") or 10)))
    o["stop_error_pct"] = max(0.5, min(100.0, float(o.get("stop_error_pct") or 5)))
    o["stop_p95_ms"] = max(200, min(120_000, int(o.get("stop_p95_ms") or 5000)))
    o["timeout_seconds"] = max(2, min(120, int(o.get("timeout_seconds") or 30)))
    for k in ("ramp", "spike", "soak"):
        o[k] = bool(o.get(k, k == "ramp"))
    if not (o["ramp"] or o["spike"] or o["soak"]):
        o["ramp"] = True
    o["host_header"] = str(o.get("host_header") or "").strip()[:255]
    o["agent_url"] = str(o.get("agent_url") or "").strip()[:500]
    return o


def build_plan(o: dict) -> List[dict]:
    plan = []
    if o["ramp"]:
        plan += [{"name": f"Ramp {u} visitors", "kind": "ramp", "users": u, "seconds": o["step_seconds"]} for u in o["steps"]]
    if o["spike"]:
        base = max(1, min(o["steps"][0], o["spike_users"] // 10))
        plan += [{"name": f"Spike baseline {base}", "kind": "spike_base", "users": base, "seconds": 15},
                 {"name": f"Spike {o['spike_users']} visitors", "kind": "spike", "users": o["spike_users"], "seconds": o["spike_seconds"]},
                 {"name": f"Spike recovery {base}", "kind": "spike_recover", "users": base, "seconds": 20}]
    if o["soak"]:
        plan.append({"name": f"Soak {o['soak_users']} visitors", "kind": "soak", "users": o["soak_users"], "seconds": o["soak_minutes"] * 60})
    total, out = 0, []
    for ph in plan:  # whole run never longer than the duration cap
        if total + ph["seconds"] > settings.LOAD_MAX_DURATION_SECONDS:
            break
        total += ph["seconds"]
        out.append(ph)
    return out


class Window:
    def __init__(self):
        self.count = self.ok = self.bytes = 0
        self.errors: Counter = Counter()
        self.hist: Counter = Counter()

    def add(self, m: dict):
        self.count += m["count"]
        self.ok += m["ok"]
        self.bytes += m["bytes"]
        self.errors.update(m["errors"])
        self.hist.update({int(k): v for k, v in m["hist"].items()})

    def merge(self, w: "Window"):
        self.count += w.count
        self.ok += w.ok
        self.bytes += w.bytes
        self.errors.update(w.errors)
        self.hist.update(w.hist)

    def summary(self, seconds: float) -> dict:
        errs = sum(self.errors.values())
        pq = (lambda q: hist_pct(self.hist, q)) if self.hist else (lambda q: None)  # None = no successful answer
        return {"requests": self.count, "rps": round(self.count / max(seconds, 0.001), 1),
                "err_pct": round(100 * errs / max(self.count, 1), 2),
                "p50": pq(50), "p95": pq(95), "p99": pq(99),
                "timeouts": self.errors.get("timeout", 0), "http5xx": sum(v for k, v in self.errors.items() if k.startswith("HTTP 5")),
                "blocked": self.errors.get("blocked by CDN/WAF", 0), "errors": dict(self.errors.most_common(6)),
                "mbps": round(self.bytes * 8 / max(seconds, 0.001) / 1e6, 2)}


async def run_load(ctx, opts: dict) -> List[FindingObj]:
    o = clamp_options(opts)
    plan = build_plan(o)
    paths = ctx.load_paths or ["/"]
    peak = max(ph["users"] for ph in plan)
    workers = settings.LOAD_WORKERS or (os.cpu_count() or 2)
    workers = max(1, min(workers, (peak + 199) // 200, 32))  # ≤ ~200 visitors per worker below the CPU count
    base = (ctx.load_base or ctx.origin).rstrip("/")
    cfg = {"base": base, "paths": paths, "timeout": o["timeout_seconds"], "think": o["think_seconds"], "ua": ctx.ua + " load",
           "host_header": o["host_header"], "verify_tls": not o["host_header"]}
    spawn = mp.get_context("spawn")
    out_q, stop_ev = spawn.Queue(), spawn.Event()
    ctrls = [spawn.Queue() for _ in range(workers)]
    procs = [spawn.Process(target=worker_main, args=(i, cfg, ctrls[i], out_q, stop_ev), daemon=True) for i in range(workers)]
    for p in procs:
        p.start()
    await ctx.emit({"type": "load_info", "workers": workers, "plan": plan, "limits": {k: o[k] for k in
                    ("max_rps", "max_requests", "stop_error_pct", "stop_p95_ms", "timeout_seconds", "think_seconds")},
                    "paths": len(paths), "target": base, "host_header": o["host_header"]})

    planned = sum(ph["seconds"] for ph in plan)
    done_s, total_req = 0.0, 0
    results: List[dict] = []
    stop_reason, breaking = "", None
    agent = AgentPoller(o["agent_url"]) if o["agent_url"] else None
    try:
        for idx, ph in enumerate(plan):
            if stop_reason:
                break
            if ph["kind"] == "soak" and results and not any(r["verdict"] == "PASS" for r in results if r["kind"] == "ramp"):
                break
            per, extra = divmod(ph["users"], workers)
            for i, q in enumerate(ctrls):
                q.put({"users": per + (1 if i < extra else 0), "rps": (o["max_rps"] / workers) if o["max_rps"] else 0})
            step = Window()
            rolling: List[Window] = []
            minute = Window()
            minutes: List[dict] = []
            t0 = time.monotonic()
            next_tick = t0 + 1.0
            active = 0
            while time.monotonic() - t0 < ph["seconds"]:
                await asyncio.sleep(max(0.05, next_tick - time.monotonic()))
                next_tick += 1.0
                sec = Window()
                actives: Dict[int, int] = {}
                while True:
                    try:
                        m = out_q.get_nowait()
                    except queue_mod.Empty:
                        break
                    sec.add(m)
                    actives[m["wid"]] = m["active"]
                active = sum(actives.values()) or active
                step.merge(sec)
                minute.merge(sec)
                rolling = (rolling + [sec])[-5:]
                total_req += sec.count
                roll = Window()
                for w in rolling:
                    roll.merge(w)
                live = roll.summary(len(rolling))
                elapsed = time.monotonic() - t0
                if ph["kind"] == "soak" and elapsed >= (len(minutes) + 1) * 60:
                    minutes.append(minute.summary(60))
                    minute = Window()
                res = await agent.poll() if agent else None
                await ctx.emit({"type": "metric", "kind": "load", "phase": ph["name"], "phase_kind": ph["kind"], "step": idx + 1,
                                "steps": len(plan), "users": ph["users"], "active": active, "elapsed": round(elapsed),
                                "phase_seconds": ph["seconds"], "rps": sec.count, "total": total_req, **{k: live[k] for k in
                                ("p50", "p95", "p99", "err_pct", "mbps")}, "errors": dict(step.errors.most_common(4)),
                                "server": res})
                await ctx.sub_progress("load", min(0.99, (done_s + elapsed) / max(planned, 1)))
                if ctx.stopped():
                    stop_reason = "cancelled by user (emergency stop)"
                elif total_req >= o["max_requests"]:
                    stop_reason = f"request limit {o['max_requests']:,} reached"
                elif len(rolling) >= 5 and roll.count >= 20 and (live["err_pct"] > o["stop_error_pct"] or (live["p95"] or 0) > o["stop_p95_ms"]):
                    stop_reason = (f"auto-stop: errors {live['err_pct']}% > {o['stop_error_pct']}%" if live["err_pct"] > o["stop_error_pct"]
                                   else f"auto-stop: p95 {live['p95']:.0f} ms > {o['stop_p95_ms']} ms")
                    breaking = {"users": ph["users"], "phase": ph["name"], **live}
                if stop_reason:
                    break
            elapsed = time.monotonic() - t0
            done_s += ph["seconds"]
            s = step.summary(elapsed)
            p95 = s["p95"] or 0
            verdict = ("FAIL" if s["err_pct"] > o["stop_error_pct"] or p95 > o["stop_p95_ms"] or (breaking and breaking["phase"] == ph["name"])
                       else "WARN" if s["err_pct"] > 1 or p95 > 2000 else "PASS")
            row = {"phase": ph["name"], "kind": ph["kind"], "users": ph["users"], "seconds": round(elapsed), **s, "verdict": verdict}
            if minutes:
                row["minutes"] = minutes
            results.append(row)
            await ctx.emit({"type": "load_step", **row})
            for q in ctrls:  # pause between phases
                q.put({"users": 0, "rps": 0})
            if not stop_reason and idx + 1 < len(plan):
                await asyncio.sleep(3)
                while True:  # drop the pause's stats
                    try:
                        out_q.get_nowait()
                    except queue_mod.Empty:
                        break
            if ph["kind"] == "ramp" and verdict == "FAIL":
                breaking = breaking or {"users": ph["users"], "phase": ph["name"], **s}
                stop_reason = stop_reason or f"breaking point at {ph['users']} visitors"
    finally:
        if agent:
            agent.close()
        stop_ev.set()
        for p in procs:
            p.join(timeout=5)
        for p in procs:
            if p.is_alive():
                p.terminate()
    return _findings(ctx, o, plan, results, breaking, stop_reason, workers)


def _ms(v) -> str:
    return "—" if v is None else f"{v:.0f} ms"


def _findings(ctx, o, plan, results, breaking, stop_reason, workers) -> List[FindingObj]:
    url = ctx.load_base or ctx.base_url
    out: List[FindingObj] = []
    for r in results:
        sev = {"PASS": "info", "WARN": "low", "FAIL": "medium"}[r["verdict"]]
        out.append(F(f"Load step: {r['phase']}", sev, url,
                     f"{r['verdict']} · {r['rps']} req/s · p50 {_ms(r['p50'])} · p95 {_ms(r['p95'])} · p99 {_ms(r['p99'])} · "
                     f"errors {r['err_pct']}% (timeouts {r['timeouts']}, 5xx {r['http5xx']}, CDN blocks {r['blocked']}) · "
                     f"{r['requests']} requests in {r['seconds']} s",
                     confidence="confirmed" if r["verdict"] != "PASS" else "info", payload=json.dumps(r)))
    ramp = [r for r in results if r["kind"] == "ramp"]
    ramp_ok = [r for r in ramp if r["verdict"] == "PASS"]
    how = f"({workers} load worker process{'es' if workers > 1 else ''}, ~{o['think_seconds']} s between clicks)"
    if ramp_ok and (breaking or ramp[-1]["verdict"] != "PASS"):
        best = max(ramp_ok, key=lambda r: r["users"])
        failed = min((r["users"] for r in ramp if r["verdict"] != "PASS" and r["users"] > best["users"]), default=None)
        if failed and failed > 2 * best["users"]:  # big gap: the real limit is somewhere in between
            out.append(F("Safe concurrent-visitor capacity", "info", url,
                         f"between {best['users']} and {failed} visitors: {best['users']} passed (≈ {best['rps']} req/s, p95 {_ms(best['p95'])}), "
                         f"{failed} failed — add steps in between to narrow it down {how}", confidence="info", payload=json.dumps(best)))
        else:
            sev = "high" if best["users"] < 5 else "medium" if best["users"] < 20 else "info"
            out.append(F("Safe concurrent-visitor capacity", sev, url,
                         f"{best['users']} visitors at once ≈ {best['rps']} req/s with p95 {_ms(best['p95'])} and {best['err_pct']}% errors {how}",
                         confidence="confirmed" if sev != "info" else "info", payload=json.dumps(best)))
    elif ramp_ok:  # every step passed: the limit is higher than what was tested
        best = ramp_ok[-1]
        out.append(F("Safe concurrent-visitor capacity", "info", url,
                     f"at least {best['users']} visitors at once ≈ {best['rps']} req/s (p95 {_ms(best['p95'])}) — every step passed, "
                     f"so the limit is higher; add bigger steps to find it {how}", confidence="info", payload=json.dumps(best)))
    elif any(r["kind"] == "ramp" for r in results):
        out.append(F("Safe concurrent-visitor capacity", "high", url, "no ramp step stayed within the limits — even the first step failed",
                     confidence="confirmed"))
    if breaking:
        out.append(F("Breaking point", "medium", url,
                     f"limits crossed at {breaking['users']} visitors ({breaking['phase']}): errors {breaking['err_pct']}%, p95 {_ms(breaking['p95'])}",
                     confidence="confirmed", payload=json.dumps(breaking)))
    spike = next((r for r in results if r["kind"] == "spike"), None)
    base_r = next((r for r in results if r["kind"] == "spike_base"), None)
    rec = next((r for r in results if r["kind"] == "spike_recover"), None)
    if spike:
        slow = (spike["p95"] or 0) / max(base_r["p95"] or 0, 1) if base_r else 0
        recovered = rec and rec["verdict"] == "PASS" and (not base_r or (rec["p95"] or 0) <= (base_r["p95"] or 0) * 1.5 + 50)
        out.append(F("Spike test", "medium" if spike["verdict"] == "FAIL" or not recovered else "low" if spike["verdict"] == "WARN" else "info", url,
                     f"{spike['users']} visitors at once: p95 {_ms(spike['p95'])} ({slow:.1f}× baseline), errors {spike['err_pct']}%; "
                     + ("recovered after the spike" if recovered else "did NOT recover to baseline in 20 s"),
                     confidence="confirmed"))
    soak = next((r for r in results if r["kind"] == "soak"), None)
    if soak and soak.get("minutes"):
        first, last = soak["minutes"][0]["p95"] or 0, soak["minutes"][-1]["p95"] or 0
        drift = last / max(first, 1)
        out.append(F("Sustained load (soak)", "medium" if drift > 2 or soak["verdict"] == "FAIL" else "info", url,
                     f"{soak['users']} visitors for {len(soak['minutes'])} min: p95 first minute {first:.0f} ms → last {last:.0f} ms "
                     f"({drift:.1f}×), errors {soak['err_pct']}% — " + ("slows down over time (leak / exhaustion?)" if drift > 2 else "stable"),
                     confidence="confirmed" if drift > 2 else "info"))
    if stop_reason:
        out.append(F("Load test stopped", "info", url, stop_reason, confidence="info"))
    return out


class AgentPoller:
    """Optional server agent (tools/server_agent.py): CPU, RAM, load, PHP-FPM as JSON, polled every 2 s
    in the background so a slow agent never delays the 1-second metrics tick."""

    def __init__(self, url: str):
        self.url, self.latest = url, None
        self.task = asyncio.get_running_loop().create_task(self._loop())

    async def _loop(self):
        import aiohttp
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3)) as s:
            while True:
                try:
                    async with s.get(self.url) as r:
                        self.latest = await r.json(content_type=None) if r.status == 200 else {"error": f"agent HTTP {r.status}"}
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    self.latest = {"error": f"agent unreachable ({e.__class__.__name__})"}
                await asyncio.sleep(2)

    async def poll(self) -> Optional[dict]:
        return self.latest

    def close(self):
        self.task.cancel()
