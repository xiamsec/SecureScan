# tests/test_test_suite.py — Test Configuration logic (run: cd backend && venv/bin/python -m pytest -q tests)
import asyncio
import importlib.util
import os
import pathlib

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("ALGORITHM", "HS256")
os.environ.setdefault("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
os.environ.setdefault("VITE_API_URL", "x")

from aiohttp import web, ClientSession

from config.settings import settings
from scanner.catalog import selected_checks, CATEGORIES
from scanner.load_engine import Window, bucket, build_plan, clamp_options, hist_pct
from scanner.probe import fetch


def test_percentiles_from_histogram():
    w = Window()
    w.add({"count": 101, "ok": 101, "bytes": 0, "errors": {}, "hist": {bucket(10): 100, bucket(1000): 1}})
    s = w.summary(1)
    assert 10 <= s["p50"] <= 11 and 10 <= s["p95"] <= 11   # bucket edges are +10 %
    assert 1000 <= s["p99"] or s["p99"] <= 11               # 1 of 101 sits right at p99
    assert hist_pct({}, 95) == 0.0
    assert Window().summary(1)["p95"] is None               # no successful answer → no latency


def test_load_options_are_clamped_to_server_limits():
    o = clamp_options({"steps": [5, 1, 5, 10 ** 9], "max_rps": 10 ** 9, "max_requests": 1, "step_seconds": 1})
    assert o["steps"] == [1, 5, settings.LOAD_MAX_USERS]
    assert o["max_rps"] == settings.LOAD_MAX_RPS and o["max_requests"] == 100 and o["step_seconds"] == 5
    assert o["ramp"] and not o["spike"] and not o["soak"]
    assert clamp_options({"ramp": False})["ramp"]  # nothing selected → ramp


def test_plan_respects_duration_cap():
    o = clamp_options({"steps": [1, 2], "step_seconds": 60, "soak": True, "soak_minutes": 10 ** 6})
    plan = build_plan(o)
    assert sum(p["seconds"] for p in plan) <= settings.LOAD_MAX_DURATION_SECONDS
    assert [p["kind"] for p in plan][:2] == ["ramp", "ramp"]


def test_shared_check_runs_under_first_selected_category():
    assert selected_checks(["security", "infra"])["headers"]["category"] == "security"
    assert selected_checks(["infra"])["headers"]["category"] == "infra"
    assert "headers" not in selected_checks(["performance"])
    assert [len(c["checks"]) for c in CATEGORIES] == [18, 12, 10, 13]


def test_fetch_reads_the_whole_body():
    """content.read(n) can return less than n — fetch must loop (a truncated page broke the checks)."""
    big = b"x" * 1_500_000

    async def handler(_request):
        return web.Response(body=big)

    async def run():
        app = web.Application()
        app.router.add_get("/", handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            async with ClientSession() as s:
                full = await fetch(s, f"http://127.0.0.1:{port}/", max_bytes=2_000_000)
                capped = await fetch(s, f"http://127.0.0.1:{port}/", max_bytes=1000)
            return full, capped
        finally:
            await runner.cleanup()

    full, capped = asyncio.run(run())
    assert full.status == 200 and len(full.body) == len(big)
    assert len(capped.body) == 1000


def test_agent_parses_php_fpm_status():
    path = pathlib.Path(__file__).resolve().parents[2] / "tools" / "server_agent.py"
    spec = importlib.util.spec_from_file_location("server_agent", path)
    agent = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(agent)
    status = "pool: www\\nlisten queue:         3\\nactive processes:     12\\ntotal processes:      12\\nmax children reached: 7\\n"
    assert agent.fpm(f"printf '{status}'") == {"active": 12, "total": 12, "queue": 3, "max_reached": 7}
    assert agent.fpm("") is None
