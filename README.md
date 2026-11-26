first time setup (venv and node_modules are not in git):

cd backend && python3 -m venv venv && venv/bin/pip install -r requirements.txt && cd ..
cd frontend && npm install && cd ..


update::: go to the project file and run

cd project

python3 start.py


start.py will run backend and frontend both



------------------------------------------------------------------------



1,st cd backend
2,nd source venv/bin/activate

# Backend run command

uvicorn app:app --host 0.0.0.0 --port 8000 --reload  #[text](http://127.0.0.1:8000/)

# Frontend dev run command

> npm run dev   #[text](http://localhost:5173/)


main scanner url= [text](http://127.0.0.1:8000/scan)


------------------------------------------------------------------------

## Test Configuration (4 categories)

Scan page → pick any of: **Security & Vulnerability**, **Performance & Optimization**,
**Load & Stress**, **Infrastructure, SSL & Configuration**. Only the selected categories run;
a check listed in two categories runs once. Normal / Deep still sets how deep the crawler goes.
Live progress, per-category status, metrics and findings stream over the scan WebSocket; results,
the category and the confidence (Confirmed / Potential / Info) are saved with every finding and
appear in Results and the PDF.

- Code: `backend/scanner/catalog.py` (the 4 lists), `suite.py` (runs them), `site_checks.py`
  (security + infra), `perf_checks.py` + `web_vitals.py` (performance; Core Web Vitals need a local
  Chrome — set `CHROME_PATH` if it isn't found), `load_engine.py` (load).
- API: `GET /api/scans/catalog`; `POST /api/scans/start` with `categories`, `options.load`,
  `load_confirmed` + `confirm_host`. Without `categories` the classic Normal / Deep scan runs.

### Load testing — safety

- Always a separate confirmation: type the host name + confirm you own / may test it (checked by the server too).
- Read-only GET page views of the target only; no logins, forms or orders.
- Limits in the UI (visitors per step, req/s cap, total requests, auto-stop on error % / p95) and hard
  ceilings in `backend/.env`: `LOAD_MAX_USERS` (5000), `LOAD_MAX_RPS` (20000),
  `LOAD_MAX_DURATION_SECONDS` (3600), `LOAD_MAX_REQUESTS` (5000000), `LOAD_WORKERS` (0 = one process per CPU core).
- Cancel / Emergency stop reaches every load worker within ~1 s.
- Measured: ~25,000 req/s from an 8-core laptop against a small static file. Real pages are larger, so
  bandwidth and the CDN usually limit first — test a server directly with the LAN option (target = its IP,
  "Host header" = its domain).

### Optional server agent (CPU / RAM / PHP-FPM during a load test)

Run on your own server only: `python3 tools/server_agent.py --token <secret> --fpm-cmd "<php-fpm status command>"`
and put `http://<server>:9101/metrics?token=<secret>` in the load settings. Read-only, token protected.

### Tests

    cd backend && venv/bin/python -m pytest -q tests
