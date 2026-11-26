// frontend/src/pages/Scan.jsx
// New scan: target URL + crawl depth (Normal / Deep) + Test Configuration (4 categories).
// Live: progress, per-category status, load / performance metrics and findings over the scan WebSocket.
import { useEffect, useRef, useState, useMemo } from "react";
import { startScan, cancelScan, getProgressDetailed, openScanWS, getCatalog } from "@/lib/api";
import { motion } from "framer-motion";
import { Activity, Link2, Play, XCircle, Timer, ShieldCheck, Bug, Loader2 } from "lucide-react";
import Progress from "@/components/Progress.jsx";
import TestConfig from "@/components/TestConfig.jsx";
import LoadConfirmModal from "@/components/LoadConfirmModal.jsx";
import { LoadLive, PerfLive } from "@/components/LiveMetrics.jsx";
import { CATEGORY_META, CATEGORY_ORDER, STATUS_STYLE, ConfidenceChip, CategoryChip } from "@/lib/testing";

const fadeIn = { initial: { opacity: 0, y: 10 }, animate: { opacity: 1, y: 0 } };

function Segmented({ value, onChange, disabled }) {
  const base = "px-4 py-2 rounded-xl text-sm font-semibold transition";
  return (
    <div className="inline-flex items-center rounded-2xl bg-white/80 p-1 backdrop-blur-md border border-white/40" title="How deep the crawler follows links">
      {[["normal", "Normal"], ["deep", "Deep"]].map(([v, l]) => (
        <button key={v} disabled={disabled} onClick={() => onChange(v)}
          className={`${base} ${value === v ? "bg-primary text-white" : "text-primary hover:bg-white"}`}>{l}</button>
      ))}
    </div>
  );
}

function sevPillClass(level = "INFO") {
  const map = {
    critical: "bg-rose-600 text-white", high: "bg-orange-500 text-white", medium: "bg-amber-300 text-black",
    low: "bg-emerald-400 text-black", info: "bg-slate-300 text-black",
  };
  return map[String(level).toLowerCase()] || map.info;
}

export default function Scan() {
  const [url, setUrl] = useState("");
  const [mode, setMode] = useState("normal");
  const [catalog, setCatalog] = useState(null);
  const [catalogError, setCatalogError] = useState("");
  const [selected, setSelected] = useState(["security"]);
  const [load, setLoad] = useState(null);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const [scanId, setScanId] = useState(null);
  const [progress, setProgress] = useState(0);
  const [eta, setEta] = useState(0);
  const [status, setStatus] = useState("idle"); // idle | starting | running | done | stopped | error
  const [feed, setFeed] = useState([]);
  const [feedCat, setFeedCat] = useState("all");
  const [catStatus, setCatStatus] = useState({});
  const [runCats, setRunCats] = useState([]);
  const [loadInfo, setLoadInfo] = useState(null);
  const [loadLast, setLoadLast] = useState(null);
  const [loadHistory, setLoadHistory] = useState([]);
  const [loadSteps, setLoadSteps] = useState([]);
  const [perfSamples, setPerfSamples] = useState([]);
  const [vitals, setVitals] = useState([]);

  const wsRef = useRef(null);
  const pollRef = useRef(null);
  const disabled = status === "starting" || status === "running";

  useEffect(() => {
    getCatalog()
      .then((c) => { setCatalog(c); setLoad({ ramp: true, spike: false, soak: false, ...c.load_defaults }); })
      .catch((e) => setCatalogError(e.message || String(e)));
  }, []);

  const validUrl = useMemo(() => {
    const v = url.trim();
    return !v || /^https?:\/\/.+/i.test(v);
  }, [url]);

  const confirmHost = useMemo(() => {
    if (load?.host_header) return load.host_header;
    try { return new URL(url.trim()).hostname; } catch { return ""; }
  }, [url, load]);

  function requestStart() {
    if (!url.trim()) return alert("Enter a target URL");
    if (!validUrl) return alert("Please include protocol, e.g., https://example.com");
    if (!selected.length) return alert("Select at least one test category");
    if (selected.includes("load")) setConfirmOpen(true);
    else begin();
  }

  async function begin(typedHost) {
    setConfirmOpen(false);
    setStatus("starting");
    try {
      const cats = CATEGORY_ORDER.filter((c) => selected.includes(c));
      const options = cats.includes("load") ? { load } : {};
      const res = await startScan({
        target_url: url.trim(), mode, categories: cats, options,
        load_confirmed: cats.includes("load"), confirm_host: typedHost,
      });
      setScanId(res.scan_id);
      setRunCats(cats);
      setCatStatus(Object.fromEntries(CATEGORY_ORDER.map((c) => [c, { status: cats.includes(c) ? "queued" : "skipped", findings: 0 }])));
      setFeed([]); setFeedCat("all"); setLoadInfo(null); setLoadLast(null); setLoadHistory([]); setLoadSteps([]);
      setPerfSamples([]); setVitals([]); setProgress(0);
      setStatus("running");
      attachWS(res.scan_id);
      startPolling(res.scan_id);
    } catch (e) {
      setStatus("idle");
      alert(e.message || String(e));
    }
  }

  function attachWS(id) {
    try {
      wsRef.current?.close();
      const ws = openScanWS(id);
      wsRef.current = ws;
      ws.onmessage = (ev) => {
        let msg;
        try { msg = JSON.parse(ev.data); } catch { return; }
        switch (msg.type) {
          case "progress":
            setProgress(msg.progress ?? 0);
            setEta(msg.eta_seconds || 0);
            break;
          case "category":
            setCatStatus((old) => ({ ...old, [msg.category]: { status: msg.status, findings: msg.findings ?? 0 } }));
            break;
          case "finding":
            setFeed((old) => [{
              t: new Date((msg.ts || Date.now() / 1000) * 1000).toLocaleTimeString(),
              text: msg.vuln_type || "finding", url: msg.proof_url, evidence: msg.evidence,
              severity: (msg.severity || "INFO").toUpperCase(), category: msg.category || "security", confidence: msg.confidence || "potential",
            }, ...old].slice(0, 300));
            break;
          case "metric":
            if (msg.kind === "load") {
              setLoadLast(msg);
              setLoadHistory((h) => [...h, { rps: msg.rps, p95: msg.p95 }].slice(-300));
              if (msg.phase_seconds) setEta(Math.max(0, msg.phase_seconds - msg.elapsed));
            } else if (msg.kind === "perf") setPerfSamples((s) => [...s, msg]);
            else if (msg.kind === "vitals") setVitals((v) => [...v, msg]);
            break;
          case "load_info": setLoadInfo(msg); break;
          case "load_step": setLoadSteps((s) => [...s, msg]); break;
          case "done": cleanupDone(msg.status); break;
          default: break;
        }
      };
    } catch {}
  }

  function startPolling(id) {
    clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const p = await getProgressDetailed(id);
        setProgress(p.progress ?? 0);
        if (p.category_status && Object.keys(p.category_status).length) {
          setCatStatus((old) => Object.fromEntries(Object.entries({ ...old }).map(([k, v]) => [k, { ...v, status: p.category_status[k] || v.status }])));
        }
        if (["done", "stopped", "error"].includes(p.status) || (p.progress ?? 0) >= 100) cleanupDone(p.status);
      } catch {}
    }, 2000);
  }

  function cleanupDone(final = "done") {
    clearInterval(pollRef.current);
    pollRef.current = null;
    setTimeout(() => { try { wsRef.current?.close(); } catch {} wsRef.current = null; }, 1500); // let the last events arrive
    setStatus(final === "stopped" ? "stopped" : final === "error" ? "error" : "done");
    setEta(0);
  }

  async function stop() {
    if (!scanId) return;
    try {
      await cancelScan(scanId);
      cleanupDone("stopped");
    } catch (e) {
      alert(e.message || String(e));
    }
  }

  useEffect(() => () => { clearInterval(pollRef.current); try { wsRef.current?.close(); } catch {} }, []);

  const shownFeed = feedCat === "all" ? feed : feed.filter((f) => f.category === feedCat);
  const hasLoad = runCats.includes("load");
  const hasPerf = runCats.includes("performance");

  return (
    <div className="max-w-6xl mx-auto p-6">
      {(status === "running" || status === "starting") && (
        <motion.div {...fadeIn} transition={{ duration: 0.25 }}
          className="sticky top-2 z-20 mb-4 rounded-2xl border border-white/40 bg-white/90 px-4 py-3 backdrop-blur-md shadow-soft">
          <div className="flex items-center justify-between gap-2 text-sm">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-indigo-600" />
              <span className="font-semibold text-primary">Scan #{scanId ?? "…"}</span>
              <span className="text-slate-600">• {runCats.map((c) => CATEGORY_META[c].short).join(", ") || mode}</span>
            </div>
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-1 text-slate-600"><Timer className="h-4 w-4" /><span>ETA: {eta ? `${eta}s` : "—"}</span></div>
              <button onClick={stop}
                className={`inline-flex items-center gap-2 rounded-xl px-3 py-2 font-semibold transition hover:-translate-y-0.5 ${hasLoad ? "bg-rose-600 text-white" : "border border-slate-300 bg-white text-slate-700"}`}>
                <XCircle className="h-4 w-4" /> {hasLoad ? "Emergency stop" : "Cancel"}
              </button>
            </div>
          </div>
        </motion.div>
      )}

      {/* Input + Test Configuration */}
      <motion.div {...fadeIn} transition={{ duration: 0.35 }}
        className="rounded-2xl border border-white/40 bg-white/90 p-6 md:p-7 backdrop-blur-md shadow-soft">
        <h2 className="text-2xl font-bold text-primary flex items-center gap-2">
          <ShieldCheck className="h-6 w-6 text-cyan-600" /> New Test
        </h2>

        <div className="mt-5">
          <label className="text-sm font-semibold text-primary">Target URL</label>
          <div className="mt-2 relative">
            <Link2 className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-slate-400" />
            <input
              className={`w-full rounded-2xl border px-5 pl-12 py-4 text-base bg-white outline-none transition
                ${validUrl ? "border-slate-200 focus:border-cyan-400 focus:ring-4 ring-cyan-100" : "border-rose-300 focus:border-rose-400 focus:ring-4 ring-rose-100"}`}
              placeholder="https://example.com" value={url} onChange={(e) => setUrl(e.target.value)} disabled={disabled} />
          </div>
          <div className={`mt-1 text-xs ${validUrl ? "text-slate-500" : "text-rose-600"}`}>
            {validUrl ? "Include protocol (http/https). Only test sites you own or are authorised to test."
              : "Please enter a valid URL including http:// or https://"}
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm text-slate-600">Crawl depth — Normal: ~40 pages · Deep: ~150 pages</div>
          <Segmented value={mode} onChange={setMode} disabled={disabled} />
        </div>

        {catalog && load ? (
          <TestConfig catalog={catalog} selected={selected} onSelected={setSelected} load={load} onLoad={setLoad} disabled={disabled} />
        ) : (
          <div className="mt-6 flex items-center gap-2 text-sm text-slate-600">
            {catalogError ? <span className="text-rose-600">Could not load test categories: {catalogError}</span>
              : <><Loader2 className="h-4 w-4 animate-spin" /> Loading test categories…</>}
          </div>
        )}

        <div className="mt-6 flex items-center gap-3">
          <button onClick={requestStart} disabled={disabled || !url.trim() || !validUrl || !selected.length || !catalog}
            className="inline-flex items-center gap-2 rounded-2xl bg-accent px-8 py-3 text-base font-semibold text-white shadow-soft hover:-translate-y-0.5 transition disabled:opacity-60">
            <Play className="h-5 w-5" />
            {status === "starting" ? "Starting…" : "Start Testing"}
          </button>
          <button onClick={() => setUrl("")} disabled={disabled}
            className="rounded-2xl border border-white/60 bg-white px-6 py-3 text-sm font-semibold text-primary hover:-translate-y-0.5 transition disabled:opacity-60">
            Clear
          </button>
        </div>
      </motion.div>

      {scanId && (
        <motion.div {...fadeIn} transition={{ duration: 0.35, delay: 0.05 }} className="mt-6 space-y-5">
          {/* Progress + category status */}
          <div className="rounded-2xl border border-white/40 bg-white/90 p-5 backdrop-blur-md shadow-soft">
            <div className="flex items-center justify-between mb-2">
              <div className="font-semibold text-primary">Progress</div>
              <div className="text-sm text-slate-600">{progress}% · {status}</div>
            </div>
            <Progress value={progress} eta={eta} />
            <div className="mt-3 grid grid-cols-2 gap-2 md:grid-cols-4">
              {CATEGORY_ORDER.map((c) => {
                const st = catStatus[c] || { status: "skipped", findings: 0 };
                const Icon = CATEGORY_META[c].icon;
                return (
                  <div key={c} className={`flex items-center justify-between gap-2 rounded-xl px-3 py-2 text-xs ${STATUS_STYLE[st.status] || STATUS_STYLE.queued}`}>
                    <span className="flex items-center gap-1.5 font-semibold">
                      {st.status === "running" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Icon className="h-3.5 w-3.5" />}
                      {CATEGORY_META[c].short}
                    </span>
                    <span className="capitalize">{st.status}{st.findings ? ` · ${st.findings}` : ""}</span>
                  </div>
                );
              })}
            </div>
            <div className="mt-3 text-xs text-slate-600">
              Target: <a className="underline text-primary" href={url} target="_blank" rel="noreferrer">{url}</a> · Crawl: {mode}
            </div>
          </div>

          {hasLoad && <LoadLive info={loadInfo} last={loadLast} history={loadHistory} steps={loadSteps} />}
          {hasPerf && (perfSamples.length > 0 || vitals.length > 0 || catStatus.performance?.status === "running") && (
            <PerfLive samples={perfSamples} vitals={vitals} />
          )}

          {/* Live findings */}
          <div className="rounded-2xl border border-white/40 bg-white/90 p-5 backdrop-blur-md shadow-soft">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <div className="flex items-center gap-2">
                <Bug className="h-5 w-5 text-rose-600" />
                <div className="font-semibold text-primary">Live Findings</div>
                <span className="text-xs text-slate-500">{feed.length}</span>
              </div>
              <div className="flex flex-wrap gap-1 text-xs">
                {["all", ...runCats].map((c) => (
                  <button key={c} onClick={() => setFeedCat(c)}
                    className={`rounded-lg px-2.5 py-1 font-semibold ${feedCat === c ? "bg-primary text-white" : "bg-white text-primary border border-slate-200"}`}>
                    {c === "all" ? "All" : CATEGORY_META[c].short} ({c === "all" ? feed.length : feed.filter((f) => f.category === c).length})
                  </button>
                ))}
              </div>
            </div>
            {shownFeed.length === 0 ? (
              <div className="text-sm text-slate-600">No findings yet…</div>
            ) : (
              <ul className="space-y-2 max-h-96 overflow-auto pr-1">
                {shownFeed.map((f, i) => (
                  <li key={i} className="rounded-xl border border-white/60 bg-white/90 px-3 py-2 flex items-start justify-between gap-3">
                    <div className="min-w-[70px] pt-0.5 text-xs text-slate-500">{f.t}</div>
                    <div className="min-w-0 flex-1 text-sm">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-primary">{f.text}</span>
                        <CategoryChip value={f.category} />
                        <ConfidenceChip value={f.confidence} />
                      </div>
                      {f.evidence && <div className="mt-0.5 truncate text-xs text-slate-600" title={f.evidence}>{f.evidence}</div>}
                      {f.url && <a href={f.url} target="_blank" rel="noreferrer" className="text-xs underline text-slate-500">evidence</a>}
                    </div>
                    <span className={`shrink-0 px-2 py-0.5 rounded text-[11px] font-semibold ${sevPillClass(f.severity)}`}>{f.severity}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </motion.div>
      )}

      {load && (
        <LoadConfirmModal open={confirmOpen} host={confirmHost} load={load}
          onCancel={() => setConfirmOpen(false)} onConfirm={(typed) => begin(typed)} />
      )}
    </div>
  );
}
