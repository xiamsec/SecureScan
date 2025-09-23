// frontend/src/pages/Scan.jsx
import { useEffect, useRef, useState, useMemo } from "react";
import { startScan, cancelScan, getProgressDetailed, openScanWS } from "@/lib/api";
import { motion } from "framer-motion";
import { Activity, Link2, Play, XCircle, Timer, ShieldCheck, Bug } from "lucide-react";
import Progress from "@/components/Progress.jsx";

const fadeIn = { initial: { opacity: 0, y: 10 }, animate: { opacity: 1, y: 0 } };

function Segmented({ value, onChange, disabled }) {
  const base = "px-4 py-2 rounded-xl text-sm font-semibold transition";
  return (
    <div className="inline-flex items-center rounded-2xl bg-white/80 p-1 backdrop-blur-md border border-white/40">
      <button
        disabled={disabled}
        onClick={() => onChange("normal")}
        className={`${base} ${value === "normal" ? "bg-primary text-white" : "text-primary hover:bg-white"}`}
      >
        Normal
      </button>
      <button
        disabled={disabled}
        onClick={() => onChange("deep")}
        className={`${base} ${value === "deep" ? "bg-primary text-white" : "text-primary hover:bg-white"}`}
      >
        Deep
      </button>
    </div>
  );
}

function sevPillClass(level = "INFO") {
  const s = String(level).toLowerCase();
  const map = {
    critical: "bg-rose-600 text-white",
    high: "bg-orange-500 text-white",
    medium: "bg-amber-300 text-black",
    low: "bg-emerald-400 text-black",
    info: "bg-slate-300 text-black",
  };
  return map[s] || map.info;
}

export default function Scan() {
  const [url, setUrl] = useState("");
  const [mode, setMode] = useState("normal");
  const [scanId, setScanId] = useState(null);
  const [progress, setProgress] = useState(0);
  const [eta, setEta] = useState(0);
  const [status, setStatus] = useState("idle"); // idle | starting | running | done | stopped | error
  const [feed, setFeed] = useState([]);

  const wsRef = useRef(null);
  const pollRef = useRef(null);

  const disabled = status === "starting" || status === "running";

  // URL hint
  const validUrl = useMemo(() => {
    const v = url.trim();
    if (!v) return true;
    return /^https?:\/\/.+/i.test(v);
  }, [url]);

  async function begin() {
    if (!url.trim()) return alert("Enter a target URL");
    if (!validUrl) return alert("Please include protocol, e.g., https://example.com");
    setStatus("starting");
    try {
      const { scan_id } = await startScan({ target_url: url.trim(), mode });
      setScanId(scan_id);
      setStatus("running");
      setFeed([]);
      attachWS(scan_id);
      startPolling(scan_id);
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
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === "progress") {
            setProgress(msg.progress ?? 0);
            setEta(msg.eta_seconds || 0);
          } else if (msg.type === "finding") {
            setFeed((old) => [
              {
                t: new Date((msg.ts || Date.now() / 1000) * 1000).toLocaleTimeString(),
                text: `${(msg.vuln_type || "finding").replaceAll("_"," ")}`,
                url: msg.proof_url,
                severity: (msg.severity || "INFO").toUpperCase(),
              },
              ...old,
            ].slice(0, 100));
          } else if (msg.type === "done") {
            cleanupDone();
          }
        } catch {}
      };
    } catch {}
  }

  function startPolling(id) {
    clearInterval(pollRef.current);
    pollRef.current = setInterval(async () => {
      try {
        const { progress, eta_seconds } = await getProgressDetailed(id);
        setProgress(progress ?? 0);
        setEta(eta_seconds || 0);
        if ((progress ?? 0) >= 100) cleanupDone();
      } catch {}
    }, 1200);
  }

  function cleanupDone() {
    clearInterval(pollRef.current);
    pollRef.current = null;
    try { wsRef.current?.close(); } catch {}
    wsRef.current = null;
    setStatus("done");
    setEta(0);
  }

  async function stop() {
    if (!scanId) return;
    try {
      await cancelScan(scanId);
      cleanupDone();
      setStatus("stopped");
    } catch (e) {
      alert(e.message || String(e));
    }
  }

  useEffect(() => {
    return () => {
      clearInterval(pollRef.current);
      try { wsRef.current?.close(); } catch {}
    };
  }, []);

  return (
    <div className="max-w-6xl mx-auto p-6">
      {/* Sticky status bar: Scan #, mode, ETA & Cancel (only when running/starting) */}
      {(status === "running" || status === "starting") && (
        <motion.div
          {...fadeIn}
          transition={{ duration: 0.25 }}
          className="mb-4 rounded-2xl border border-white/40 bg-white/80 px-4 py-3 backdrop-blur-md shadow-soft"
        >
          <div className="flex items-center justify-between gap-2 text-sm">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-indigo-600" />
              <span className="font-semibold text-primary">Scan #{scanId}</span>
              <span className="text-slate-600">• {mode} mode</span>
            </div>
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-1 text-slate-600">
                <Timer className="h-4 w-4" />
                <span>ETA: {eta ? `${eta}s` : "—"}</span>
              </div>
              <button
                onClick={stop}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-3 py-2 font-semibold text-slate-700 hover:-translate-y-0.5 transition"
              >
                <XCircle className="h-4 w-4" /> Cancel
              </button>
            </div>
          </div>
        </motion.div>
      )}

      {/* Input card */}
      <motion.div
        {...fadeIn}
        transition={{ duration: 0.35 }}
        className="rounded-2xl border border-white/40 bg-white/90 p-6 md:p-7 backdrop-blur-md shadow-soft"
      >
        <h2 className="text-2xl font-bold text-primary flex items-center gap-2">
          <ShieldCheck className="h-6 w-6 text-cyan-600" /> New Vulnerability Scan
        </h2>

        {/* URL */}
        <div className="mt-5">
          <label className="text-sm font-semibold text-primary">Target URL</label>
          <div className="mt-2 relative">
            <Link2 className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-slate-400" />
            <input
              className={`w-full rounded-2xl border px-5 pl-12 py-4 text-base bg-white outline-none transition
                ${validUrl ? "border-slate-200 focus:border-cyan-400 focus:ring-4 ring-cyan-100"
                           : "border-rose-300 focus:border-rose-400 focus:ring-4 ring-rose-100"}`}
              placeholder="https://example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              disabled={disabled}
            />
          </div>
          <div className={`mt-1 text-xs ${validUrl ? "text-slate-500" : "text-rose-600"}`}>
            {validUrl ? "Include protocol (http/https). Deep mode traverses auth areas if configured."
                      : "Please enter a valid URL including http:// or https://"}
          </div>
        </div>

        {/* Mode — directly under URL */}
        <div className="mt-4 flex items-center justify-between">
          <div className="text-sm text-slate-600">
            Tips: whitelist your IP • check robots.txt • avoid unapproved targets
          </div>
          <Segmented value={mode} onChange={setMode} disabled={disabled} />
        </div>

        {/* Actions — Start on the LEFT (as requested) */}
        <div className="mt-6 flex items-center gap-3">
          <button
            onClick={begin}
            disabled={disabled || !url.trim() || !validUrl}
            className="inline-flex items-center gap-2 rounded-2xl bg-accent px-8 py-3 text-base font-semibold text-white shadow-soft hover:-translate-y-0.5 transition disabled:opacity-60"
          >
            <Play className="h-5 w-5" />
            {status === "starting" ? "Starting…" : "Start Scan"}
          </button>
          <button
            onClick={() => setUrl("")}
            disabled={disabled}
            className="rounded-2xl border border-white/60 bg-white px-6 py-3 text-sm font-semibold text-primary hover:-translate-y-0.5 transition disabled:opacity-60"
          >
            Clear
          </button>
        </div>
      </motion.div>

      {/* Progress & Feed */}
      {scanId && (
        <motion.div {...fadeIn} transition={{ duration: 0.35, delay: 0.05 }} className="mt-6">
          {/* Progress */}
          <div className="rounded-2xl border border-white/40 bg-white/90 p-5 backdrop-blur-md shadow-soft">
            <div className="flex items-center justify-between mb-2">
              <div className="font-semibold text-primary">Progress</div>
              <div className="text-sm text-slate-600">{progress}%</div>
            </div>
            <Progress value={progress} eta={eta} />
            <div className="mt-3 text-xs text-slate-600">
              Target: <a className="underline text-primary" href={url} target="_blank" rel="noreferrer">{url}</a> · Mode: {mode}
            </div>
          </div>

          {/* Live Findings */}
          <div className="mt-5 rounded-2xl border border-white/40 bg-white/90 p-5 backdrop-blur-md shadow-soft">
            <div className="flex items-center gap-2 mb-3">
              <Bug className="h-5 w-5 text-rose-600" />
              <div className="font-semibold text-primary">Live Findings</div>
            </div>

            {feed.length === 0 ? (
              <div className="text-sm text-slate-600">No findings yet…</div>
            ) : (
              <ul className="space-y-2 max-h-72 overflow-auto pr-1">
                {feed.map((f, i) => (
                  <li key={i} className="rounded-xl border border-white/60 bg-white/90 px-3 py-2 flex items-center justify-between gap-3">
                    <div className="min-w-[70px] text-xs text-slate-500">{f.t}</div>
                    <div className="flex-1 text-sm">
                      <div className="font-medium text-primary capitalize">{f.text}</div>
                      {f.url && (
                        <a href={f.url} target="_blank" className="text-xs underline text-slate-600">
                          evidence
                        </a>
                      )}
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[11px] font-semibold ${sevPillClass(f.severity)}`}>
                      {f.severity}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </motion.div>
      )}
    </div>
  );
}
