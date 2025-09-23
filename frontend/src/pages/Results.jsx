// frontend/src/pages/Results.jsx
import { useEffect, useMemo, useState } from "react";
import { listScans, getSummary, getScan } from "@/lib/api";
import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import {
  Search,
  RefreshCw,
  AlertTriangle,
  BarChart2,
  CheckCircle2,
  Bug,
} from "lucide-react";

const fadeIn = { initial: { opacity: 0, y: 10 }, animate: { opacity: 1, y: 0 } };

function SevPill({ level = "info", children }) {
  const map = {
    critical: "bg-rose-100 text-rose-700 border-rose-200",
    high: "bg-orange-100 text-orange-700 border-orange-200",
    medium: "bg-amber-100 text-amber-800 border-amber-200",
    low: "bg-emerald-100 text-emerald-700 border-emerald-200",
    info: "bg-slate-100 text-slate-700 border-slate-200",
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold ${map[level] || map.info}`}>
      {children ?? level.toUpperCase()}
    </span>
  );
}

function StatusBadge({ status = "queued" }) {
  const map = {
    running: "bg-indigo-100 text-indigo-700",
    queued: "bg-slate-100 text-slate-700",
    done: "bg-emerald-100 text-emerald-700",
    failed: "bg-rose-100 text-rose-700",
    cancelled: "bg-amber-100 text-amber-800",
  };
  return (
    <span className={`px-2 py-1 rounded-md text-[11px] font-semibold ${map[status] || map.queued}`}>
      {String(status).toUpperCase()}
    </span>
  );
}

function CountsBar({ counts = {} }) {
  const { critical = 0, high = 0, medium = 0, low = 0, info = 0 } = counts;
  const total = critical + high + medium + low + info;
  const seg = (n) => (total ? `${(n / total) * 100}%` : "0%");
  return (
    <div className="flex h-2 overflow-hidden rounded-full bg-slate-200">
      <div style={{ width: seg(critical) }} className="bg-rose-500" />
      <div style={{ width: seg(high) }} className="bg-orange-400" />
      <div style={{ width: seg(medium) }} className="bg-amber-300" />
      <div style={{ width: seg(low) }} className="bg-emerald-400" />
      <div style={{ width: seg(info) }} className="bg-slate-400" />
    </div>
  );
}

function SkeletonRow() {
  return (
    <div className="rounded-2xl border border-white/40 bg-white/80 p-4 backdrop-blur-md animate-pulse">
      <div className="grid grid-cols-12 gap-3 items-center">
        <div className="col-span-5 space-y-2">
          <div className="h-4 w-2/3 bg-slate-200 rounded" />
          <div className="h-3 w-1/3 bg-slate-200 rounded" />
        </div>
        <div className="col-span-3">
          <div className="h-5 w-24 bg-slate-200 rounded" />
        </div>
        <div className="col-span-2">
          <div className="h-2 w-full bg-slate-200 rounded" />
        </div>
        <div className="col-span-2">
          <div className="h-8 w-24 bg-slate-200 rounded" />
        </div>
      </div>
    </div>
  );
}

// fallback summary builder if getSummary() not available
function buildSummaryFromScan(full) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  if (Array.isArray(full?.findings)) {
    for (const f of full.findings) {
      const lvl = String(f.severity || "info").toLowerCase();
      counts[lvl in counts ? lvl : "info"] += 1;
    }
  }
  const score =
    counts.critical * 10 +
    counts.high * 6 +
    counts.medium * 3 +
    counts.low * 1 +
    counts.info * 0.5;

  const severity =
    score >= 20 ? "critical" : score >= 10 ? "high" : score >= 5 ? "medium" : score >= 1 ? "low" : "info";

  return { counts, score, severity };
}

export default function Results() {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState(null);

  const [q, setQ] = useState("");
  const [sev, setSev] = useState("all"); // all | critical | high | medium | low | info
  const [st, setSt] = useState("all"); // all | running | done | failed | queued | cancelled
  const [sortBy, setSortBy] = useState("risk"); // risk | recent

  async function load() {
    setErr(null);
    setLoading(true);
    try {
      const data = await listScans();
      const items = Array.isArray(data) ? data : data.items || [];
      const enriched = await Promise.all(
        items.map(async (s) => {
          try {
            const sum = await getSummary(s.id);
            return { ...s, summary: sum };
          } catch {
            try {
              const full = await getScan(s.id);
              return { ...s, summary: buildSummaryFromScan(full) };
            } catch {
              return { ...s, summary: { counts: {}, score: 0, severity: "info" } };
            }
          }
        })
      );
      // sort newest by default; risk if selected
      enriched.sort(
        (a, b) =>
          new Date(b.created_at || 0) - new Date(a.created_at || 0)
      );
      setRows(enriched);
    } catch (e) {
      setErr(e?.message || String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  const filtered = useMemo(() => {
    let list = [...rows];

    // search
    const s = q.trim().toLowerCase();
    if (s) {
      list = list.filter(
        (r) =>
          String(r.id).includes(s) ||
          String(r.target_url || r.base_url || "").toLowerCase().includes(s) ||
          String(r.status || "").toLowerCase().includes(s)
      );
    }

    // severity filter
    if (sev !== "all") {
      list = list.filter((r) => (r.summary?.severity || "info") === sev);
    }

    // status filter
    if (st !== "all") {
      list = list.filter((r) => (r.status || "").toLowerCase() === st);
    }

    // sort
    if (sortBy === "risk") {
      list.sort((a, b) => (b.summary?.score || 0) - (a.summary?.score || 0));
    } else if (sortBy === "recent") {
      list.sort(
        (a, b) =>
          new Date(b.created_at || 0) - new Date(a.created_at || 0)
      );
    }
    return list;
  }, [rows, q, sev, st, sortBy]);

  return (
    <div className="max-w-6xl mx-auto p-6">
      {/* header / controls */}
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 mb-5">
        <div>
          <h1 className="text-2xl font-bold text-primary">Results</h1>
          <p className="text-sm text-slate-600">All scans with risk overview and quick actions.</p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* search */}
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search target, id, status…"
              className="input pl-9 w-72 bg-white/80 backdrop-blur-md"
            />
          </div>

          {/* severity filter */}
          <select
            value={sev}
            onChange={(e) => setSev(e.target.value)}
            className="input w-40 bg-white/80"
            title="Filter by severity"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          {/* status filter */}
          <select
            value={st}
            onChange={(e) => setSt(e.target.value)}
            className="input w-40 bg-white/80"
            title="Filter by status"
          >
            <option value="all">All status</option>
            <option value="running">Running</option>
            <option value="done">Done</option>
            <option value="failed">Failed</option>
            <option value="queued">Queued</option>
            <option value="cancelled">Cancelled</option>
          </select>

          {/* sort */}
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="input w-40 bg-white/80"
            title="Sort"
          >
            <option value="risk">Sort by risk</option>
            <option value="recent">Sort by recent</option>
          </select>

          <button
            onClick={load}
            className="inline-flex items-center gap-2 rounded-xl border border-white/40 bg-white/80 px-4 py-2 text-sm font-semibold backdrop-blur-md hover:-translate-y-0.5 transition"
            title="Refresh"
          >
            <RefreshCw className="h-4 w-4" /> Refresh
          </button>
        </div>
      </div>

      {/* error */}
      {err && (
        <div className="rounded-2xl border border-rose-200 bg-rose-50 text-rose-700 p-4 flex items-start gap-2 mb-4">
          <AlertTriangle className="h-5 w-5 mt-0.5" />
          <div>
            <div className="font-semibold">Failed to load</div>
            <div className="text-sm">{err}</div>
          </div>
        </div>
      )}

      {/* loading */}
      {loading && (
        <div className="space-y-3">
          {Array.from({ length: 5 }).map((_, i) => (
            <SkeletonRow key={i} />
          ))}
        </div>
      )}

      {/* empty state */}
      {!loading && !err && filtered.length === 0 && (
        <motion.div
          {...fadeIn}
          className="rounded-2xl border border-dashed border-slate-300 bg-white/70 p-10 text-center backdrop-blur-md"
        >
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-cyan-100">
            <Bug className="h-6 w-6 text-cyan-600" />
          </div>
          <h3 className="text-lg font-semibold text-primary">No results</h3>
          <p className="text-sm text-slate-600">Start a scan to see vulnerabilities and risk overview here.</p>
          <Link
            to="/scan"
            className="mt-4 inline-flex items-center gap-2 rounded-xl bg-accent px-4 py-2 font-semibold text-white shadow-soft hover:-translate-y-0.5 transition"
          >
            New Scan
          </Link>
        </motion.div>
      )}

      {/* list */}
      {!loading && !err && filtered.length > 0 && (
        <div className="space-y-3">
          {/* table header */}
          <div className="rounded-2xl border border-white/40 bg-white/60 px-4 py-2 text-xs text-slate-600 backdrop-blur-md">
            <div className="grid grid-cols-12 items-center">
              <div className="col-span-5">Target</div>
              <div className="col-span-3 text-center">Status / Risk</div>
              <div className="col-span-2 text-center">Counts</div>
              <div className="col-span-2 text-right">Action</div>
            </div>
          </div>

          {filtered.map((r, idx) => {
            const target = r.target_url || r.base_url || "(unknown)";
            const counts = r.summary?.counts || {};
            const sevLevel = (r.summary?.severity || "info").toLowerCase();
            const crit = counts.critical || 0;
            const hi = counts.high || 0;
            const md = counts.medium || 0;
            const lo = counts.low || 0;
            const info = counts.info || 0;

            return (
              <motion.div
                key={r.id}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25, delay: idx * 0.03 }}
                className="rounded-2xl border border-white/40 bg-white/80 px-4 py-3 backdrop-blur-md shadow-soft"
              >
                <div className="grid grid-cols-12 gap-3 items-center">
                  {/* target */}
                  <div className="col-span-5 break-all">
                    <div className="font-semibold text-primary">{target}</div>
                    <div className="text-xs text-slate-500">#{r.id} • {r.created_at ? new Date(r.created_at).toLocaleString() : ""}</div>
                  </div>

                  {/* status + risk */}
                  <div className="col-span-3 text-center">
                    <div className="flex items-center justify-center gap-2">
                      <StatusBadge status={(r.status || "").toLowerCase()} />
                      <SevPill level={sevLevel}>{(r.summary?.severity || "info").toUpperCase()}</SevPill>
                    </div>
                    <div className="mt-2 flex items-center justify-center gap-2 text-xs text-slate-600">
                      <BarChart2 className="h-4 w-4" />
                      <span>Score: <span className="font-semibold">{r.summary?.score ?? 0}</span></span>
                      {typeof r.progress === "number" && <span>• {r.progress}%</span>}
                    </div>
                  </div>

                  {/* counts */}
                  <div className="col-span-2 text-center">
                    <div className="flex items-center justify-center gap-1 text-[11px] font-semibold">
                      <SevPill level="critical">{crit}</SevPill>
                      <SevPill level="high">{hi}</SevPill>
                      <SevPill level="medium">{md}</SevPill>
                      <SevPill level="low">{lo}</SevPill>
                      <SevPill level="info">{info}</SevPill>
                    </div>
                    <div className="mt-2">
                      <CountsBar counts={counts} />
                    </div>
                  </div>

                  {/* action */}
                  <div className="col-span-2 text-right">
                    <Link
                      to={`/results/${r.id}`}
                      className="inline-flex items-center gap-2 rounded-xl bg-primary px-3 py-2 text-sm font-semibold text-white hover:-translate-y-0.5 transition"
                      title="View details"
                    >
                      <CheckCircle2 className="h-4 w-4" /> Details
                    </Link>
                  </div>
                </div>
              </motion.div>
            );
          })}
        </div>
      )}
    </div>
  );
}
