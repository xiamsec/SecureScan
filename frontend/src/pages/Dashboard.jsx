// frontend/src/pages/Dashboard.jsx
import { useEffect, useMemo, useState } from "react";
import { listScans, cancelScan } from "@/lib/api";
import { motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  FileText,
  Loader2,
  PlayCircle,
  RefreshCw,
  Search,
} from "lucide-react";
import { Link } from "react-router-dom";

function StatusBadge({ status = "queued" }) {
  const map = {
    running: "bg-indigo-100 text-indigo-700",
    queued: "bg-slate-100 text-slate-700",
    done: "bg-emerald-100 text-emerald-700",
    failed: "bg-rose-100 text-rose-700",
    cancelled: "bg-amber-100 text-amber-800",
  };
  const label = String(status).toUpperCase();
  return (
    <span className={`px-2 py-1 rounded-md text-[11px] font-semibold ${map[status] || map.queued}`}>
      {label}
    </span>
  );
}

function LinearProgress({ value = 0 }) {
  return (
    <div className="h-2 w-full rounded-full bg-slate-200 overflow-hidden">
      <div
        className="h-full bg-gradient-to-r from-cyan-500 to-indigo-500 transition-[width] duration-500"
        style={{ width: `${Math.max(0, Math.min(100, value))}%` }}
      />
    </div>
  );
}

function SkeletonRow() {
  return (
    <div className="rounded-xl border border-white/40 bg-white/80 p-4 backdrop-blur-md animate-pulse">
      <div className="flex items-center gap-4">
        <div className="h-10 w-10 rounded-full bg-slate-200" />
        <div className="flex-1 space-y-2">
          <div className="h-4 w-1/3 bg-slate-200 rounded" />
          <div className="h-2 w-2/3 bg-slate-200 rounded" />
          <div className="h-2 w-1/2 bg-slate-200 rounded" />
        </div>
        <div className="h-8 w-24 bg-slate-200 rounded" />
      </div>
    </div>
  );
}

export default function Dashboard() {
  const [rows, setRows] = useState([]);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(true);
  const [q, setQ] = useState("");

  async function load() {
    setLoading(true);
    setErr(null);
    try {
      const data = await listScans();
      const items = Array.isArray(data) ? data : data.items || [];
      // newest first if timestamps exist
      items.sort((a, b) => (new Date(b.created_at || 0)) - (new Date(a.created_at || 0)));
      setRows(items);
    } catch (e) {
      setErr(e?.message || String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  async function handleCancel(id) {
    try {
      await cancelScan(id);
      await load();
    } catch (e) {
      alert(e?.message || String(e));
    }
  }

  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return rows;
    return rows.filter((r) =>
      String(r.id).includes(s) ||
      String(r.status).toLowerCase().includes(s) ||
      String(r.target_url || r.base_url || "").toLowerCase().includes(s)
    );
  }, [q, rows]);

  return (
    <div className="max-w-6xl mx-auto p-6">
      {/* header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 mb-5">
        <div>
          <h1 className="text-2xl font-bold text-primary">Dashboard</h1>
          <p className="text-sm text-slate-600">Your recent scans, status and quick actions.</p>
        </div>
        <div className="flex items-center gap-3">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search id, target, status…"
              className="input pl-9 w-64 bg-white/80 backdrop-blur-md"
            />
          </div>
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
        <div className="rounded-xl border border-rose-200 bg-rose-50 text-rose-700 p-4 flex items-start gap-2 mb-4">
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
          {Array.from({ length: 4 }).map((_, i) => (
            <SkeletonRow key={i} />
          ))}
        </div>
      )}

      {/* empty state */}
      {!loading && !err && filtered.length === 0 && (
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-2xl border border-dashed border-slate-300 bg-white/70 p-10 text-center backdrop-blur-md"
        >
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-cyan-100">
            <PlayCircle className="h-6 w-6 text-cyan-600" />
          </div>
          <h3 className="text-lg font-semibold text-primary">No scans yet</h3>
          <p className="text-sm text-slate-600">Start a new scan to see results here.</p>
          <Link
            to="/scan"
            className="mt-4 inline-flex items-center gap-2 rounded-xl bg-accent px-4 py-2 font-semibold text-white shadow-soft hover:-translate-y-0.5 transition"
          >
            Start Scan <Activity className="h-4 w-4" />
          </Link>
        </motion.div>
      )}

      {/* list */}
      {!loading && !err && filtered.length > 0 && (
        <div className="space-y-3">
          {filtered.map((r, idx) => (
            <motion.div
              key={r.id}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25, delay: idx * 0.03 }}
              className="rounded-2xl border border-white/40 bg-white/80 p-4 backdrop-blur-md shadow-soft"
            >
              <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                {/* left */}
                <div className="flex items-start gap-3">
                  <div className="mt-1 flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-100">
                    {r.status === "done" ? (
                      <CheckCircle2 className="h-5 w-5 text-emerald-600" />
                    ) : r.status === "failed" ? (
                      <AlertTriangle className="h-5 w-5 text-rose-600" />
                    ) : r.status === "running" ? (
                      <Loader2 className="h-5 w-5 text-indigo-600 animate-spin" />
                    ) : (
                      <Activity className="h-5 w-5 text-cyan-600" />
                    )}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <div className="font-semibold text-primary">#{r.id}</div>
                      <StatusBadge status={r.status} />
                    </div>
                    <div className="text-sm text-slate-600">
                      Target: <span className="font-medium">{r.target_url || r.base_url || "—"}</span>
                    </div>
                    <div className="mt-2 flex items-center gap-3">
                      <div className="w-56">
                        <LinearProgress value={r.progress ?? 0} />
                      </div>
                      <div className="text-xs text-slate-600">{r.progress ?? 0}%</div>
                    </div>
                    <div className="mt-1 text-xs text-slate-500">
                      {r.created_at ? new Date(r.created_at).toLocaleString() : ""}
                    </div>
                  </div>
                </div>

                {/* right actions */}
                <div className="flex items-center gap-2">
                  <Link
                    to={`/results/${r.id}`}
                    className="inline-flex items-center gap-2 rounded-xl bg-primary px-3 py-2 text-sm font-semibold text-white hover:-translate-y-0.5 transition"
                    title="View details"
                  >
                    <FileText className="h-4 w-4" /> Details
                  </Link>

                  {r.status === "running" && (
                    <button
                      onClick={() => handleCancel(r.id)}
                      className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-3 py-2 text-sm font-semibold text-slate-700 hover:-translate-y-0.5 transition"
                      title="Cancel scan"
                    >
                      <Ban className="h-4 w-4" /> Cancel
                    </button>
                  )}
                </div>
              </div>
            </motion.div>
          ))}
        </div>
      )}
    </div>
  );
}
