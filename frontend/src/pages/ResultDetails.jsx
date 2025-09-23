// frontend/src/pages/ResultDetails.jsx
import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getScanDetails, getFindings, getSummary, downloadReport } from "@/lib/api";
import { motion } from "framer-motion";
import {
  ArrowLeft, Download, ExternalLink, Copy, Check, Globe2, Timer,
  ShieldAlert, Bug, CheckCircle2, XCircle, Loader2, AlertTriangle, Link2, Code2, FileText
} from "lucide-react";
import Badge from "@/components/Badge.jsx";

const fadeIn = { initial: { opacity: 0, y: 12 }, animate: { opacity: 1, y: 0 } };
const tabs = ["all", "critical", "high", "medium", "low", "info"];

const sevMap = {
  critical: { bar: "bg-rose-500", chip: "bg-rose-100 text-rose-700", dot: "bg-rose-500" },
  high:     { bar: "bg-orange-400", chip: "bg-orange-100 text-orange-700", dot: "bg-orange-400" },
  medium:   { bar: "bg-amber-300",  chip: "bg-amber-100 text-amber-800",  dot: "bg-amber-300" },
  low:      { bar: "bg-emerald-400",chip: "bg-emerald-100 text-emerald-700", dot: "bg-emerald-400" },
  info:     { bar: "bg-slate-400",  chip: "bg-slate-100 text-slate-700",   dot: "bg-slate-400" },
};

function Card({ children, className = "" }) {
  return (
    <div className={`rounded-2xl border border-white/40 bg-white/80 p-5 backdrop-blur-md shadow-soft ${className}`}>
      {children}
    </div>
  );
}

function CopyBtn({ text, size="sm" }) {
  const [ok, setOk] = useState(false);
  return (
    <button
      onClick={async () => {
        try { await navigator.clipboard.writeText(String(text || "")); setOk(true); setTimeout(()=>setOk(false), 900); } catch {}
      }}
      className={`inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white ${size==="sm"?"px-2 py-1 text-xs":"px-3 py-2 text-sm"} font-semibold text-slate-700`}
      title="Copy"
    >
      {ok ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />} {ok ? "Copied" : "Copy"}
    </button>
  );
}

function StatusBlock({ status, progress }) {
  const s = (status || "").toLowerCase();
  const style = {
    done:      "bg-emerald-100 text-emerald-700",
    running:   "bg-indigo-100 text-indigo-700",
    failed:    "bg-rose-100 text-rose-700",
    queued:    "bg-slate-100 text-slate-700",
    cancelled: "bg-amber-100 text-amber-800",
  }[s] || "bg-slate-100 text-slate-700";

  const Icon = s==="done" ? CheckCircle2 : s==="failed" ? AlertTriangle : s==="running" ? Loader2 : s==="cancelled" ? XCircle : Timer;

  return (
    <div className="flex flex-col gap-3">
      <div className={`inline-flex items-center gap-2 rounded-md px-2.5 py-1 text-[12px] font-semibold ${style}`}>
        <Icon className={`h-4 w-4 ${s==="running"?"animate-spin-slow":""}`} />
        {String(status).toUpperCase()} {typeof progress==="number" ? `(${progress}%)` : ""}
      </div>
      {typeof progress==="number" && (
        <div className="h-2 w-full rounded-full bg-slate-200 overflow-hidden">
          <div className="h-full bg-gradient-to-r from-cyan-500 to-indigo-500 transition-[width] duration-500" style={{width:`${Math.min(100,Math.max(0,progress))}%`}}/>
        </div>
      )}
    </div>
  );
}

export default function ResultDetails() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [summary, setSummary] = useState(null);
  const [downloading, setDownloading] = useState(false);
  const [filter, setFilter] = useState("all");
  const [expanded, setExpanded] = useState(null); // index

  useEffect(() => {
    (async () => {
      const s = await getScanDetails(id);
      setScan(s);
      try { setSummary(await getSummary(id)); } catch {}
      setFindings(await getFindings(id));
    })();
  }, [id]);

  const counts = useMemo(() => summary?.counts || { critical:0, high:0, medium:0, low:0, info:0 }, [summary]);

  const filtered = useMemo(() => {
    if (filter === "all") return findings;
    return findings.filter(f => (f.severity || "info").toLowerCase() === filter);
  }, [findings, filter]);

  async function onDownload() {
    setDownloading(true);
    try {
      const blob = await downloadReport(id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = `scan_${id}.pdf`;
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } finally { setDownloading(false); }
  }

  if (!scan) {
    return (
      <div className="max-w-6xl mx-auto p-6">
        <Card>Loading…</Card>
      </div>
    );
  }

  const target = scan.target_url || scan.base_url || "(unknown)";
  const sevLevel = (summary?.severity || "info").toLowerCase();

  return (
    <div className="max-w-6xl mx-auto p-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 mb-5">
        <div className="flex items-center gap-3">
          <Link
            to="/results"
            className="inline-flex items-center gap-2 rounded-xl border border-white/40 bg-white/80 px-3 py-2 text-sm font-semibold backdrop-blur-md hover:-translate-y-0.5 transition"
          >
            <ArrowLeft className="h-4 w-4" /> Back
          </Link>
          <h1 className="text-2xl font-bold text-primary">Scan #{scan.id}</h1>
        </div>

        <div className="flex items-center gap-2">
          <Badge level={sevLevel}>{sevLevel}</Badge>
          <button
            onClick={onDownload}
            disabled={downloading}
            className="inline-flex items-center gap-2 rounded-xl bg-primary px-4 py-2 text-sm font-semibold text-white hover:-translate-y-0.5 transition disabled:opacity-70"
          >
            <Download className="h-4 w-4" />
            {downloading ? "Preparing…" : "Download PDF"}
          </button>
        </div>
      </div>

      {/* Overview */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
        <Card>
          <div className="flex items-center gap-2 text-sm text-primary font-semibold">
            <Globe2 className="h-4 w-4 text-cyan-600" /> Target
          </div>
          <div className="mt-2 break-all font-medium">{target}</div>
          <div className="mt-3 flex items-center justify-between">
            <CopyBtn text={target} />
            <div className="text-xs text-slate-600">{scan.created_at ? new Date(scan.created_at).toLocaleString() : ""}</div>
          </div>
        </Card>

        <Card>
          <div className="flex items-center gap-2 text-sm text-primary font-semibold">
            <Timer className="h-4 w-4 text-indigo-600" /> Status
          </div>
          <div className="mt-3">
            <StatusBlock status={scan.status} progress={scan.progress} />
          </div>
          <div className="mt-3 grid grid-cols-5 gap-2 text-center text-[11px]">
            {["critical","high","medium","low","info"].map(k=>(
              <div key={k} className="flex flex-col gap-1">
                <Badge level={k}>{k}</Badge>
                <span className="font-semibold">{counts[k] ?? 0}</span>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <div className="flex items-center gap-2 text-sm text-primary font-semibold">
            <ShieldAlert className="h-4 w-4 text-rose-600" /> Overall Risk
          </div>
          <div className="mt-2"><Badge level={sevLevel}>{sevLevel}</Badge></div>
          <div className="mt-3 text-sm text-slate-600">
            Score: <span className="font-semibold">{summary?.score ?? 0}</span>
          </div>
        </Card>
      </div>

      {/* Findings header + tabs */}
      <Card className="mb-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Bug className="h-5 w-5 text-rose-600" />
            <div className="font-semibold text-primary">Findings</div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {tabs.map(k => (
              <button
                key={k}
                onClick={() => setFilter(k)}
                className={`px-3 py-1.5 rounded-xl font-semibold transition ${filter===k ? "bg-primary text-white" : "bg-white text-primary border border-white/40"}`}
              >
                {k.toUpperCase()} {k!=="all" ? `(${counts[k] ?? 0})` : ""}
              </button>
            ))}
          </div>
        </div>
      </Card>

      {/* Findings: each in its own card with colored left bar */}
      {filtered.length === 0 ? (
        <Card>No findings in this filter.</Card>
      ) : (
        <div className="space-y-3">
          {filtered.map((f, i) => {
            const sev = (f.severity || "info").toLowerCase();
            const colors = sevMap[sev] || sevMap.info;
            const open = expanded === i;

            return (
              <motion.div
                key={i}
                {...fadeIn}
                transition={{ duration: 0.25, delay: i * 0.02 }}
                className="rounded-2xl border border-white/40 bg-white/80 backdrop-blur-md shadow-soft"
              >
                {/* top row */}
                <button
                  className="w-full text-left"
                  onClick={() => setExpanded(open ? null : i)}
                >
                  <div className="flex">
                    {/* left severity bar */}
                    <div className={`w-1.5 rounded-l-2xl ${colors.bar}`} />
                    <div className="flex-1 px-4 py-3 grid grid-cols-12 gap-3 items-center">
                      <div className="col-span-2">
                        <span className={`inline-flex items-center gap-2 rounded-md px-2 py-0.5 text-[11px] font-semibold ${colors.chip}`}>
                          <span className={`h-2 w-2 rounded-full ${colors.dot}`} />
                          {sev.toUpperCase()}
                        </span>
                      </div>
                      <div className="col-span-4 font-semibold text-primary capitalize">{f.vuln_type || "finding"}</div>
                      <div className="col-span-6 text-sm text-slate-600 break-all truncate">{f.proof_url || f.url || ""}</div>
                    </div>
                  </div>
                </button>

                {/* details area */}
                {open && (
                  <div className="px-4 pb-4">
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      {/* Endpoint */}
                      <Card>
                        <div className="text-sm text-slate-600 mb-1 flex items-center gap-2"><Link2 className="h-4 w-4"/>Endpoint</div>
                        <div className="text-sm break-all">{f.proof_url || f.url || "—"}</div>
                        {(f.proof_url || f.url) && <div className="mt-2 flex items-center gap-2">
                          <a className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2 py-1 text-xs font-semibold text-primary underline" target="_blank" rel="noreferrer" href={f.proof_url || f.url}>
                            Open <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                          <CopyBtn text={f.proof_url || f.url} />
                        </div>}
                      </Card>

                      {/* Payload */}
                      <Card>
                        <div className="text-sm text-slate-600 mb-1 flex items-center gap-2"><Code2 className="h-4 w-4"/>Payload</div>
                        <pre className="rounded-xl bg-slate-900 text-slate-100 p-3 text-[12px] overflow-auto">{f.payload || "—"}</pre>
                        {f.payload && <div className="mt-2"><CopyBtn text={f.payload} /></div>}
                      </Card>

                      {/* Evidence / Notes */}
                      <Card className="md:col-span-2">
                        <div className="text-sm text-slate-600 mb-1 flex items-center gap-2"><FileText className="h-4 w-4"/>Evidence / Notes</div>
                        <div className="text-sm whitespace-pre-wrap">{f.evidence || "—"}</div>
                      </Card>
                    </div>
                  </div>
                )}
              </motion.div>
            );
          })}
        </div>
      )}

      {/* footer note */}
      <div className="mt-6 flex items-center justify-between text-xs text-slate-600">
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-4 w-4" />
          <span>Validate each finding to avoid false positives before reporting.</span>
        </div>
        <Link to="/results" className="underline">Back to all results</Link>
      </div>
    </div>
  );
}

/* tiny helper animation */
const style = document.createElement("style");
style.innerHTML = `.animate-spin-slow{animation:spin 1.8s linear infinite}`;
document.head.appendChild(style);
