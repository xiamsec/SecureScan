// frontend/src/lib/testing.js — shared look of the Test Configuration categories and results
import { ShieldCheck, Gauge, Activity, Server } from "lucide-react";

export const CATEGORY_META = {
  security:    { icon: ShieldCheck, short: "Security",       ring: "ring-rose-300",    chip: "bg-rose-100 text-rose-700",       dot: "bg-rose-500" },
  performance: { icon: Gauge,       short: "Performance",    ring: "ring-cyan-300",    chip: "bg-cyan-100 text-cyan-800",       dot: "bg-cyan-500" },
  load:        { icon: Activity,    short: "Load & Stress",  ring: "ring-violet-300",  chip: "bg-violet-100 text-violet-700",   dot: "bg-violet-500" },
  infra:       { icon: Server,      short: "Infrastructure", ring: "ring-emerald-300", chip: "bg-emerald-100 text-emerald-700", dot: "bg-emerald-500" },
};
export const CATEGORY_ORDER = ["security", "performance", "load", "infra"];

// confirmed = observed directly · potential = verify by hand · info = an observation, not a weakness
export const CONFIDENCE = {
  confirmed: { label: "Confirmed", cls: "bg-rose-600 text-white" },
  potential: { label: "Potential", cls: "bg-amber-100 text-amber-800 border border-amber-300" },
  info:      { label: "Info",      cls: "bg-slate-100 text-slate-600 border border-slate-200" },
};

export const STATUS_STYLE = {
  queued:  "bg-slate-100 text-slate-600",
  running: "bg-indigo-100 text-indigo-700",
  done:    "bg-emerald-100 text-emerald-700",
  skipped: "bg-slate-50 text-slate-400",
  stopped: "bg-amber-100 text-amber-800",
  error:   "bg-rose-100 text-rose-700",
};

export const VERDICT_STYLE = { PASS: "bg-emerald-100 text-emerald-700", WARN: "bg-amber-100 text-amber-800", FAIL: "bg-rose-100 text-rose-700" };

export function ConfidenceChip({ value }) {
  const c = CONFIDENCE[value] || CONFIDENCE.potential;
  return <span className={`inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold ${c.cls}`}>{c.label}</span>;
}

export function CategoryChip({ value }) {
  const m = CATEGORY_META[value] || CATEGORY_META.security;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-semibold ${m.chip}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${m.dot}`} />{m.short}
    </span>
  );
}

export const fmtMs = (v) => (v == null ? "—" : v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${Math.round(v)} ms`);
export const fmtNum = (v) => (v == null ? "—" : Number(v).toLocaleString());
export function fmtDuration(sec) {
  sec = Math.round(Number(sec) || 0);
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`;
}
