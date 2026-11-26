// frontend/src/components/LiveMetrics.jsx
// Live load-test numbers (from WebSocket "metric"/"load_step" events) + performance samples.
import { Activity, Gauge, Server } from "lucide-react";
import { VERDICT_STYLE, fmtMs, fmtNum, fmtDuration } from "@/lib/testing";

function Stat({ label, value, sub, tone = "" }) {
  return (
    <div className="rounded-xl border border-slate-100 bg-white px-3 py-2">
      <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">{label}</div>
      <div className={`mt-0.5 text-xl font-bold tabular-nums ${tone || "text-primary"}`}>{value}</div>
      {sub && <div className="text-[11px] text-slate-500">{sub}</div>}
    </div>
  );
}

/** Two series on one chart, each scaled to its own max (RPS = cyan, p95 = violet). */
function Spark({ points }) {
  const w = 600, h = 120, pad = 4;
  if (points.length < 2) return <div className="flex h-[120px] items-center justify-center text-xs text-slate-400">waiting for data…</div>;
  const line = (key) => {
    const max = Math.max(1, ...points.map((p) => p[key] || 0));
    return points.map((p, i) => `${pad + (i / (points.length - 1)) * (w - 2 * pad)},${h - pad - ((p[key] || 0) / max) * (h - 2 * pad)}`).join(" ");
  };
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-[120px] w-full" role="img" aria-label="Requests per second and p95 latency over time">
      <polyline points={line("rps")} fill="none" stroke="#06b6d4" strokeWidth="2" />
      <polyline points={line("p95")} fill="none" stroke="#7c3aed" strokeWidth="2" strokeDasharray="4 3" />
    </svg>
  );
}

export function LoadLive({ info, last, history, steps }) {
  const errTone = (last?.err_pct ?? 0) > 5 ? "text-rose-600" : (last?.err_pct ?? 0) > 1 ? "text-amber-600" : "";
  const p95Tone = (last?.p95 ?? 0) > 5000 ? "text-rose-600" : (last?.p95 ?? 0) > 2000 ? "text-amber-600" : "";
  const srv = last?.server;
  return (
    <div className="rounded-2xl border border-white/40 bg-white/90 p-5 backdrop-blur-md shadow-soft">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold text-primary"><Activity className="h-5 w-5 text-violet-600" /> Live load test</div>
        <div className="text-xs text-slate-600">
          {last ? <>{last.phase} · step {last.step}/{last.steps} · {fmtDuration(last.elapsed)} / {fmtDuration(last.phase_seconds)}</> : "starting load workers…"}
          {info ? <> · {info.workers} worker{info.workers > 1 ? "s" : ""} · {info.paths} pages{info.host_header ? ` · Host: ${info.host_header}` : ""}</> : null}
        </div>
      </div>
      <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
        <Stat label="Visitors" value={fmtNum(last?.active ?? 0)} sub={`target ${fmtNum(last?.users ?? 0)}`} />
        <Stat label="Req / s" value={fmtNum(last?.rps ?? 0)} sub={`${last?.mbps ?? 0} Mbit/s`} />
        <Stat label="p50" value={fmtMs(last?.p50)} />
        <Stat label="p95" value={fmtMs(last?.p95)} tone={p95Tone} />
        <Stat label="p99" value={fmtMs(last?.p99)} />
        <Stat label="Errors" value={`${last?.err_pct ?? 0}%`} tone={errTone} sub={last?.errors && Object.keys(last.errors).length ? Object.entries(last.errors).map(([k, v]) => `${k}: ${v}`).join(", ").slice(0, 40) : "none"} />
        <Stat label="Requests" value={fmtNum(last?.total ?? 0)} />
      </div>
      <div className="mt-3 rounded-xl border border-slate-100 bg-white p-2">
        <Spark points={history} />
        <div className="flex gap-4 px-1 text-[11px] text-slate-500">
          <span><span className="mr-1 inline-block h-0.5 w-4 bg-cyan-500 align-middle" />requests / second</span>
          <span><span className="mr-1 inline-block h-0.5 w-4 border-t-2 border-dashed border-violet-600 align-middle" />p95 response time</span>
        </div>
      </div>
      {srv && (
        <div className="mt-3 flex flex-wrap items-center gap-3 rounded-xl bg-slate-50 px-3 py-2 text-xs text-slate-700">
          <Server className="h-4 w-4 text-slate-500" />
          {srv.error ? <span className="text-rose-600">{srv.error}</span> : <>
            {srv.cpu_pct != null && <span>CPU <b>{srv.cpu_pct}%</b></span>}
            {srv.mem_pct != null && <span>RAM <b>{srv.mem_pct}%</b></span>}
            {srv.load1 != null && <span>load <b>{srv.load1}</b>{srv.cpus ? ` / ${srv.cpus} cores` : ""}</span>}
            {srv.fpm && <span>PHP-FPM active <b>{srv.fpm.active}</b>/{srv.fpm.total} · queue <b>{srv.fpm.queue}</b>{srv.fpm.max_reached ? ` · max-children hit ${srv.fpm.max_reached}×` : ""}</span>}
          </>}
        </div>
      )}
      {steps.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500">
              <tr>{["Phase", "Visitors", "Req/s", "p50", "p95", "p99", "Errors", "Result"].map((h) => <th key={h} className="px-2 py-1 font-semibold">{h}</th>)}</tr>
            </thead>
            <tbody>
              {steps.map((s, i) => (
                <tr key={i} className="border-t border-slate-100 tabular-nums">
                  <td className="px-2 py-1.5 font-medium text-primary">{s.phase}</td>
                  <td className="px-2 py-1.5">{fmtNum(s.users)}</td>
                  <td className="px-2 py-1.5">{s.rps}</td>
                  <td className="px-2 py-1.5">{fmtMs(s.p50)}</td>
                  <td className="px-2 py-1.5">{fmtMs(s.p95)}</td>
                  <td className="px-2 py-1.5">{fmtMs(s.p99)}</td>
                  <td className="px-2 py-1.5">{s.err_pct}%</td>
                  <td className="px-2 py-1.5"><span className={`rounded-md px-2 py-0.5 font-semibold ${VERDICT_STYLE[s.verdict] || ""}`}>{s.verdict}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function PerfLive({ samples, vitals }) {
  return (
    <div className="rounded-2xl border border-white/40 bg-white/90 p-5 backdrop-blur-md shadow-soft">
      <div className="flex items-center gap-2 font-semibold text-primary"><Gauge className="h-5 w-5 text-cyan-600" /> Live performance</div>
      {samples.length === 0 && vitals.length === 0 ? (
        <div className="mt-2 text-sm text-slate-600">Measuring pages…</div>
      ) : (
        <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-2">
          <ul className="space-y-1 text-xs">
            {samples.map((s, i) => (
              <li key={i} className="flex items-center justify-between gap-3 rounded-lg bg-white px-2 py-1.5">
                <span className="truncate text-slate-600" title={s.url}>{s.url.replace(/^https?:\/\/[^/]+/, "") || "/"}</span>
                <span className={`shrink-0 font-semibold tabular-nums ${s.ttfb_ms > 1800 ? "text-rose-600" : s.ttfb_ms > 800 ? "text-amber-600" : "text-emerald-600"}`}>TTFB {fmtMs(s.ttfb_ms)}</span>
              </li>
            ))}
          </ul>
          <ul className="space-y-1 text-xs">
            {vitals.map((v, i) => (
              <li key={i} className="rounded-lg bg-white px-2 py-1.5">
                <div className="truncate font-semibold text-primary">{v.device} · {v.url.replace(/^https?:\/\/[^/]+/, "") || "/"}</div>
                <div className="text-slate-600 tabular-nums">LCP {fmtMs(v.lcp)} · CLS {(v.cls ?? 0).toFixed(3)} · FCP {fmtMs(v.fcp)} · TBT {fmtMs(v.tbt)}</div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
