// frontend/src/components/TestConfig.jsx
// Test Configuration: the 4 selectable testing categories (+ load-test limits when Load is selected).
import { useState } from "react";
import { Check, ChevronDown, AlertTriangle, Info } from "lucide-react";
import { CATEGORY_META, CATEGORY_ORDER, fmtDuration, fmtNum } from "@/lib/testing";

const PRESETS = [
  { id: "small", label: "Small server", hint: "1 → 30 visitors, safe default",
    v: { steps: [1, 5, 10, 20, 30], step_seconds: 30, think_seconds: 0.5, max_rps: 0, max_requests: 200000 } },
  { id: "break", label: "Find breaking point", hint: "5 → 200 visitors",
    v: { steps: [5, 10, 25, 50, 100, 200], step_seconds: 30, think_seconds: 0.5, max_rps: 0, max_requests: 500000 } },
  { id: "scale", label: "High scale (10K req/s)", hint: "100 → 5,000 visitors, no pauses",
    v: { steps: [100, 500, 1000, 2500, 5000], step_seconds: 60, think_seconds: 0, max_rps: 10000, max_requests: 5000000 } },
];

export function estimateSeconds(o) {
  let s = 0;
  if (o.ramp) s += (o.steps?.length || 0) * ((Number(o.step_seconds) || 0) + 3);
  if (o.spike) s += 15 + (Number(o.spike_seconds) || 0) + 20 + 6;
  if (o.soak) s += (Number(o.soak_minutes) || 0) * 60;
  return s;
}

function Field({ label, hint, children }) {
  return (
    <label className="block">
      <span className="text-xs font-semibold text-slate-700">{label}</span>
      <div className="mt-1">{children}</div>
      {hint && <span className="mt-0.5 block text-[11px] text-slate-500">{hint}</span>}
    </label>
  );
}

const inputCls = "w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-sm outline-none focus:border-cyan-400 focus:ring-4 ring-cyan-100 disabled:bg-slate-50";

function LoadSettings({ value, onChange, limits, machine, disabled }) {
  const set = (k, v) => onChange({ ...value, [k]: v });
  const num = (k) => (e) => set(k, e.target.value === "" ? "" : Number(e.target.value));
  const steps = (value.steps || []).join(", ");
  const peak = Math.max(0, ...(value.steps || [0]), value.spike ? value.spike_users || 0 : 0, value.soak ? value.soak_users || 0 : 0);
  const tooBig = peak > (limits?.max_users ?? Infinity);
  return (
    <div className="mt-4 rounded-2xl border border-violet-200 bg-violet-50/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm font-semibold text-primary">Load test settings</div>
        <div className="flex flex-wrap gap-2">
          {PRESETS.map((p) => (
            <button key={p.id} type="button" disabled={disabled} title={p.hint}
              onClick={() => onChange({ ...value, ...p.v, steps: p.v.steps.filter((u) => u <= (limits?.max_users ?? Infinity)) })}
              className="rounded-xl border border-violet-200 bg-white px-3 py-1.5 text-xs font-semibold text-violet-700 hover:bg-violet-100 disabled:opacity-60">
              {p.label}
            </button>
          ))}
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-4 text-sm">
        {[["ramp", "Gradual ramp-up"], ["spike", "Spike test"], ["soak", "Sustained (soak)"]].map(([k, l]) => (
          <label key={k} className="inline-flex items-center gap-2 font-medium text-slate-700">
            <input type="checkbox" className="h-4 w-4 accent-violet-600" checked={!!value[k]} disabled={disabled}
              onChange={(e) => set(k, e.target.checked)} /> {l}
          </label>
        ))}
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
        <div className="col-span-2">
          <Field label="Visitors per step" hint="Simultaneous virtual visitors, comma separated">
            <input className={inputCls} disabled={disabled || !value.ramp} defaultValue={steps} key={steps}
              onBlur={(e) => set("steps", e.target.value.split(/[,\s]+/).map(Number).filter((n) => n > 0))} />
          </Field>
        </div>
        <Field label="Seconds per step"><input type="number" min="5" max="600" className={inputCls} disabled={disabled} value={value.step_seconds} onChange={num("step_seconds")} /></Field>
        <Field label="Pause between clicks (s)" hint="0 = hammer"><input type="number" min="0" step="0.1" className={inputCls} disabled={disabled} value={value.think_seconds} onChange={num("think_seconds")} /></Field>
        <Field label="Max requests / second" hint="0 = no cap"><input type="number" min="0" className={inputCls} disabled={disabled} value={value.max_rps} onChange={num("max_rps")} /></Field>
        <Field label="Max total requests"><input type="number" min="100" className={inputCls} disabled={disabled} value={value.max_requests} onChange={num("max_requests")} /></Field>
        <Field label="Stop when errors exceed (%)"><input type="number" min="0.5" step="0.5" className={inputCls} disabled={disabled} value={value.stop_error_pct} onChange={num("stop_error_pct")} /></Field>
        <Field label="Stop when p95 exceeds (ms)"><input type="number" min="200" step="100" className={inputCls} disabled={disabled} value={value.stop_p95_ms} onChange={num("stop_p95_ms")} /></Field>
        {value.spike && <>
          <Field label="Spike visitors"><input type="number" min="1" className={inputCls} disabled={disabled} value={value.spike_users} onChange={num("spike_users")} /></Field>
          <Field label="Spike seconds"><input type="number" min="5" className={inputCls} disabled={disabled} value={value.spike_seconds} onChange={num("spike_seconds")} /></Field>
        </>}
        {value.soak && <>
          <Field label="Soak visitors"><input type="number" min="1" className={inputCls} disabled={disabled} value={value.soak_users} onChange={num("soak_users")} /></Field>
          <Field label="Soak minutes"><input type="number" min="1" className={inputCls} disabled={disabled} value={value.soak_minutes} onChange={num("soak_minutes")} /></Field>
        </>}
        <Field label="Request timeout (s)"><input type="number" min="2" max="120" className={inputCls} disabled={disabled} value={value.timeout_seconds} onChange={num("timeout_seconds")} /></Field>
        <div className="col-span-2">
          <Field label="LAN test: real domain (Host header)" hint="Target = the server's IP, this = its domain. Skips the CDN / internet.">
            <input className={inputCls} disabled={disabled} placeholder="e.g. loresenseshop.com" value={value.host_header} onChange={(e) => set("host_header", e.target.value.trim())} />
          </Field>
        </div>
        <div className="col-span-2 md:col-span-1">
          <Field label="Server agent URL (optional)" hint="CPU / RAM / PHP-FPM — tools/server_agent.py">
            <input className={inputCls} disabled={disabled} placeholder="http://server:9101/metrics?token=…" value={value.agent_url} onChange={(e) => set("agent_url", e.target.value.trim())} />
          </Field>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-slate-600">
        <span>Duration ≈ <b>{fmtDuration(estimateSeconds(value))}</b></span>
        <span>Peak <b>{fmtNum(peak)}</b> visitors</span>
        <span>Server limits: {fmtNum(limits?.max_users)} visitors · {fmtNum(limits?.max_rps)} req/s · {fmtDuration(limits?.max_duration_seconds)}</span>
        <span>Load generator: up to {machine?.cpus ?? "?"} worker processes on this machine</span>
      </div>
      {tooBig && (
        <div className="mt-2 flex items-center gap-2 text-xs font-semibold text-rose-700">
          <AlertTriangle className="h-4 w-4" /> Above the server limit ({fmtNum(limits.max_users)}) — it will be capped.
        </div>
      )}
      {peak >= 1000 && (
        <div className="mt-2 flex items-start gap-2 rounded-xl bg-white/70 p-2 text-[11px] text-slate-600">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          The load engine measured ~25,000 req/s on an 8-core laptop against small responses, so 10K req/s fits one machine —
          but real pages are bigger: 10K req/s × 50 KB ≈ 4 Gbit/s, more than most internet links. Use the LAN mode (or several
          machines), and allow-list this IP at the CDN (e.g. Cloudflare) or it will block the traffic as an attack.
        </div>
      )}
    </div>
  );
}

export default function TestConfig({ catalog, selected, onSelected, load, onLoad, disabled }) {
  const [open, setOpen] = useState({});
  const cats = CATEGORY_ORDER.map((id) => catalog?.categories?.find((c) => c.id === id)).filter(Boolean);
  const toggle = (id) => onSelected(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  const total = cats.filter((c) => selected.includes(c.id)).reduce((s, c) => s + c.check_count, 0);

  return (
    <div className="mt-6">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <div className="text-sm font-semibold text-primary">Test Configuration</div>
          <div className="text-xs text-slate-600">
            {selected.length ? `${selected.length} of 4 categories · ${total} checks selected` : "Choose what to test"}
          </div>
        </div>
        <div className="flex gap-2">
          <button type="button" disabled={disabled} onClick={() => onSelected(cats.map((c) => c.id))}
            className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-primary hover:bg-slate-50 disabled:opacity-60">Select all</button>
          <button type="button" disabled={disabled} onClick={() => onSelected([])}
            className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-primary hover:bg-slate-50 disabled:opacity-60">Clear all</button>
        </div>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
        {cats.map((c) => {
          const m = CATEGORY_META[c.id];
          const Icon = m.icon;
          const on = selected.includes(c.id);
          return (
            <div key={c.id}
              className={`rounded-2xl border bg-white p-4 transition ${on ? `border-transparent ring-2 ${m.ring} shadow-soft` : "border-slate-200 hover:border-slate-300"} ${disabled ? "opacity-70" : ""}`}>
              <div role="checkbox" aria-checked={on} tabIndex={disabled ? -1 : 0}
                onClick={() => !disabled && toggle(c.id)}
                onKeyDown={(e) => { if (!disabled && (e.key === " " || e.key === "Enter")) { e.preventDefault(); toggle(c.id); } }}
                className="flex cursor-pointer select-none items-start gap-3 outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 rounded-xl">
                <span className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border-2 ${on ? "border-primary bg-primary text-white" : "border-slate-300 bg-white"}`}>
                  {on && <Check className="h-3.5 w-3.5" strokeWidth={3} />}
                </span>
                <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${m.chip}`}><Icon className="h-5 w-5" /></span>
                <span className="min-w-0 flex-1">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-primary">{c.title}</span>
                    <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-semibold text-slate-600">{c.check_count} checks</span>
                    {c.id === "load" && <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-800">needs confirmation</span>}
                  </span>
                  <span className="mt-1 block text-xs leading-relaxed text-slate-600">{c.description}</span>
                </span>
              </div>
              <button type="button" onClick={() => setOpen({ ...open, [c.id]: !open[c.id] })}
                className="mt-2 ml-8 inline-flex items-center gap-1 text-xs font-semibold text-slate-500 hover:text-primary" aria-expanded={!!open[c.id]}>
                <ChevronDown className={`h-3.5 w-3.5 transition ${open[c.id] ? "rotate-180" : ""}`} /> {open[c.id] ? "Hide" : "Show"} checks
              </button>
              {open[c.id] && (
                <ul className="mt-2 ml-8 grid grid-cols-1 gap-1 text-xs text-slate-600 sm:grid-cols-2">
                  {c.checks.map((k) => (
                    <li key={k.id} className="flex items-center gap-1.5"><span className={`h-1.5 w-1.5 rounded-full ${m.dot}`} />{k.name}{k.owasp && <span className="text-slate-400">· {k.owasp}</span>}</li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </div>

      {selected.includes("load") && (
        <LoadSettings value={load} onChange={onLoad} limits={catalog?.load_limits} machine={catalog?.machine} disabled={disabled} />
      )}
    </div>
  );
}
