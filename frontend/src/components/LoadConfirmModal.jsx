// frontend/src/components/LoadConfirmModal.jsx
// The separate, explicit confirmation load testing always needs (the server checks it again).
import { useEffect, useRef, useState } from "react";
import { AlertTriangle, X } from "lucide-react";
import { fmtDuration, fmtNum } from "@/lib/testing";
import { estimateSeconds } from "@/components/TestConfig.jsx";

export default function LoadConfirmModal({ open, host, load, onCancel, onConfirm }) {
  const [typed, setTyped] = useState("");
  const [owner, setOwner] = useState(false);
  const inputRef = useRef(null);
  useEffect(() => {
    if (open) { setTyped(""); setOwner(false); setTimeout(() => inputRef.current?.focus(), 30); }
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e) => { if (e.key === "Escape") onCancel(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onCancel]);
  if (!open) return null;

  const ok = owner && typed.trim().toLowerCase() === (host || "").toLowerCase();
  const peak = Math.max(0, ...(load.ramp ? load.steps || [] : []), load.spike ? load.spike_users : 0, load.soak ? load.soak_users : 0);
  const phases = [load.ramp && `ramp ${(load.steps || []).join(" → ")}`, load.spike && `spike to ${load.spike_users}`, load.soak && `soak ${load.soak_users} × ${load.soak_minutes} min`].filter(Boolean);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4" onMouseDown={(e) => e.target === e.currentTarget && onCancel()}>
      <div role="dialog" aria-modal="true" aria-labelledby="loadConfirmTitle" className="w-full max-w-lg rounded-2xl bg-white p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2">
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-amber-100 text-amber-700"><AlertTriangle className="h-5 w-5" /></span>
            <h3 id="loadConfirmTitle" className="text-lg font-bold text-primary">Confirm load test</h3>
          </div>
          <button onClick={onCancel} aria-label="Close" className="rounded-lg p-1 text-slate-500 hover:bg-slate-100"><X className="h-5 w-5" /></button>
        </div>

        <p className="mt-3 text-sm text-slate-700">
          This sends real traffic to <b>{host}</b>: up to <b>{fmtNum(peak)}</b> simultaneous visitors
          {load.max_rps ? <> (capped at <b>{fmtNum(load.max_rps)}</b> req/s)</> : null} for about <b>{fmtDuration(estimateSeconds(load))}</b>.
          Real customers may see the site slow down or fail while it runs.
        </p>
        <ul className="mt-3 space-y-1 rounded-xl bg-slate-50 p-3 text-xs text-slate-600">
          <li>• Plan: {phases.join(" · ")}</li>
          <li>• Read-only page views (GET) on this site only — no logins, orders or form posts</li>
          <li>• Auto-stop at {load.stop_error_pct}% errors or p95 above {fmtNum(load.stop_p95_ms)} ms; at most {fmtNum(load.max_requests)} requests</li>
          <li>• <b>Cancel</b> stops every load worker within about a second</li>
        </ul>

        <label className="mt-4 flex items-start gap-2 text-sm text-slate-700">
          <input type="checkbox" className="mt-0.5 h-4 w-4 accent-primary" checked={owner} onChange={(e) => setOwner(e.target.checked)} />
          I own this site or have written permission to load-test it.
        </label>
        <label className="mt-3 block text-sm text-slate-700">
          Type <b className="font-mono">{host}</b> to confirm
          <input ref={inputRef} value={typed} onChange={(e) => setTyped(e.target.value)} spellCheck={false} autoComplete="off"
            onKeyDown={(e) => { if (e.key === "Enter" && ok) onConfirm(typed.trim()); }}
            className="mt-1 w-full rounded-xl border border-slate-200 px-3 py-2 font-mono text-sm outline-none focus:border-amber-400 focus:ring-4 ring-amber-100" />
        </label>

        <div className="mt-5 flex justify-end gap-2">
          <button onClick={onCancel} className="rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">Cancel</button>
          <button disabled={!ok} onClick={() => onConfirm(typed.trim())}
            className="rounded-xl bg-rose-600 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-700 disabled:cursor-not-allowed disabled:opacity-50">
            Start load test
          </button>
        </div>
      </div>
    </div>
  );
}
