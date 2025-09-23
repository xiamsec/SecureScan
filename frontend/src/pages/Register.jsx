// frontend/src/pages/Register.jsx
import { useState, useMemo } from "react";
import { useNavigate, Link } from "react-router-dom";
import { registerFlexible } from "@/lib/api";
import { motion } from "framer-motion";
import {
  ShieldCheck,
  User2,
  Mail,
  Lock,
  Eye,
  EyeOff,
  AlertCircle,
  CheckCircle2,
  UserPlus,
} from "lucide-react";

export default function Register() {
  const [form, setForm] = useState({ username: "", email: "", password: "" });
  const [confirm, setConfirm] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [showPw2, setShowPw2] = useState(false);
  const [agree, setAgree] = useState(true);

  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  const [ok, setOk] = useState(false);
  const navigate = useNavigate();

  // simple password strength hint
  const pwStrength = useMemo(() => {
    const p = form.password || "";
    let score = 0;
    if (p.length >= 8) score++;
    if (/[A-Z]/.test(p)) score++;
    if (/[a-z]/.test(p)) score++;
    if (/\d/.test(p)) score++;
    if (/[^A-Za-z0-9]/.test(p)) score++;
    return Math.min(score, 4); // 0-4
  }, [form.password]);

  const pwBarClass = ["bg-slate-300","bg-amber-300","bg-amber-400","bg-emerald-400","bg-emerald-500"][pwStrength];

  const canSubmit =
    form.username.trim() &&
    /\S+@\S+\.\S+/.test(form.email) &&
    form.password.length >= 6 &&
    form.password === confirm &&
    agree &&
    !loading;

  async function onSubmit(e) {
    e.preventDefault();
    if (!canSubmit) return;
    setLoading(true); setErr(""); setOk(false);
    try {
      await registerFlexible(form);
      setOk(true);
      setTimeout(() => navigate("/login"), 900);
    } catch (e) {
      const m = e?.response?.data?.detail || e?.message || "Registration failed";
      setErr(String(m));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="relative min-h-[80vh] flex items-center justify-center px-6 py-10">
      {/* soft background blobs */}
      <div className="pointer-events-none absolute inset-0 -z-10">
        <div className="absolute -top-24 -left-24 h-72 w-72 rounded-full bg-cyan-300/25 blur-3xl" />
        <div className="absolute top-24 -right-24 h-[20rem] w-[20rem] rounded-full bg-indigo-300/25 blur-3xl" />
      </div>

      <motion.div
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.35 }}
        className="w-full max-w-md rounded-3xl border border-white/40 bg-white/80 p-6 md:p-8 backdrop-blur-md shadow-soft"
      >
        {/* header */}
        <div className="flex items-center gap-2">
          <div className="inline-flex h-10 w-10 items-center justify-center rounded-2xl bg-cyan-100">
            <ShieldCheck className="h-5 w-5 text-cyan-600" />
          </div>
        </div>
        <h1 className="mt-3 text-2xl md:text-3xl font-extrabold tracking-tight text-primary">
          Create your account
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Join SecureScan to start safe, professional vulnerability scanning.
        </p>

        {/* error / success banners */}
        {err && (
          <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 text-rose-700 p-3 text-sm flex items-start gap-2">
            <AlertCircle className="h-4 w-4 mt-0.5" />
            <div>
              <div className="font-semibold">Registration failed</div>
              <div className="opacity-90">{err}</div>
            </div>
          </div>
        )}
        {ok && (
          <div className="mt-4 rounded-xl border border-emerald-200 bg-emerald-50 text-emerald-700 p-3 text-sm flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 mt-0.5" />
            <div>
              <div className="font-semibold">Registered successfully</div>
              <div className="opacity-90">Redirecting to login…</div>
            </div>
          </div>
        )}

        {/* form */}
        <form onSubmit={onSubmit} className="mt-5 space-y-4">
          {/* username */}
          <div>
            <label className="block text-sm font-medium text-primary">Username</label>
            <div className="mt-1 relative">
              <User2 className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
              <input
                className="w-full rounded-2xl border border-slate-200 bg-white/90 pl-9 pr-3 py-3 text-sm outline-none focus:border-cyan-400 focus:ring-4 ring-cyan-100"
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
                autoComplete="username"
                required
              />
            </div>
          </div>

          {/* email */}
          <div>
            <label className="block text-sm font-medium text-primary">Email</label>
            <div className="mt-1 relative">
              <Mail className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
              <input
                type="email"
                className="w-full rounded-2xl border border-slate-200 bg-white/90 pl-9 pr-3 py-3 text-sm outline-none focus:border-cyan-400 focus:ring-4 ring-cyan-100"
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
                autoComplete="email"
                required
              />
            </div>
          </div>

          {/* password */}
          <div>
            <label className="block text-sm font-medium text-primary">Password</label>
            <div className="mt-1 relative">
              <Lock className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
              <input
                type={showPw ? "text" : "password"}
                className="w-full rounded-2xl border border-slate-200 bg-white/90 pl-9 pr-10 py-3 text-sm outline-none focus:border-cyan-400 focus:ring-4 ring-cyan-100"
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
                autoComplete="new-password"
                required
              />
              <button
                type="button"
                onClick={() => setShowPw((v) => !v)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                aria-label={showPw ? "Hide password" : "Show password"}
              >
                {showPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>

            {/* strength bar */}
            <div className="mt-2">
              <div className="h-1.5 w-full rounded-full bg-slate-200 overflow-hidden">
                <div
                  className={`h-full ${pwBarClass} transition-all`}
                  style={{ width: `${(pwStrength / 4) * 100}%` }}
                />
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                Use 8+ chars with mix of upper/lowercase, number and symbol.
              </div>
            </div>
          </div>

          {/* confirm password */}
          <div>
            <label className="block text-sm font-medium text-primary">Confirm password</label>
            <div className="mt-1 relative">
              <Lock className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
              <input
                type={showPw2 ? "text" : "password"}
                className="w-full rounded-2xl border border-slate-200 bg-white/90 pl-9 pr-10 py-3 text-sm outline-none focus:border-cyan-400 focus:ring-4 ring-cyan-100"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                required
              />
              <button
                type="button"
                onClick={() => setShowPw2((v) => !v)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                aria-label={showPw2 ? "Hide password" : "Show password"}
              >
                {showPw2 ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {confirm && confirm !== form.password && (
              <div className="mt-1 text-[12px] text-rose-600">Passwords do not match.</div>
            )}
          </div>

          {/* terms */}
          <div className="flex items-center justify-between">
            <label className="inline-flex items-center gap-2 text-sm text-slate-700">
              <input
                type="checkbox"
                className="h-4 w-4 rounded border-slate-300 text-cyan-600 focus:ring-cyan-400"
                checked={agree}
                onChange={(e) => setAgree(e.target.checked)}
              />
              I agree to responsible testing only on authorized targets.
            </label>
            <Link to="/login" className="text-sm underline text-primary">
              Have an account? Login
            </Link>
          </div>

          {/* submit */}
          <button
            type="submit"
            disabled={!canSubmit}
            className="w-full inline-flex items-center justify-center gap-2 rounded-2xl bg-emerald-600 px-6 py-3 text-base font-semibold text-white shadow-soft transition hover:-translate-y-0.5 disabled:opacity-60"
          >
            <UserPlus className="h-5 w-5" />
            {loading ? "Registering…" : "Create account"}
          </button>
        </form>

        <p className="mt-4 text-[12px] text-slate-500">
          We never run scans without your action. You control your data and tokens.
        </p>
      </motion.div>
    </div>
  );
}
