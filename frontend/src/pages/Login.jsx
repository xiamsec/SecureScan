// frontend/src/pages/Login.jsx
import { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { loginFlexible, me } from "@/lib/api";
import { motion } from "framer-motion";
import {
  ShieldCheck,
  User2,
  Lock,
  Eye,
  EyeOff,
  AlertCircle,
  LogIn,
} from "lucide-react";

export default function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [remember, setRemember] = useState(true);
  const [err, setErr] = useState(null);
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  async function onSubmit(e) {
    e.preventDefault();
    setErr(null);
    setLoading(true);
    try {
      await loginFlexible({ username, password, remember });
      await me(); // token sanity check
      navigate("/dashboard");
    } catch (e) {
      setErr(e?.message || String(e));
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
          Welcome back
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Sign in to continue scanning with SecureScan.
        </p>

        {/* error */}
        {err && (
          <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 text-rose-700 p-3 text-sm flex items-start gap-2">
            <AlertCircle className="h-4 w-4 mt-0.5" />
            <div>
              <div className="font-semibold">Sign-in failed</div>
              <div className="opacity-90">{err}</div>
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
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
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
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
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
          </div>

          {/* options */}
          <div className="flex items-center justify-between">
            <label className="inline-flex items-center gap-2 text-sm text-slate-700">
              <input
                type="checkbox"
                className="h-4 w-4 rounded border-slate-300 text-cyan-600 focus:ring-cyan-400"
                checked={remember}
                onChange={(e) => setRemember(e.target.checked)}
              />
              Remember me
            </label>
            <Link to="/register" className="text-sm underline text-primary">
              Create account
            </Link>
          </div>

          {/* submit */}
          <button
            disabled={loading}
            className="w-full inline-flex items-center justify-center gap-2 rounded-2xl bg-accent px-6 py-3 text-base font-semibold text-white shadow-soft transition hover:-translate-y-0.5 disabled:opacity-60"
          >
            <LogIn className="h-5 w-5" />
            {loading ? "Signing in…" : "Sign in"}
          </button>
        </form>

        {/* footer note */}
        <p className="mt-4 text-[12px] text-slate-500">
          By signing in you agree to responsible scanning. Only test targets you’re authorized to scan.
        </p>
      </motion.div>
    </div>
  );
}
