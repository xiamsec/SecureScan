// frontend/src/components/Navbar.jsx
import { Link, useNavigate, useLocation } from "react-router-dom";
import { clearToken, isLoggedIn } from "@/lib/auth";
import { LogOut, LogIn, UserPlus, ShieldCheck } from "lucide-react";
import { useState } from "react";

export default function Navbar() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const [logoError, setLogoError] = useState(false);

  const handleLogout = () => {
    clearToken();
    navigate("/login");
  };

  const navLinks = [
    { to: "/dashboard", label: "Dashboard" },
    { to: "/scan", label: "Scan" },
    { to: "/results", label: "Results" },
  ];

  return (
    <nav className="sticky top-0 z-50 bg-white/70 backdrop-blur-md border-b border-white/40 shadow-sm">
      <div className="max-w-6xl mx-auto px-4 py-3 flex items-center justify-between">
        {/* Logo + Brand name */}
        <Link to="/" className="flex items-center gap-2 group">
          {!logoError ? (
            <img
              src="/logo.png"
              alt="SecureScan logo"
              className="h-9 w-9 rounded-xl object-contain shadow-md"
              onError={() => setLogoError(true)}
            />
          ) : (
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-tr from-cyan-500 to-indigo-500 text-white shadow-md group-hover:scale-105 transition">
              <ShieldCheck className="h-5 w-5" />
            </div>
          )}

          <span className="font-extrabold text-lg text-primary group-hover:text-accent transition">
            SecureScan
          </span>
        </Link>

        {/* Menu items */}
        {isLoggedIn() ? (
          <div className="flex items-center gap-3 sm:gap-6">
            {navLinks.map((l) => (
              <Link
                key={l.to}
                to={l.to}
                className={`relative text-sm font-medium transition ${
                  pathname === l.to
                    ? "text-accent"
                    : "text-slate-700 hover:text-primary"
                }`}
              >
                {l.label}
                {pathname === l.to && (
                  <span className="absolute -bottom-1 left-0 right-0 h-0.5 bg-accent rounded-full"></span>
                )}
              </Link>
            ))}

            <button
              onClick={handleLogout}
              aria-label="Logout"
              className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-700 hover:text-rose-600 transition"
            >
              <LogOut className="h-4 w-4" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        ) : (
          <div className="flex items-center gap-4">
            <Link
              to="/login"
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:border-cyan-400 hover:text-primary transition"
            >
              <LogIn className="h-4 w-4" /> Login
            </Link>
            <Link
              to="/register"
              className="inline-flex items-center gap-1.5 rounded-xl bg-accent px-3 py-1.5 text-sm font-medium text-white shadow-md hover:-translate-y-0.5 transition"
            >
              <UserPlus className="h-4 w-4" /> Register
            </Link>
          </div>
        )}
      </div>
    </nav>
  );
}
