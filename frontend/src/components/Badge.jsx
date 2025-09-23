// frontend/src/components/Badge.jsx
export default function Badge({ level = "info", children }) {
  const map = {
    critical: "bg-red-600/90 text-white",
    high: "bg-orange-500/90 text-white",
    medium: "bg-amber-400/90 text-black",
    low: "bg-emerald-400/90 text-black",
    info: "bg-slate-300/90 text-black",
  };
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-semibold ${map[level] || map.info}`}>
      {children || level}
    </span>
  );
}
