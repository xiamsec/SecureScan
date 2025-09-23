// frontend/src/components/Progress.jsx
export default function Progress({ value = 0, eta = 0 }) {
  return (
    <div className="w-full">
      <div className="h-2 w-full bg-gray-700/40 rounded overflow-hidden">
        <div
          className="h-full bg-gradient-to-r from-green-400 to-green-600 animate-[pulse_1.4s_ease-in-out_infinite]"
          style={{ width: `${Math.min(100, Math.max(0, value))}%` }}
        />
      </div>
      <div className="mt-1 text-xs text-gray-300">
        {value}% • ETA: {formatETA(eta)}
      </div>
    </div>
  );
}
function formatETA(sec) {
  sec = Number(sec || 0);
  if (sec <= 0) return "0s";
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}
