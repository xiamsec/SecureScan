export default function SeverityBadge({ severity }) {
  let color = "bg-gray-200 text-gray-700";
  if (severity === "normal") color = "bg-green-100 text-green-700";
  if (severity === "medium") color = "bg-yellow-100 text-yellow-700";
  if (severity === "critical") color = "bg-red-100 text-red-700";

  return (
    <span className={`px-3 py-1 rounded-full text-sm font-semibold ${color}`}>
      {severity}
    </span>
  );
}
