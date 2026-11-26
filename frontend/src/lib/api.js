// frontend/src/lib/api.js
// Base URL: Vite proxy ব্যবহার করলে "/api" থাকলেই যথেষ্ট
const API_BASE = (import.meta.env.VITE_API_BASE ?? "/api") || "/api";

/* ---------------- Token helpers ---------------- */
function readTokenFlexible() {
  const keys = ["token", "access_token", "accessToken", "jwt"];
  for (const k of keys) {
    const v = localStorage.getItem(k);
    if (v) return v;
  }
  const m = document.cookie.match(/(?:^|;\s*)access_token=([^;]+)/);
  if (m) return decodeURIComponent(m[1]);
  return null;
}

function authHeader() {
  const t = readTokenFlexible();
  return t ? { Authorization: `Bearer ${t}` } : {};
}

/* ---------------- Auth ---------------- */
export async function registerFlexible({ username, email, password }) {
  const res = await fetch(`${API_BASE}/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ username, email, password }),
  });
  if (!res.ok) throw new Error(`register failed: ${res.status} ${await res.text()}`);
  return res.json();
}

export async function loginFlexible({ username, email, password }) {
  // try JSON first
  let res = await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ username, email, password }),
  });
  // fallback: form-encoded
  if (!res.ok) {
    res = await fetch(`${API_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      credentials: "include",
      body: new URLSearchParams({ username, password }),
    });
  }
  if (!res.ok) throw new Error(`login failed: ${res.status} ${await res.text()}`);

  const data = await res.json();
  const candidates = [
    data?.access_token,
    data?.token,
    data?.jwt,
    data?.accessToken,
    data?.token?.accessToken,
  ].filter(Boolean);
  const tok = candidates[0];
  if (tok) localStorage.setItem("token", tok);
  return data;
}

export async function me() {
  const res = await fetch(`${API_BASE}/auth/me`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`me failed: ${res.status}`);
  return res.json();
}
export async function getProfile() { return me(); }

/* ---------------- Scans ---------------- */
export async function listScans() {
  const res = await fetch(`${API_BASE}/scans`, {
    headers: { "Content-Type": "application/json", ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`listScans failed: ${res.status}`);
  return res.json();
}

export async function getScan(id) {
  const res = await fetch(`${API_BASE}/scans/${id}`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`getScan failed: ${res.status}`);
  return res.json();
}
export async function getScanDetails(id) { return getScan(id); }

// categories / options / load_confirmed / confirm_host: Test Configuration runs (leave out = classic scan)
export async function startScan({ target_url, mode = "normal", categories, options, load_confirmed, confirm_host }) {
  const res = await fetch(`${API_BASE}/scans/start`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeader() },
    credentials: "include",
    body: JSON.stringify({ target_url, mode, categories, options, load_confirmed, confirm_host }),
  });
  if (!res.ok) {
    let msg = await res.text();
    try { msg = JSON.parse(msg).detail || msg; } catch {}
    throw new Error(typeof msg === "string" ? msg : `startScan failed: ${res.status}`);
  }
  return res.json(); // { scan_id, categories, load_plan }
}

/** The 4 testing categories, load-test defaults and the server's hard limits. */
export async function getCatalog() {
  const res = await fetch(`${API_BASE}/scans/catalog`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`catalog failed: ${res.status}`);
  return res.json();
}

export async function cancelScan(id) {
  const res = await fetch(`${API_BASE}/scans/${id}/cancel`, {
    method: "POST",
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`cancelScan failed: ${res.status}`);
  return res.json();
}

export async function getProgressDetailed(id) {
  const res = await fetch(`${API_BASE}/scans/${id}/progress`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`progress failed: ${res.status}`);
  return res.json(); // {progress, tested, total, eta_seconds, status}
}
export async function getProgress(id) { return getProgressDetailed(id); }
export async function scanProgress(id) { return getProgressDetailed(id); }

export async function getFindings(id) {
  const res = await fetch(`${API_BASE}/scans/${id}/findings`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`getFindings failed: ${res.status}`);
  const data = await res.json();
  return Array.isArray(data) ? data : (data.findings || []);
}

export async function getSummary(id) {
  const res = await fetch(`${API_BASE}/scans/${id}/summary`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`getSummary failed: ${res.status}`);
  return res.json(); // {scan_id, counts, score, severity}
}

/* ---------------- Live WS ---------------- */
export function openScanWS(scanId) {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  return new WebSocket(`${proto}://${location.host}${API_BASE}/scans/ws/${scanId}`);
}

/* ---------------- Reports ---------------- */
export async function downloadReport(id) {
  const res = await fetch(`${API_BASE}/reports/${id}/pdf`, {
    headers: { ...authHeader() },
    credentials: "include",
  });
  if (!res.ok) throw new Error(`downloadReport failed: ${res.status}`);
  return res.blob();
}
