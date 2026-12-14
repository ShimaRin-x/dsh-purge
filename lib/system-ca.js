import tls from "node:tls";

let cachedResult = null;

export function ensureSystemCA() {
  if (cachedResult) return cachedResult;
  if (typeof tls.getCACertificates !== "function" || typeof tls.setDefaultCACertificates !== "function") {
    cachedResult = { ok: false, reason: "unsupported-node" };
    return cachedResult;
  }
  try {
    const defaults = tls.getCACertificates("default") ?? tls.rootCertificates ?? [];
    const system = tls.getCACertificates("system") ?? [];
    const merged = [...new Set([...defaults, ...system])];
    tls.setDefaultCACertificates(merged);
    cachedResult = {
      ok: true,
      defaults: defaults.length,
      system: system.length,
      merged: merged.length,
    };
  } catch (error) {
    cachedResult = { ok: false, reason: error?.message || String(error) };
  }
  return cachedResult;
}

ensureSystemCA();
