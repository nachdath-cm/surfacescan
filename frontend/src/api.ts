export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface Finding {
  category: string;
  category_label: string;
  severity: Severity;
  title: string;
  description: string;
  location: string;
  recommendation: string;
  reference: string;
}

export interface CategoryScore {
  category: string;
  category_label: string;
  score: number;
  findings_count: number;
  worst_severity: Severity | null;
}

export interface Scan {
  id: string;
  domain: string;
  mode: "passive" | "full";
  status: "queued" | "running" | "done" | "failed";
  progress: number;
  step: string;
  score: number | null;
  grade: string | null;
  risk_level: string | null;
  category_scores: CategoryScore[] | null;
  findings: Finding[] | null;
  assets: {
    hosts?: { name: string; ips: string[]; cname: string | null }[];
    open_ports?: { ip: string; port: number; service: string; banner: string }[];
    cms?: { name: string | null; version: string | null };
    email?: { spf: string | null; dmarc: string | null; dkim_selectors: string[] };
  } | null;
  errors: string[] | null;
  error: string | null;
  created_at: string;
  pdf_url: string | null;
}

export interface DomainInfo {
  domain: string;
  verified: boolean;
  txt_name: string;
  txt_value: string;
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail = `Erreur ${res.status}`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* corps non JSON */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  registerDomain: (domain: string) =>
    call<DomainInfo>("/api/domains", { method: "POST", body: JSON.stringify({ domain }) }),
  verifyDomain: (domain: string) =>
    call<DomainInfo>(`/api/domains/${encodeURIComponent(domain)}/verify`, { method: "POST" }),
  createScan: (domain: string) =>
    call<Scan>("/api/scans", { method: "POST", body: JSON.stringify({ domain }) }),
  getScan: (id: string) => call<Scan>(`/api/scans/${id}`),
  listScans: (domain: string) => call<Scan[]>(`/api/scans?domain=${encodeURIComponent(domain)}`),
};
