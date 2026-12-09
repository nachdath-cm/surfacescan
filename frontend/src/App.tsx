import { useEffect, useMemo, useState } from "react";
import { api, loadHistory, saveToHistory, type DomainInfo, type Finding, type HistoryEntry, type Scan, type Severity } from "./api";

const SEV_LABEL: Record<Severity, string> = {
  CRITICAL: "Critique",
  HIGH: "Élevée",
  MEDIUM: "Moyenne",
  LOW: "Faible",
  INFO: "Info",
};
const SEV_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

function gradeClass(grade: string | null) {
  if (!grade) return "";
  return { A: "g-a", B: "g-b", C: "g-c", D: "g-d", E: "g-e", F: "g-f" }[grade] ?? "";
}

export default function App() {
  const [input, setInput] = useState("");
  const [domain, setDomain] = useState<DomainInfo | null>(null);
  const [scan, setScan] = useState<Scan | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(loadHistory);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Suivi du scan en cours
  useEffect(() => {
    if (!scan || scan.status === "done" || scan.status === "failed") return;
    const t = setInterval(async () => {
      try {
        setScan(await api.getScan(scan.id));
      } catch (e) {
        setError((e as Error).message);
      }
    }, 2000);
    return () => clearInterval(t);
  }, [scan]);

  useEffect(() => {
    if (scan) setHistory(saveToHistory(scan));
  }, [scan?.id, scan?.status, scan?.grade]);

  // Lien partageable : /?scan=<id>
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("scan");
    if (id) api.getScan(id).then(setScan).catch((e) => setError((e as Error).message));
  }, []);
  useEffect(() => {
    if (scan) window.history.replaceState(null, "", `?scan=${scan.id}`);
  }, [scan?.id]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setScan(null);
    setBusy(true);
    try {
      const d = await api.registerDomain(input);
      setDomain(d);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function verify() {
    if (!domain) return;
    setError(null);
    setBusy(true);
    try {
      setDomain(await api.verifyDomain(domain.domain));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function launch() {
    if (!domain) return;
    setError(null);
    try {
      setScan(await api.createScan(domain.domain));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="page">
      <header>
        <h1>SurfaceScan</h1>
        <p className="tagline">Ce que les pirates voient de votre entreprise sur Internet, en quelques minutes.</p>
      </header>

      <form className="search" onSubmit={submit}>
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="votre-entreprise.bj"
          aria-label="Nom de domaine"
          autoFocus
        />
        <button disabled={busy || !input.trim()}>Analyser</button>
      </form>

      {error && <div className="alert">{error}</div>}

      {domain && !scan && (
        <section className="card">
          <h2>{domain.domain}</h2>
          {domain.verified ? (
            <p className="ok">Domaine vérifié : le scan complet (ports inclus) est disponible.</p>
          ) : (
            <div className="verify">
              <p>
                Sans vérification, seul un <b>scan passif</b> est possible (sous-domaines, e-mail, site web,
                certificat). Pour inclure le scan des ports, prouvez que le domaine vous appartient en ajoutant
                cet enregistrement DNS :
              </p>
              <table className="dns">
                <tbody>
                  <tr><th>Type</th><td>TXT</td></tr>
                  <tr><th>Nom</th><td><code>{domain.txt_name}</code> (ou « @ »)</td></tr>
                  <tr><th>Valeur</th><td><code>{domain.txt_value}</code></td></tr>
                </tbody>
              </table>
              <button className="secondary" onClick={verify} disabled={busy}>J'ai ajouté l'enregistrement</button>
            </div>
          )}
          <button onClick={launch}>
            Lancer le scan {domain.verified ? "complet" : "passif"}
          </button>
        </section>
      )}

      {scan && (scan.status === "queued" || scan.status === "running") && (
        <section className="card">
          <h2>Analyse de {scan.domain}…</h2>
          <div className="progress"><div style={{ width: `${scan.progress}%` }} /></div>
          <p className="muted">{scan.step}</p>
        </section>
      )}

      {scan?.status === "failed" && <div className="alert">Le scan a échoué : {scan.error}</div>}
      {scan?.status === "done" && <Results scan={scan} />}

      {history.length > 0 && (
        <section className="card">
          <h3>Vos derniers scans (sur cet appareil)</h3>
          <ul className="history">
            {history.map((s) => (
              <li key={s.id}>
                <button className="link" onClick={() => api.getScan(s.id).then(setScan).catch((e) => setError((e as Error).message))}>
                  {s.domain}
                </button>
                <span className={`grade-sm ${gradeClass(s.grade)}`}>{s.grade ?? "–"}</span>
                <span className="muted">
                  {new Date(s.created_at).toLocaleString("fr-FR")} · {s.mode === "full" ? "complet" : "passif"}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function Results({ scan }: { scan: Scan }) {
  const [filter, setFilter] = useState<Severity | "ALL">("ALL");
  const findings = scan.findings ?? [];
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const f of findings) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  }, [findings]);
  const shown = filter === "ALL" ? findings : findings.filter((f) => f.severity === filter);
  const ports = scan.assets?.open_ports ?? [];
  const hosts = scan.assets?.hosts ?? [];

  return (
    <>
      <section className="card summary">
        <div className={`grade ${gradeClass(scan.grade)}`}>{scan.grade}</div>
        <div>
          <h2>{scan.domain}</h2>
          <p className="score">
            {scan.score?.toFixed(0)}/100 · risque <b>{scan.risk_level}</b>
          </p>
          <p className="muted">
            Scan {scan.mode === "full" ? "complet" : "passif (ports non testés)"} · {hosts.length} hôte(s) ·{" "}
            {ports.length} port(s) ouvert(s)
          </p>
          {scan.pdf_url && (
            <a className="button" href={scan.pdf_url}>Télécharger le rapport PDF</a>
          )}
        </div>
      </section>

      <section className="card">
        <h3>Score par domaine</h3>
        {scan.category_scores?.map((c) => (
          <div key={c.category} className="bar-row">
            <span>{c.category_label}</span>
            <div className="bar"><div className={c.score < 40 ? "bad" : c.score < 70 ? "warn" : "good"} style={{ width: `${c.score}%` }} /></div>
            <span className="num">{c.score.toFixed(0)}</span>
          </div>
        ))}
      </section>

      <section className="card">
        <h3>Constats</h3>
        <div className="chips">
          <button className={filter === "ALL" ? "chip on" : "chip"} onClick={() => setFilter("ALL")}>
            Tous ({findings.length})
          </button>
          {SEV_ORDER.filter((s) => counts[s]).map((s) => (
            <button key={s} className={`chip sev-${s} ${filter === s ? "on" : ""}`} onClick={() => setFilter(s)}>
              {SEV_LABEL[s]} ({counts[s]})
            </button>
          ))}
        </div>
        {shown.map((f, i) => <FindingItem key={i} f={f} />)}
      </section>

      {scan.errors && scan.errors.length > 0 && (
        <section className="card">
          <h3>Étapes incomplètes</h3>
          <ul>{scan.errors.map((e, i) => <li key={i} className="muted">{e}</li>)}</ul>
        </section>
      )}
    </>
  );
}

function FindingItem({ f }: { f: Finding }) {
  const [open, setOpen] = useState(f.severity === "CRITICAL" || f.severity === "HIGH");
  return (
    <div className={`finding sev-${f.severity}`}>
      <button className="finding-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className={`badge sev-${f.severity}`}>{SEV_LABEL[f.severity]}</span>
        <span>{f.title}</span>
        <span className="muted cat">{f.category_label}</span>
      </button>
      {open && (
        <div className="finding-body">
          {f.location && <p className="muted"><code>{f.location}</code></p>}
          <p>{f.description}</p>
          {f.recommendation && <p><b>À faire :</b> {f.recommendation}</p>}
          {f.reference && <p className="muted">Référence : {f.reference}</p>}
        </div>
      )}
    </div>
  );
}
