import { useCallback, useEffect, useState } from "react";
import { api, type BlockRow, type Decision, type Ev, type FuzzReport, type Op, type Summary, type Traffic } from "./api";

const RULES: Record<string, string> = {
  unknown_route: "Ruta no documentada", method_not_allowed: "Método no documentado", invalid_request: "Fuera del contrato (esquema)",
  missing_token: "Sin token", invalid_token: "Token inválido", role_required: "Falta el rol", bola: "Objeto de otro usuario (BOLA)",
  undocumented_fields: "Campos no documentados quitados", bruteforce: "Fuerza bruta detectada", blocked_client: "Cliente bloqueado",
  rate_limit: "Demasiadas peticiones", body_too_large: "Cuerpo demasiado grande", upstream_error: "Error de la API oculto",
};
const DEC: Record<Decision, string> = { allow: "permitida", modify: "corregida", block: "bloqueada" };
const fmt = (n: number | undefined) => (n ?? 0).toLocaleString("es-CO");
const time = (iso: string) => new Date(iso).toLocaleString("es-CO", { dateStyle: "short", timeStyle: "medium" });

export default function App() {
  const [sum, setSum] = useState<Summary | null>(null);
  const [events, setEvents] = useState<Ev[]>([]);
  const [blocks, setBlocks] = useState<BlockRow[]>([]);
  const [ops, setOps] = useState<Op[]>([]);
  const [fuzz, setFuzz] = useState<FuzzReport | null>(null);
  const [filter, setFilter] = useState("block");
  const [token, setToken] = useState("");
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    try {
      const [s, b, o] = await Promise.all([api.summary(), api.blocks(), api.contract()]);
      setSum(s); setBlocks(b); setOps(o); setErr("");
      const ref = s.latest_runs["fuzz:sin gateway"];
      if (ref) setFuzz((await api.run(ref.id)).report);
    } catch (e) { setErr((e as Error).message); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);
  useEffect(() => { api.events(filter).then(setEvents).catch((e) => setErr((e as Error).message)); }, [filter, sum]);

  if (!sum) return <div className="page"><p className="muted">{err ? `No se pudo cargar: ${err}` : "Cargando…"}</p></div>;
  const tr = (label: string) => sum.latest_runs[`traffic:${label}`]?.report as Traffic | undefined;
  const fz = (label: string) => (sum.latest_runs[`fuzz:${label}`]?.summary as { findings?: number } | undefined)?.findings;
  const before = tr("sin gateway"), after = tr("con gateway");
  const rules = Object.entries(sum.by_rule).sort((a, b) => b[1] - a[1]);
  const maxRule = Math.max(1, ...rules.map(([, n]) => n));

  const rows: [string, number | undefined, number | undefined, string][] = [
    ["Ataques que tuvieron éxito", before?.attacks_succeeded, after?.attacks_succeeded, `de ${fmt(after?.attacks ?? before?.attacks)} intentos etiquetados`],
    ["Respuestas que dejaron salir password_hash", before?.sensitive_leaks, after?.sensitive_leaks, "fuga de datos"],
    ["Peticiones legítimas bloqueadas", before?.legit_blocked, after?.legit_blocked, `de ${fmt(after?.legit ?? before?.legit)} legítimas`],
    ["Hallazgos del fuzzer", fz("sin gateway"), fz("con gateway"), "pruebas generadas desde el contrato"],
  ];

  return (
    <div className="page">
      <header className="row between">
        <div>
          <h1>APIShield</h1>
          <p className="muted">Gateway de seguridad para la API de la tienda de <b>Acme Andina</b> · datos sintéticos del laboratorio</p>
        </div>
        <label className="login">Token de analista
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="para liberar bloqueos" autoComplete="off" />
        </label>
      </header>
      {err && <p className="err">{err}</p>}

      <section className="tiles">
        <div className="tile"><span>Peticiones vistas</span><b>{fmt(sum.requests)}</b><small>latencia media {sum.avg_latency_ms} ms</small></div>
        <div className="tile"><span>Bloqueadas</span><b>{fmt(sum.by_decision.block)}</b><small>no llegaron a la API</small></div>
        <div className="tile"><span>Respuestas corregidas</span><b>{fmt(sum.by_decision.modify)}</b><small>se quitaron datos que no debían salir</small></div>
        <div className="tile"><span>Clientes bloqueados ahora</span><b>{fmt(sum.active_blocks)}</b><small>por fuerza bruta</small></div>
      </section>

      <section className="two">
        <div className="card">
          <h2>Antes y después del gateway</h2>
          {before || after ? (
            <table className="cmp">
              <thead><tr><th>Mismo tráfico y mismas pruebas</th><th className="num">Sin gateway</th><th className="num">Con gateway</th></tr></thead>
              <tbody>{rows.map(([k, b, a, note]) => (
                <tr key={k}><td>{k}<div className="muted small">{note}</div></td>
                  <td className="num"><b>{b ?? "–"}</b></td><td className="num"><b className={a === 0 ? "good" : ""}>{a ?? "–"}</b></td></tr>
              ))}</tbody>
            </table>
          ) : <p className="muted">Aún no se ha corrido el laboratorio: <code>docker compose run --rm lab</code></p>}
        </div>
        <div className="card">
          <h2>Bloqueos y correcciones por regla</h2>
          {rules.length === 0 ? <p className="muted">Sin bloqueos todavía.</p> : (
            <div className="bars">{rules.map(([r, n]) => (
              <div className="bar" key={r} title={r}><span>{RULES[r] ?? r}</span>
                <div className="track"><div className="fill" style={{ width: `${(n / maxRule) * 100}%` }} /></div>
                <span className="num">{fmt(n)}</span></div>
            ))}</div>
          )}
        </div>
      </section>

      <section className="two">
        <div className="card">
          <h2>Lo que encontró el fuzzer en la API sin protección</h2>
          {!fuzz ? <p className="muted">Sin reporte todavía.</p> : (
            <div className="tbl-scroll"><table>
              <thead><tr><th>OWASP</th><th>Operación</th><th>Hallazgo</th></tr></thead>
              <tbody>{fuzz.findings.map((f, i) => (
                <tr key={i}><td className="nowrap">{f.owasp}<div className="muted small">{f.severity}</div></td>
                  <td className="nowrap"><code>{f.method} {f.path}</code></td><td>{f.title}<div className="muted small">{f.detail}</div></td></tr>
              ))}</tbody>
            </table></div>
          )}
          {fuzz && <p className="muted small">{fuzz.summary.checks} pruebas en {fuzz.requests} peticiones, generadas desde el contrato OpenAPI.</p>}
        </div>
        <div className="card">
          <h2>Clientes bloqueados</h2>
          {blocks.length === 0 ? <p className="muted">Nadie bloqueado.</p> : (
            <table>
              <thead><tr><th>Cliente</th><th>Motivo</th><th>Estado</th></tr></thead>
              <tbody>{blocks.map((b) => (
                <tr key={b.id}><td className="nowrap"><code>{b.client}</code></td>
                  <td>{b.reason}<div className="muted small">desde {time(b.created_at)}</div></td>
                  <td>{b.active ? (
                    <button className="ghost" disabled={!token} title={token ? "" : "Escribe tu token de analista"} onClick={async () => {
                      const reason = window.prompt(`¿Por qué liberar ${b.client}?`);
                      if (!reason) return;
                      try { await api.release(b.id, reason, token); load(); } catch (e) { setErr((e as Error).message); }
                    }}>Liberar</button>
                  ) : <span className="muted small">{b.released_by ? `liberado por ${b.released_by}: ${b.release_reason}` : "venció"}</span>}</td></tr>
              ))}</tbody>
            </table>
          )}
        </div>
      </section>

      <section className="card">
        <h2>Contrato OpenAPI que hace cumplir</h2>
        <div className="tbl-scroll"><table>
          <thead><tr><th>Operación</th><th>Protecciones</th><th className="num">Permitidas</th><th className="num">Corregidas</th><th className="num">Bloqueadas</th></tr></thead>
          <tbody>{ops.map((o) => (
            <tr key={o.method + o.path}><td className="nowrap"><code>{o.method} {o.path}</code></td>
              <td><div className="chips">
                {o.secured ? <span className="chip">token</span> : <span className="chip">pública</span>}
                {o.role && <span className="chip">rol {o.role}</span>}
                {o.owner_field && <span className="chip">dueño: {o.owner_field}</span>}
                {o.login && <span className="chip">contra fuerza bruta</span>}
                {o.validates_body && <span className="chip">cuerpo validado</span>}
                {o.documented_response && <span className="chip">respuesta filtrada</span>}
              </div></td>
              <td className="num">{fmt(o.allowed)}</td><td className="num">{fmt(o.modified)}</td><td className="num">{fmt(o.blocked)}</td></tr>
          ))}</tbody>
        </table></div>
      </section>

      <section className="card">
        <div className="row between">
          <h2>Decisiones recientes del gateway</h2>
          <label className="login">Ver
            <select value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="block">bloqueadas</option><option value="modify">corregidas</option>
              <option value="allow">permitidas</option><option value="">todas</option>
            </select></label>
        </div>
        <div className="tbl-scroll"><table>
          <thead><tr><th>Hora</th><th>Cliente</th><th>Petición</th><th className="num">Código</th><th>Decisión</th><th>Motivo</th></tr></thead>
          <tbody>{events.map((e) => (
            <tr key={e.id}><td className="nowrap">{time(e.ts)}</td><td className="nowrap"><code>{e.client}</code>{e.subject && <span className="tag">usuario {e.subject}</span>}</td>
              <td><code>{e.method} {e.path}</code></td><td className="num">{e.status}</td>
              <td><span className={`dec dec-${e.decision}`}>{DEC[e.decision]}</span></td>
              <td>{RULES[e.rule] ?? (e.rule === "ok" ? "" : e.rule)}{e.reason && <div className="muted small">{e.reason}</div>}</td></tr>
          ))}</tbody>
        </table></div>
      </section>
    </div>
  );
}
