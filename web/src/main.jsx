import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';

const when = (t) => (t ? new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '—');
const KIND = { created: '＋', modified: '✎', deleted: '✕', renamed: '→', baseline: '◎' };

function App() {
  const [s, setS] = useState(null);
  const [error, setError] = useState('');
  const [open, setOpen] = useState(null);
  const [kind, setKind] = useState('all');
  const load = () => fetch('/api/status').then((r) => r.json()).then((d) => { setS(d); setError(''); }).catch(() => setError('The dashboard needs the local server: python -m fileshield serve'));
  useEffect(() => { load(); const t = setInterval(load, 3000); return () => clearInterval(t); }, []);
  const ack = (id) => fetch(`/api/alerts/${id}/ack`, { method: 'POST', headers: { 'X-FileShield': '1' } }).then(load);
  if (error) return <main className="wrap"><h1>🗂️ FileShield</h1><p className="err">{error}</p></main>;
  if (!s) return <main className="wrap"><p>Loading…</p></main>;
  const openAlerts = s.alerts.filter((a) => !a.acknowledged);
  const events = s.events.filter((e) => kind === 'all' || e.kind === kind);
  return (
    <main className="wrap">
      <header><h1>🗂️ FileShield</h1><p className="muted">Watching <code>{s.folder}</code> · baseline {when(s.baselined)} · last check {when(s.lastCheck)}</p></header>
      <div className={`banner ${openAlerts.length ? 'bad' : 'good'}`}>
        {openAlerts.length ? <><b>{openAlerts.length} alert{openAlerts.length > 1 ? 's' : ''} need you.</b> {s.whatToDo}</> : <b>All quiet. No unacknowledged alerts.</b>}
      </div>
      <div className="tiles">
        <div><b>{s.files}</b><span>files now</span></div><div><b>{s.baselineFiles}</b><span>in the baseline</span></div>
        <div><b>{openAlerts.length}</b><span>open alerts</span></div><div><b>{s.events.length}</b><span>recent events</span></div>
      </div>
      <div className="cols">
        <section className="card">
          <h2>Alerts</h2>
          {s.alerts.length === 0 && <p className="muted">None yet.</p>}
          <ul className="alerts">
            {s.alerts.map((a) => (
              <li key={a.id} className={a.acknowledged ? 'done' : a.severity}>
                <button className="row" onClick={() => setOpen(open === a.id ? null : a.id)} aria-expanded={open === a.id}>
                  <span className={`sev ${a.severity}`}>{a.severity}</span><strong>{a.title}</strong><span className="muted">{when(a.at)}</span>
                </button>
                {open === a.id && <div className="detail"><p>{a.detail}</p><p className="muted">{a.rule} · files:</p><ul className="paths">{a.paths.map((p) => <li key={p}><code>{p}</code></li>)}</ul>
                  {!a.acknowledged ? <button onClick={() => ack(a.id)}>Acknowledge</button> : <p className="muted">Acknowledged {when(a.acknowledged)}</p>}</div>}
              </li>
            ))}
          </ul>
        </section>
        <section className="card">
          <div className="bar"><h2>Event history</h2>
            <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Kind">{['all', 'created', 'modified', 'renamed', 'deleted'].map((k) => <option key={k}>{k}</option>)}</select></div>
          <ol className="events">
            {events.map((e) => (
              <li key={e.id} className={e.kind}><span className="k" title={e.kind}>{KIND[e.kind] || '•'}</span>
                <span className="p"><code>{e.path}</code>{e.old_path && <span className="muted"> from {e.old_path}</span>}{e.entropy >= 7.5 && <span className="tag">random-looking</span>}</span>
                <span className="muted t">{new Date(e.at).toLocaleTimeString()}</span></li>
            ))}
          </ol>
        </section>
      </div>
    </main>
  );
}
createRoot(document.getElementById('root')).render(<App />);
