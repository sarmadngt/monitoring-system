/* Shared presentational pieces. No data fetching lives here. */
import React from 'react';

export function Card({ title, description, actions, children, bodyClass = '', plainHead = false }) {
  return (
    <section className="card">
      {(title || actions) && (
        <header className={`card-head${plainHead ? ' plain' : ''}`}>
          <div className="card-title-group">
            {title && <h2>{title}</h2>}
            {description && <p className="card-desc">{description}</p>}
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children != null && <div className={`card-body ${bodyClass}`}>{children}</div>}
    </section>
  );
}

export function Button({ variant = '', size = '', busy = false, children, ...rest }) {
  return (
    <button className={`btn ${variant} ${size}`.trim()} {...rest}>
      {busy && <span className="spinner" aria-hidden="true" />}
      {children}
    </button>
  );
}

export function Field({ label, hint, children }) {
  return (
    <label className="field">
      {label && <span className="label">{label}</span>}
      {children}
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

/* Status tone for an SNMP outcome. These map to the reserved status colors,
 * never to a series color — a state and an identity must not share a hue. */
export const SNMP_TONE = {
  'OK': 'good',
  'REJECTED': 'warning',
  'NO AGENT': 'serious',
  'NO ANSWER': 'critical',
  'SKIPPED': 'neutral',
};

/* The one-line meaning of each state, so the UI never makes the user go and
 * look it up. Wording matches the CLI report deliberately. */
export const SNMP_MEANING = {
  'OK': 'Answered and authenticated — ready to poll.',
  'REJECTED': 'An agent is running, but these credentials are wrong for it.',
  'NO AGENT': 'Nothing listening on UDP/161, and the path is clean — fix on the device.',
  'NO ANSWER': 'Nothing came back at all — filtered, allowlisted, or an agent ignoring us.',
  'SKIPPED': 'Not probed.',
};

export function Badge({ tone = 'neutral', children, title }) {
  return (
    <span className={`badge ${tone}`} title={title}>
      <span className="dot" aria-hidden="true" />
      {children}
    </span>
  );
}

export function StatusBadge({ state }) {
  return (
    <Badge tone={SNMP_TONE[state] ?? 'neutral'} title={SNMP_MEANING[state]}>
      {state}
    </Badge>
  );
}

export function Tile({ label, value, note, tone = '' }) {
  return (
    <div className={`tile ${tone ? `is-${tone}` : ''}`}>
      <span className="tile-label">{label}</span>
      <span className="tile-value">{value}</span>
      {note && <span className="tile-note">{note}</span>}
    </div>
  );
}

export function Empty({ title, note, action }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      {note && <p className="empty-note">{note}</p>}
      {action}
    </div>
  );
}

export function Banner({ tone = 'info', children }) {
  return <div className={`banner ${tone}`}>{children}</div>;
}

export function JobProgress({ job }) {
  if (!job) return null;
  const pct = Math.round((job.progress ?? 0) * 100);
  const tone = job.status === 'error' ? 'error' : 'info';
  if (job.status === 'error') {
    return <Banner tone="error"><div><strong>{job.label} failed.</strong> {job.error}</div></Banner>;
  }
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="row between">
        <span className="row" style={{ gap: 8 }}>
          {job.status === 'running' && <span className="spinner" />}
          <span className="secondary">{job.message}</span>
        </span>
        <span className="muted mono">{pct}%</span>
      </div>
      <div className="progress">
        <div className="progress-bar" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

/* Minimal TOML-ish highlighter for the generated Telegraf config. Comments and
 * quoted strings only — enough to make the structure scannable without
 * pulling in a syntax-highlighting dependency for one page. */
export function ConfigBlock({ text }) {
  const lines = text.split('\n');
  return (
    <pre className="pre">
      {lines.map((line, i) => {
        const key = `${i}`;
        if (line.trimStart().startsWith('#')) {
          return <div key={key} className="cmt">{line || ' '}</div>;
        }
        const match = line.match(/^(\s*)([\w.\[\]"-]+)(\s*=\s*)(.*)$/);
        if (match) {
          const [, indent, name, eq, value] = match;
          return (
            <div key={key}>
              {indent}<span className="key">{name}</span>{eq}
              <span className="str">{value}</span>
            </div>
          );
        }
        return <div key={key}>{line || ' '}</div>;
      })}
    </pre>
  );
}

export const SERIES = [
  'var(--series-1)', 'var(--series-2)', 'var(--series-3)', 'var(--series-4)',
  'var(--series-5)', 'var(--series-6)', 'var(--series-7)', 'var(--series-8)',
];
