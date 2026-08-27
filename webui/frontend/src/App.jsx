import React, { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { Badge, Button } from './components/ui';
import Discover from './pages/Discover';
import OidsMib from './pages/OidsMib';
import TelegrafConfig from './pages/TelegrafConfig';
import Deploy from './pages/Deploy';
import Query from './pages/Query';

/* Four steps, in order, numbered on purpose: each depends on the one before
 * it, and a reader should be able to tell where they are in the pipeline
 * without being told.
 *
 *   1. Discover      — probe reachability (ICMP + SNMPv3) and auto-fetch
 *                        OIDs from anything that authenticates.
 *   2. MIB mapping    — resolve already-walked devices against the MIB
 *                        catalog, see what matched and what didn't.
 *   3. Telegraf config — generate config for one, several, or all mapped
 *                        devices.
 *   4. Deploy          — the one deliberate, explicit step that touches the
 *                        live Telegraf service.
 *
 * Query sits alongside as a fifth, independent page — raw PromQL against
 * VictoriaMetrics, whatever is needed, not tied to being "next" in any
 * sequence.
 */
const PAGES = [
  { id: 'discover', label: 'Discover', title: 'Discover',
    blurb: 'Enter IPs or subnets. Probes reachability — ICMP, then SNMPv3 — and automatically fetches OIDs from every device that authenticates.' },
  { id: 'oidsmib', label: 'MIB mapping', title: 'MIB mapping',
    blurb: 'Map already-walked devices against the MIB catalog. See which devices matched and which didn’t.' },
  { id: 'telegraf', label: 'Telegraf config', title: 'Telegraf configuration',
    blurb: 'Generate config for one, several, or all MIB-mapped devices, grouped by resolved capability signature.' },
  { id: 'deploy', label: 'Deploy', title: 'Deploy',
    blurb: 'Push generated config to the live Telegraf service and confirm metrics land in VictoriaMetrics.' },
  { id: 'query', label: 'Query', title: 'Query',
    blurb: 'Raw PromQL against VictoriaMetrics — type any expression to see it charted and tabulated.' },
];

const BODY = {
  discover: Discover, oidsmib: OidsMib, telegraf: TelegrafConfig, deploy: Deploy, query: Query,
};

function useTheme() {
  const [theme, setTheme] = useState(() => localStorage.getItem('ngt-theme') || 'system');
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', theme);
    localStorage.setItem('ngt-theme', theme);
  }, [theme]);
  return [theme, setTheme];
}

export default function App() {
  const [page, setPage] = useState(() => window.location.hash.slice(1) || 'discover');
  const [status, setStatus] = useState(null);
  const [theme, setTheme] = useTheme();

  useEffect(() => {
    const onHash = () => setPage(window.location.hash.slice(1) || 'discover');
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const refreshStatus = useCallback(() => {
    api.status().then(setStatus).catch(() => setStatus(null));
  }, []);
  useEffect(() => { refreshStatus(); }, [refreshStatus]);

  const go = (id) => { window.location.hash = id; setPage(id); };
  const current = PAGES.find((p) => p.id === page) ?? PAGES[0];
  const Body = BODY[current.id];

  const nextTheme = { system: 'light', light: 'dark', dark: 'system' };
  const themeLabel = { system: 'Auto', light: 'Light', dark: 'Dark' };

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-name">NGT Monitoring</span>
          <span className="brand-sub">SNMP pipeline</span>
        </div>

        <nav className="nav" aria-label="Sections">
          {PAGES.map((p, i) => (
            <button
              key={p.id}
              className="nav-item"
              aria-current={p.id === current.id ? 'page' : undefined}
              onClick={() => go(p.id)}
            >
              <span className="nav-index">{i + 1}</span>
              {p.label}
            </button>
          ))}
        </nav>

        <div className="sidebar-foot">
          {status && (
            <>
              <div className="hint" title={status.credentials || status.credentials_error || ''}>
                {status.credentials
                  ? <Badge tone="good">SNMPv3 ready</Badge>
                  : <Badge tone="critical">No credentials</Badge>}
              </div>
              <div className="hint">
                {status.victoriametrics
                  ? <Badge tone="good">VictoriaMetrics up</Badge>
                  : <Badge tone="critical">VictoriaMetrics down</Badge>}
              </div>
            </>
          )}
          <Button variant="ghost" size="sm" onClick={() => setTheme(nextTheme[theme])}>
            Theme: {themeLabel[theme]}
          </Button>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1>{current.title}</h1>
            <p className="topbar-sub">{current.blurb}</p>
          </div>
        </header>
        <div className="content">
          <Body status={status} onStatusChange={refreshStatus} goTo={go} />
        </div>
      </main>
    </div>
  );
}
