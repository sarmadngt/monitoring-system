import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api, followJob } from '../api';
import {
  Badge, Banner, Button, Card, ConfigBlock, Empty, JobProgress,
} from '../components/ui';

/* Step 3 — Telegraf config.
 *
 * Select one, several, or all MIB-mapped devices and generate config for
 * exactly that selection. Devices are grouped by resolved MIB capability
 * signature (same vendor family + identical resolved object set) — two
 * identical devices share one [[inputs.snmp]] block. Writes straight to
 * telegraf/telegraf.d/, pruning any stale file for a device no longer in
 * the selection, so re-generating a smaller set doesn't leave a device
 * polled by a file nothing selected anymore.
 */

export default function TelegrafConfig({ onStatusChange }) {
  const [devices, setDevices] = useState([]);
  const [configs, setConfigs] = useState([]);
  const [selected, setSelected] = useState(() => new Set());
  const [active, setActive] = useState(0);
  const [job, setJob] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const load = useCallback(async () => {
    const [inv, t] = await Promise.all([api.inventory(), api.telegraf()]);
    setDevices(inv.devices || []);
    setConfigs(t.configs || []);
  }, []);
  useEffect(() => { load().catch((e) => setError(e.message)); }, [load]);

  const resolved = useMemo(() => devices.filter((d) => d.resolved), [devices]);

  const toggle = (ip) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) next.delete(ip); else next.add(ip);
      return next;
    });
  };
  const selectAll = () => setSelected(new Set(resolved.map((d) => d.ip)));
  const selectNone = () => setSelected(new Set());

  const generate = async () => {
    setError(''); setResult(null); setBusy(true);
    try {
      const ips = [...selected]; // empty = every resolved device
      const started = await api.generateSelected(ips);
      const done = await followJob(started.id, setJob, 900);
      if (done.status === 'error') throw new Error(done.error);
      setResult(done.result);
      if (!done.result?.generator?.ok) setError('The generator refused to write. See its output below.');
      await load();
      onStatusChange?.();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const current = configs[active];

  return (
    <>
      {error && <Banner tone="error">{error}</Banner>}
      {job && (busy || job.status === 'running') && <Card><JobProgress job={job} /></Card>}

      {resolved.length === 0 ? (
        <Card>
          <Empty
            title="No MIB-mapped devices yet"
            note="Go back to the OIDs & MIB step and map at least one device before generating config."
          />
        </Card>
      ) : (
        <Card
          title="Select devices to generate config for"
          description="Pick one, several, or none (none = every mapped device). Config is written straight to telegraf/telegraf.d/."
          bodyClass="tight"
          actions={
            <div className="row" style={{ gap: 8 }}>
              <Button size="sm" onClick={selectAll}>Select all</Button>
              <Button size="sm" onClick={selectNone}>Clear</Button>
            </div>
          }
        >
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th style={{ width: 32 }}></th>
                  <th>IP</th>
                  <th>Name</th>
                  <th>MIB family</th>
                </tr>
              </thead>
              <tbody>
                {resolved.map((d) => (
                  <tr key={d.ip}>
                    <td>
                      <input type="checkbox" checked={selected.has(d.ip)} onChange={() => toggle(d.ip)} />
                    </td>
                    <td className="mono">{d.ip}</td>
                    <td className="secondary">{d.name}</td>
                    <td className="mono secondary">{d.family_mib}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="row" style={{ marginTop: 16 }}>
            <Button variant="primary" busy={busy} disabled={busy} onClick={generate}>
              {selected.size === 0
                ? `Generate for all ${resolved.length} mapped device(s)`
                : `Generate for ${selected.size} selected device(s)`}
            </Button>
          </div>

          {result?.generator && (
            <div className="row" style={{ marginTop: 14 }}>
              <Badge tone={result.generator.ok ? 'good' : 'critical'}>
                {result.generator.ok ? 'generated' : `exit ${result.generator.exit_code}`}
              </Badge>
            </div>
          )}
          {(result?.generator?.stdout || result?.generator?.stderr) && (
            <pre className="pre" style={{ marginTop: 12, maxHeight: 260 }}>
              {(result.generator.stdout || '') + (result.generator.stderr || '')}
            </pre>
          )}
        </Card>
      )}

      <Card
        title="Generated files"
        description="These carry a “do not edit” header — the next generate run overwrites them."
        bodyClass="tight"
        actions={
          configs.length > 0 && (
            <div className="row">
              {configs.map((c, i) => (
                <button key={c.name} className="chip" aria-pressed={i === active} onClick={() => setActive(i)}>
                  {c.name.replace(/\.conf$/, '')}
                </button>
              ))}
            </div>
          )
        }
      >
        {configs.length === 0 ? (
          <Empty title="Nothing generated yet" note="Select devices above and press Generate." />
        ) : current ? (
          <div className="stack" style={{ gap: 14 }}>
            <div className="row between">
              <span className="row" style={{ gap: 10 }}>
                <span className="mono secondary">{current.name}</span>
                <span className="muted">{(current.bytes / 1024).toFixed(1)} KB</span>
              </span>
              {current.deployed === true && <Badge tone="good">matches /etc/telegraf</Badge>}
              {current.deployed === false && <Badge tone="warning">not deployed yet</Badge>}
              {current.deployed === null && <Badge tone="neutral">deploy state unreadable</Badge>}
            </div>
            <ConfigBlock text={current.content} />
          </div>
        ) : null}
      </Card>
    </>
  );
}
