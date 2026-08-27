import React, { useCallback, useEffect, useState } from 'react';
import { api, followJob } from '../api';
import {
  Badge, Banner, Button, Card, Empty, Field, JobProgress, StatusBadge, Tile,
} from '../components/ui';

/* Step 1 — Discover.
 *
 * Enter IPs and/or subnets. Pressing Probe checks reachability — ICMP, then
 * SNMPv3, then a UDP/161 tiebreak on whatever stayed silent — and any device
 * that authenticates is walked immediately after, automatically: no separate
 * "fetch OIDs" click. MIB mapping stays a distinct, manual step (page 2) —
 * matching what was walked against the MIB catalog has a different lifetime
 * (it changes when a MIB is added, not when the device is re-probed), so it
 * is not folded in here. Manual IPs are added to the registry and probed
 * directly; subnets are swept first to find which addresses are even worth
 * probing.
 */

function parseList(text) {
  return text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
}

const LEGEND = [
  ['OK', 'good'], ['REJECTED', 'warning'], ['NO AGENT', 'serious'],
  ['NO ANSWER', 'critical'], ['SKIPPED', 'neutral'],
];

export default function Discover({ onStatusChange }) {
  const [ipText, setIpText] = useState('');
  const [subnetText, setSubnetText] = useState('');
  const [data, setData] = useState(null);
  const [walkedIps, setWalkedIps] = useState(() => new Set());
  const [selected, setSelected] = useState(() => new Set());
  const [job, setJob] = useState(null);
  const [busy, setBusy] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [filter, setFilter] = useState('');

  const load = useCallback(async () => {
    const [probeData, inv] = await Promise.all([api.probeLatest(), api.inventory()]);
    setData(probeData);
    setWalkedIps(new Set((inv.devices || []).filter((d) => d.walked).map((d) => d.ip)));
  }, []);
  useEffect(() => { load().catch((e) => setError(e.message)); }, [load]);

  const toggle = (ip) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) next.delete(ip); else next.add(ip);
      return next;
    });
  };

  const deleteSelected = async () => {
    if (selected.size === 0) return;
    setError(''); setNotice(''); setDeleting(true);
    try {
      const ips = [...selected];
      await api.deleteDevices(ips);
      setNotice(
        `Removed ${ips.length} device(s) and every trace of them — probe result, `
        + `OID walk, MIB mapping, and generated config. Re-add and probe to retest from scratch.`
      );
      setSelected(new Set());
      await load();
      onStatusChange?.();
    } catch (e) { setError(e.message); } finally { setDeleting(false); }
  };

  const run = async () => {
    setError(''); setBusy(true);
    try {
      const ips = parseList(ipText);
      const subnets = parseList(subnetText);
      if (!ips.length && !subnets.length) {
        throw new Error('Enter at least one IP or subnet.');
      }

      if (subnets.length) {
        const started = await api.discover(subnets);
        const done = await followJob(started.id, setJob, 1200);
        if (done.status === 'error') throw new Error(done.error);
      }
      if (ips.length) {
        await api.addDevices({ ips });
        const started = await api.probe(ips);
        const done = await followJob(started.id, setJob, 900);
        if (done.status === 'error') throw new Error(done.error);
      }

      setIpText(''); setSubnetText('');
      load();
      onStatusChange?.();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const summary = data?.summary;
  const records = data?.records ?? [];
  const shown = filter ? records.filter((r) => r.snmp_state === filter) : records;

  return (
    <>
      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="info">{notice}</Banner>}
      {job && (busy || job.status === 'running') && <Card><JobProgress job={job} /></Card>}

      <Card
        title="Enter devices"
        description="Manual IPs, subnets, or both. Pressing Probe checks reachability (ICMP then SNMPv3) and automatically fetches OIDs from every device that authenticates — no separate step. MIB mapping and config generation are still separate, later steps."
      >
        <div className="stack" style={{ gap: 14 }}>
          <div className="row" style={{ gap: 14, flexWrap: 'wrap' }}>
            <Field label="IP address(es)" hint="comma / space / newline separated">
              <input
                type="text" style={{ minWidth: 260 }}
                placeholder="10.0.0.5, 10.0.0.6"
                value={ipText} onChange={(e) => setIpText(e.target.value)}
              />
            </Field>
            <Field label="Subnet(s)" hint="CIDR, e.g. 10.0.0.0/24">
              <input
                type="text" style={{ minWidth: 220 }}
                placeholder="10.0.0.0/24"
                value={subnetText} onChange={(e) => setSubnetText(e.target.value)}
              />
            </Field>
          </div>
          <div>
            <Button variant="primary" busy={busy} disabled={busy} onClick={run}>
              Probe
            </Button>
          </div>
        </div>
      </Card>

      {!summary || summary.total === 0 ? (
        <Card>
          <Empty
            title="Nothing probed yet"
            note="Enter an IP or subnet above and press Probe."
          />
        </Card>
      ) : (
        <>
          <div className="tiles">
            <Tile label="Devices probed" value={summary.total} />
            <Tile label="Answered ICMP" value={summary.ping_ok}
                  note={`${summary.total - summary.ping_ok} silent`} />
            <Tile label="SNMPv3 OK" value={summary.ok} tone="good" note="ready for the next step" />
            <Tile label="No agent" value={summary.no_agent} tone={summary.no_agent ? 'warning' : ''} />
            <Tile label="No answer" value={summary.no_answer} tone={summary.no_answer ? 'critical' : ''} />
          </div>

          <Card
            title="Device status"
            bodyClass="tight"
            description="Select devices to delete them completely — probe result, fetched OIDs, MIB mapping, and generated config all removed, so re-adding the same IP retests it from scratch."
            actions={
              selected.size > 0 && (
                <Button variant="danger" size="sm" busy={deleting} disabled={deleting} onClick={deleteSelected}>
                  Delete {selected.size} selected
                </Button>
              )
            }
          >
            <div className="row" style={{ padding: '4px 0 14px' }}>
              <button className="chip" aria-pressed={filter === ''} onClick={() => setFilter('')}>
                All {records.length}
              </button>
              {LEGEND.map(([state]) => {
                const n = records.filter((r) => r.snmp_state === state).length;
                if (!n) return null;
                return (
                  <button
                    key={state} className="chip"
                    aria-pressed={filter === state}
                    onClick={() => setFilter(filter === state ? '' : state)}
                  >
                    {state} {n}
                  </button>
                );
              })}
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 32 }}></th>
                    <th>IP</th>
                    <th>ICMP</th>
                    <th>SNMP</th>
                    <th>OIDs</th>
                    <th>sysName</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.ip}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selected.has(r.ip)}
                          onChange={() => toggle(r.ip)}
                        />
                      </td>
                      <td className="mono">{r.ip}</td>
                      <td>
                        {r.ping_ok
                          ? <Badge tone="good">up</Badge>
                          : <Badge tone="neutral">no reply</Badge>}
                      </td>
                      <td><StatusBadge state={r.snmp_state} /></td>
                      <td>
                        {r.snmp_state !== 'OK'
                          ? <span className="muted">—</span>
                          : walkedIps.has(r.ip)
                            ? <Badge tone="good">fetched</Badge>
                            : <Badge tone="neutral">pending</Badge>}
                      </td>
                      <td className="secondary">{r.facts?.sysName || <span className="muted">—</span>}</td>
                      <td className="secondary">{r.snmp_detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </>
  );
}
