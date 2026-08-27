import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api, followJob } from '../api';
import { Badge, Banner, Button, Card, Empty, JobProgress } from '../components/ui';

/* Step 2 — MIB mapping.
 *
 * OIDs are no longer fetched here — probing a device (Discover) walks it
 * automatically the moment it authenticates over SNMP. This page's one job
 * is mapping what was already walked against the MIB catalog: a distinct,
 * deliberate action with a different lifetime (it changes when a MIB is
 * added or the catalog is rebuilt, not when the device is re-probed). A
 * device can be walked without being resolved — no MIB covers its vendor
 * yet — and that gap is the whole point of the matched/unmatched split
 * below, not something to hide.
 */

export default function OidsMib({ onStatusChange }) {
  const [devices, setDevices] = useState([]);
  const [selected, setSelected] = useState(() => new Set());
  const [job, setJob] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const load = useCallback(async () => {
    const inv = await api.inventory();
    setDevices(inv.devices || []);
  }, []);
  useEffect(() => { load().catch((e) => setError(e.message)); }, [load]);

  const walked = useMemo(() => devices.filter((d) => d.walked), [devices]);
  const matched = useMemo(() => walked.filter((d) => d.resolved), [walked]);
  const unmatched = useMemo(() => walked.filter((d) => !d.resolved), [walked]);
  const awaitingWalk = useMemo(
    () => devices.filter((d) => d.snmp_state === 'OK' && !d.walked),
    [devices]
  );

  // Default selection to whatever hasn't been mapped yet, so the common case
  // (map the newly-walked devices) needs no manual selecting at all.
  useEffect(() => {
    setSelected(new Set(unmatched.map((d) => d.ip)));
  }, [walked.length]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = (ip) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) next.delete(ip); else next.add(ip);
      return next;
    });
  };
  const selectAll = () => setSelected(new Set(walked.map((d) => d.ip)));
  const selectNone = () => setSelected(new Set());

  const mapMibs = async () => {
    if (selected.size === 0) { setError('Select at least one walked device.'); return; }
    setError(''); setNotice(''); setBusy(true);
    try {
      const started = await api.mibResolve([...selected]);
      const done = await followJob(started.id, setJob, 900);
      if (done.status === 'error') throw new Error(done.error);
      setNotice(`Mapped ${done.result?.resolved_devices?.length ?? 0} device(s) against the MIB catalog.`);
      await load();
      onStatusChange?.();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  return (
    <>
      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="info">{notice}</Banner>}
      {job && (busy || job.status === 'running') && <Card><JobProgress job={job} /></Card>}

      {awaitingWalk.length > 0 && (
        <Banner tone="info">
          <strong>{awaitingWalk.length} device(s)</strong> authenticated but have not been
          walked yet: <span className="mono">{awaitingWalk.map((d) => d.ip).join(', ')}</span>.
          This normally happens automatically right after probing — go back to Discover and
          probe again if it hasn't caught up yet.
        </Banner>
      )}

      {walked.length === 0 ? (
        <Card>
          <Empty
            title="No walked devices yet"
            note="Go back to Discover and probe some devices — OIDs are fetched automatically for anything that authenticates."
          />
        </Card>
      ) : (
        <Card
          title="Select devices to map"
          description="Every SNMP-authenticated device is walked automatically as soon as it's probed. Select which walked devices to resolve against the MIB catalog — defaults to whatever hasn't been mapped yet."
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
                  <th>Vendor</th>
                  <th>MIB mapped</th>
                </tr>
              </thead>
              <tbody>
                {walked.map((d) => (
                  <tr key={d.ip}>
                    <td>
                      <input
                        type="checkbox"
                        checked={selected.has(d.ip)}
                        onChange={() => toggle(d.ip)}
                      />
                    </td>
                    <td className="mono">{d.ip}</td>
                    <td className="secondary">{d.name || <span className="muted">—</span>}</td>
                    <td className="secondary">{d.vendor || <span className="muted">—</span>}</td>
                    <td>
                      {d.resolved
                        ? <Badge tone="good" title={d.family_mib}>{d.family_mib || 'matched'}</Badge>
                        : <Badge tone="critical">no MIB match</Badge>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="row" style={{ marginTop: 16 }}>
            <Button variant="primary" busy={busy} disabled={busy} onClick={mapMibs}>
              Map against MIBs
            </Button>
          </div>
        </Card>
      )}

      {walked.length > 0 && (
        <div className="tiles">
          <span className={`tile ${unmatched.length ? 'is-critical' : ''}`}><span className="tile-label">Not yet mapped</span><span className="tile-value">{unmatched.length}</span></span>
          <span className={`tile ${matched.length ? 'is-good' : ''}`}><span className="tile-label">MIB mapped</span><span className="tile-value">{matched.length}</span></span>
        </div>
      )}

      {unmatched.length > 0 && (
        <Card title="Devices with no MIB match" bodyClass="tight">
          <p className="secondary" style={{ fontSize: 13, marginBottom: 12 }}>
            Walked, but no vendor MIB in the catalog covers this device's sysObjectID
            (or it hasn't been mapped yet — select it above and press Map against MIBs).
            To close a genuine gap: add the vendor's <span className="mono">.mib</span> file to{' '}
            <span className="mono">pipeline/mib/</span> and rebuild the catalog, then map again.
          </p>
          <div className="table-wrap">
            <table>
              <thead><tr><th>IP</th><th>Name</th><th>sysObjectID</th></tr></thead>
              <tbody>
                {unmatched.map((d) => (
                  <tr key={d.ip}>
                    <td className="mono">{d.ip}</td>
                    <td className="secondary">{d.name}</td>
                    <td className="mono secondary">{d.sys_object_id || <span className="muted">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </>
  );
}
