import React, { useCallback, useEffect, useState } from 'react';
import { api, followJob } from '../api';
import { Badge, Banner, Button, Card, Empty, JobProgress } from '../components/ui';

/* Step 4 — Deploy.
 *
 * One action, not a per-device picker: the deploy script ships every file
 * under telegraf/telegraf.d/ and restarts the Telegraf service once. There
 * is no way to push just one device's config without restarting the service
 * for all of them anyway, so presenting a per-device selector here would be
 * a choice with no real effect — this page instead shows exactly what is
 * about to go out before the one button that sends it.
 *
 * Needs a sudoers rule permitting scripts/deploy-snmp-telegraf.sh with no
 * arguments for the backend's service user — see docs/operations.md. Without
 * it, this fails with a clear "sudo: a password is required" in the job's
 * stderr rather than silently doing nothing.
 */

export default function Deploy({ status, onStatusChange }) {
  const [configs, setConfigs] = useState([]);
  const [job, setJob] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const load = useCallback(async () => {
    const t = await api.telegraf();
    setConfigs(t.configs || []);
  }, []);
  useEffect(() => { load().catch((e) => setError(e.message)); }, [load]);

  const deploy = async () => {
    setError(''); setResult(null); setBusy(true);
    try {
      const started = await api.deploy();
      const done = await followJob(started.id, setJob, 2000);
      if (done.status === 'error') setError(done.error);
      else {
        setResult(done.result);
        if (!done.result?.deploy?.ok) setError('Deploy failed — see output below.');
      }
      await load();
      onStatusChange?.();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };

  const drift = status?.drift;
  const stale = drift?.registry_stale ?? [];
  const polling = drift?.deployed_unknown ?? [];
  const coveredAgents = [...new Set(configs.flatMap((c) => c.agents ?? []))];
  const generated = configs.length;
  const live = configs.filter((c) => c.deployed === true).length;
  const pendingDeploy = configs.filter((c) => c.deployed === false).length;

  return (
    <>
      {error && <Banner tone="error">{error}</Banner>}
      {job && (busy || job.status === 'running') && (
        <Card title="Deploying">
          <JobProgress job={job} />
          <p className="hint" style={{ marginTop: 10 }}>
            This blocks for ~90 seconds while the script confirms metrics are
            actually landing in VictoriaMetrics before reporting success.
          </p>
        </Card>
      )}

      <Card
        title="Deploy generated config to the live Telegraf"
        description="Backs up /etc/telegraf, installs every generated file, validates before restarting, restarts telegraf.service once, then confirms metrics arrive in VictoriaMetrics. One action — there is no per-device deploy, since the service restarts as a whole regardless of how many devices changed."
        actions={
          <Button variant="primary" busy={busy} disabled={busy || generated === 0} onClick={deploy}>
            Deploy now
          </Button>
        }
      >
        <div className="tiles">
          <span className="tile"><span className="tile-label">Generated files</span><span className="tile-value">{generated}</span></span>
          <span className={`tile ${live ? 'is-good' : ''}`}><span className="tile-label">Matches /etc/telegraf</span><span className="tile-value">{live}</span></span>
          <span className={`tile ${pendingDeploy ? 'is-warning' : ''}`}><span className="tile-label">Pending deploy</span><span className="tile-value">{pendingDeploy}</span></span>
        </div>

        {generated === 0 ? (
          <Empty title="Nothing to deploy yet" note="Generate Telegraf config in the previous step first." />
        ) : (
          <p className="secondary" style={{ fontSize: 13, marginTop: 14 }}>
            Deploying now would push config covering{' '}
            <strong>{coveredAgents.length}</strong> device(s):{' '}
            <span className="mono">{coveredAgents.join(', ')}</span>
          </p>
        )}

        {result && (
          <div className="stack" style={{ marginTop: 16, gap: 10 }}>
            <div className="row">
              <Badge tone={result.deploy?.ok ? 'good' : 'critical'}>
                {result.deploy?.ok ? 'deployed and confirmed' : `exit ${result.deploy?.exit_code ?? '?'}`}
              </Badge>
            </div>
            {(result.deploy?.stdout || result.deploy?.stderr) && (
              <pre className="pre" style={{ maxHeight: 320 }}>
                {(result.deploy.stdout || '') + (result.deploy.stderr || '')}
              </pre>
            )}
            {!result.deploy?.ok && /No SNMP metrics arrived/.test(result.deploy?.stdout || '') && (
              <Banner tone="warn">
                The new config is live but no metrics confirmed within the wait window.
                This script does not auto-rollback on that specific failure — check
                <span className="mono"> journalctl -u telegraf</span> and roll back by hand if needed:
                <span className="mono"> sudo ./scripts/deploy-snmp-telegraf.sh --rollback</span>
              </Banner>
            )}
          </div>
        )}
      </Card>

      <Card title="Drift between what's wanted, generated, and actually running" bodyClass="tight">
        {!stale.length && !polling.length ? (
          <Empty title="No drift detected" note="The registry, the generated config, and what Telegraf is actually running all agree." />
        ) : (
          <div className="stack" style={{ gap: 10 }}>
            {polling.length > 0 && (
              <Banner tone="warn">
                <strong>Telegraf is still polling {polling.length} device(s)</strong> no longer
                wanted: <span className="mono">{polling.join(', ')}</span>. Their metrics keep
                arriving until this is deployed again.
              </Banner>
            )}
            {stale.length > 0 && (
              <Banner tone="info">
                Generated config is out of step for: <span className="mono">{stale.join(', ')}</span>.
              </Banner>
            )}
          </div>
        )}
      </Card>

      <Card title="Generated files" bodyClass="tight">
        {configs.length === 0 ? (
          <Empty title="Nothing generated yet" note="Generate Telegraf config in the previous step first." />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>File</th><th className="num">Size</th><th>Devices</th><th>Status</th></tr>
              </thead>
              <tbody>
                {configs.map((c) => (
                  <tr key={c.name}>
                    <td className="mono">{c.name}</td>
                    <td className="num secondary">{(c.bytes / 1024).toFixed(1)} KB</td>
                    <td className="secondary mono">{(c.agents ?? []).join(', ') || '—'}</td>
                    <td>
                      {c.deployed === true && <Badge tone="good">matches /etc/telegraf</Badge>}
                      {c.deployed === false && <Badge tone="warning">not deployed</Badge>}
                      {c.deployed === null && <Badge tone="neutral">unreadable</Badge>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}
