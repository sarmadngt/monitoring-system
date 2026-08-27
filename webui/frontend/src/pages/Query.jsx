import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api';
import { Badge, Banner, Button, Card, Empty, Field } from '../components/ui';
import LineChart, { formatValue, makeColorScale } from '../components/LineChart';

/* Query: raw PromQL against VictoriaMetrics, whatever you need.
 *
 * No named-views catalog — type any PromQL expression, pick a time range,
 * run it. The result renders as both a chart and a table underneath, since
 * a chart alone hides the exact values a table always shows. Auto-refresh
 * re-runs the same query on an interval, for something to leave open while
 * watching a live metric.
 */

const RANGES = [
  { label: '15m', minutes: 15, step: '30s' },
  { label: '1h', minutes: 60, step: '60s' },
  { label: '6h', minutes: 360, step: '120s' },
  { label: '24h', minutes: 1440, step: '300s' },
];

const EXAMPLES = [
  'snmp_device_sysUpTime',
  'rate(snmp_interface_ifHCInOctets[5m]) * 8',
  'topk(8, rate(snmp_interface_ifHCOutOctets[5m]) * 8)',
  'snmp_device_fgSysCpuUsage',
  'ping_average_response_ms',
];

function legendFor(metric) {
  // No fixed schema to key off (this is a free-form query), so build a
  // readable label from whatever tags are actually present rather than
  // assuming a `device` label exists.
  const { __name__, ...rest } = metric;
  const parts = Object.entries(rest).map(([k, v]) => `${k}=${v}`);
  return parts.length ? parts.join(' ') : (__name__ || 'series');
}

export default function Query() {
  const [query, setQuery] = useState(() => localStorage.getItem('ngt-last-query') || '');
  const [range, setRange] = useState(RANGES[1]);
  const [series, setSeries] = useState([]);
  const [ranQuery, setRanQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [auto, setAuto] = useState(false);
  const colorFor = useRef(makeColorScale()).current;

  const run = useCallback(async () => {
    const q = query.trim();
    if (!q) { setError('Enter a PromQL query.'); return; }
    setLoading(true); setError('');
    try {
      const data = await api.queryRange(q, range.minutes, range.step);
      const result = data?.data?.result ?? [];
      setSeries(result.map((r) => ({
        name: legendFor(r.metric),
        points: (r.values || []).map(([t, v]) => [Number(t), Number(v)]),
      })));
      setRanQuery(q);
      localStorage.setItem('ngt-last-query', q);
    } catch (e) {
      setError(e.message); setSeries([]);
    } finally { setLoading(false); }
  }, [query, range]);

  // Run the restored last query once on load, if there is one.
  useEffect(() => { if (query.trim()) run(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!auto) return;
    const id = setInterval(run, 30000);
    return () => clearInterval(id);
  }, [auto, run]);

  const latest = useMemo(() => series.map((s) => {
    const valid = s.points.filter((p) => isFinite(p[1]));
    return { name: s.name, value: valid.length ? valid[valid.length - 1][1] : null };
  }).sort((a, b) => (b.value ?? -Infinity) - (a.value ?? -Infinity)), [series]);

  return (
    <>
      {error && <Banner tone="error">{error}</Banner>}

      <Card bodyClass="tight">
        <div className="stack" style={{ gap: 14, paddingTop: 8 }}>
          <Field label="PromQL query" hint="any expression VictoriaMetrics accepts">
            <textarea
              rows={2}
              style={{ fontFamily: 'var(--mono, monospace)', fontSize: 13, resize: 'vertical' }}
              placeholder="snmp_device_sysUpTime"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) run(); }}
            />
          </Field>

          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
            <span className="label" style={{ marginRight: 4 }}>Examples</span>
            {EXAMPLES.map((ex) => (
              <button key={ex} className="chip" onClick={() => setQuery(ex)}>{ex}</button>
            ))}
          </div>

          <div className="row between" style={{ gap: 16, flexWrap: 'wrap' }}>
            <div className="row" style={{ gap: 6 }}>
              {RANGES.map((r) => (
                <button key={r.label} className="chip" aria-pressed={r.label === range.label}
                        onClick={() => setRange(r)}>
                  {r.label}
                </button>
              ))}
              <button className="chip" aria-pressed={auto} onClick={() => setAuto(!auto)}>
                {auto ? 'Live · 30s' : 'Live off'}
              </button>
            </div>
            <Button variant="primary" busy={loading} disabled={loading} onClick={run}>
              Run query
            </Button>
          </div>
        </div>
      </Card>

      {!ranQuery ? (
        <Card>
          <Empty
            title="No query run yet"
            note="Type a PromQL expression above (or pick an example) and press Run query."
          />
        </Card>
      ) : (
        <>
          <Card
            title="Result"
            actions={<Badge tone="neutral">{series.length} series</Badge>}
          >
            <LineChart series={series} unit="" colorFor={colorFor} height={320} />

            {series.length >= 2 && (
              <div className="legend" style={{ marginTop: 18 }}>
                {series.map((s) => (
                  <span key={s.name} className="legend-item">
                    <span className="legend-swatch" style={{ background: colorFor(s.name) }} />
                    {s.name}
                  </span>
                ))}
              </div>
            )}

            <pre className="pre" style={{ marginTop: 18 }}>{ranQuery}</pre>
          </Card>

          {latest.length > 0 && (
            <Card
              title="Latest values"
              description="Same data as the chart, so nothing depends on reading a color."
              bodyClass="tight"
            >
              <div className="table-wrap scroll-y">
                <table>
                  <thead>
                    <tr>
                      <th style={{ width: 30 }}></th>
                      <th>Series</th>
                      <th className="num">Latest</th>
                    </tr>
                  </thead>
                  <tbody>
                    {latest.map((r) => (
                      <tr key={r.name}>
                        <td>
                          <span className="legend-swatch"
                                style={{ background: colorFor(r.name), display: 'inline-block' }} />
                        </td>
                        <td className="mono">{r.name}</td>
                        <td className="num">{formatValue(r.value, '')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {series.length === 0 && (
            <Card>
              <Empty title="No data for this query" note="Check the query and the time range." />
            </Card>
          )}
        </>
      )}
    </>
  );
}
