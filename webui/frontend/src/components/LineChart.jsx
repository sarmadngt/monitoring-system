import React, { useMemo, useRef, useState } from 'react';
import { SERIES } from './ui';

/* Time-series line chart.
 *
 * Deliberate choices, per the data-viz method:
 *  - ONE y-axis. Two measures of different scale get two charts, never a
 *    second axis — a dual axis lets the author imply a correlation by
 *    choosing scales, which is the single most common charting mistake.
 *  - Categorical colors assigned in fixed slot order and keyed to the series
 *    NAME, not its rank. Filtering the device list must not repaint the
 *    survivors, so the color follows the entity.
 *  - 2px lines, recessive grid, no marker on every point.
 *  - Crosshair + tooltip by default: an SVG chart is interactive, and the
 *    exact values have to be readable without a table.
 *  - Legend always present for >=2 series; <=4 series are also direct-labeled
 *    at the line end, so identity never rests on color alone.
 */

const PAD = { top: 16, right: 76, bottom: 30, left: 56 };

function niceTicks(min, max, count = 5) {
  if (!isFinite(min) || !isFinite(max)) return [0, 1];
  if (min === max) return [min - 1, min, min + 1];
  const span = max - min;
  const raw = span / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].find((m) => raw <= m * mag) * mag ?? mag;
  const start = Math.floor(min / step) * step;
  const out = [];
  for (let v = start; v <= max + step * 0.5; v += step) out.push(Number(v.toFixed(10)));
  return out;
}

export function formatValue(value, unit) {
  if (value == null || !isFinite(value)) return '—';
  const abs = Math.abs(value);
  if (unit === 'bps') {
    if (abs >= 1e9) return `${(value / 1e9).toFixed(2)} Gbps`;
    if (abs >= 1e6) return `${(value / 1e6).toFixed(2)} Mbps`;
    if (abs >= 1e3) return `${(value / 1e3).toFixed(1)} kbps`;
    return `${value.toFixed(0)} bps`;
  }
  if (unit === '%') return `${value.toFixed(1)}%`;
  if (unit === 'ms') return `${value.toFixed(2)} ms`;
  if (abs >= 1e9) return `${(value / 1e9).toFixed(2)}B`;
  if (abs >= 1e6) return `${(value / 1e6).toFixed(2)}M`;
  if (abs >= 1e3) return `${(value / 1e3).toFixed(1)}k`;
  return abs < 10 ? value.toFixed(2).replace(/\.00$/, '') : value.toFixed(0);
}

const timeLabel = (ts) =>
  new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

export default function LineChart({ series, unit, height = 260, colorFor }) {
  const [width, setWidth] = useState(880);
  const [hover, setHover] = useState(null);
  const observer = useRef(null);

  /* Callback ref, not useRef + useEffect([]).
   *
   * This component swaps between an empty state and the chart depending on
   * whether there is data. With a mount-once observer, the ResizeObserver
   * stays bound to whichever node rendered first; when the other branch
   * replaces it the observer is watching a detached node, the measured width
   * goes stale, and the SVG gets letterboxed inside its own viewBox — the
   * chart then draws at the wrong scale, floating in the middle of the card.
   * A callback ref re-observes whenever the node identity changes.
   */
  const wrapRef = React.useCallback((node) => {
    observer.current?.disconnect();
    if (!node) return;
    const ro = new ResizeObserver(([entry]) => {
      const w = entry.contentRect.width;
      if (w > 0) setWidth(w);
    });
    ro.observe(node);
    observer.current = ro;
    setWidth(node.getBoundingClientRect().width || 880);
  }, []);

  const model = useMemo(() => {
    const points = series.flatMap((s) => s.points);
    if (!points.length) return null;
    const xs = points.map((p) => p[0]);
    const ys = points.map((p) => p[1]).filter((v) => isFinite(v));
    if (!ys.length) return null;
    const x0 = Math.min(...xs), x1 = Math.max(...xs);
    let y0 = Math.min(...ys), y1 = Math.max(...ys);
    // Always include zero for rates/counters so a flat line near zero doesn't
    // get magnified into dramatic-looking noise by an auto-zoomed axis.
    if (y0 > 0 && unit !== '%') y0 = 0;
    if (unit === '%') { y0 = 0; y1 = Math.max(y1, 100); }
    if (y0 === y1) { y0 -= 1; y1 += 1; }
    const ticks = niceTicks(y0, y1);
    return { x0, x1, y0: Math.min(y0, ticks[0]), y1: Math.max(y1, ticks[ticks.length - 1]), ticks };
  }, [series, unit]);

  const w = Math.max(320, width);
  const plotW = w - PAD.left - PAD.right;
  const plotH = height - PAD.top - PAD.bottom;

  if (!model) {
    return (
      <div ref={wrapRef}>
        <div className="empty" style={{ height, padding: 0, justifyContent: 'center' }}>
          <p className="empty-note">No data in this window.</p>
        </div>
      </div>
    );
  }

  const sx = (t) => PAD.left + ((t - model.x0) / (model.x1 - model.x0 || 1)) * plotW;
  const sy = (v) => PAD.top + plotH - ((v - model.y0) / (model.y1 - model.y0 || 1)) * plotH;

  // Tick count from available width: a timestamp label needs ~95px of room,
  // and crowding them is how axes turn into a smear of overlapping text.
  const xCount = Math.max(2, Math.min(5, Math.floor(plotW / 105)));
  const xTicks = [];
  for (let i = 0; i <= xCount; i++) xTicks.push(model.x0 + ((model.x1 - model.x0) * i) / xCount);

  const onMove = (event) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const px = event.clientX - rect.left;
    if (px < PAD.left || px > w - PAD.right) return setHover(null);
    const t = model.x0 + ((px - PAD.left) / plotW) * (model.x1 - model.x0);
    const rows = series.map((s) => {
      let best = null, bestGap = Infinity;
      for (const p of s.points) {
        const gap = Math.abs(p[0] - t);
        if (gap < bestGap) { bestGap = gap; best = p; }
      }
      return { name: s.name, color: colorFor(s.name), point: best };
    }).filter((r) => r.point);
    if (!rows.length) return setHover(null);
    const at = rows[0].point[0];
    setHover({ at, rows, clientX: event.clientX, clientY: rect.top + PAD.top });
  };

  const showDirectLabels = series.length <= 4;

  /* Direct-label positions, nudged apart.
   *
   * Series that end at the same value — two idle firewalls both at 0% CPU —
   * would otherwise stack their labels on the identical y and render as one
   * illegible overstruck string. Sort by y and push each label down until it
   * clears the previous by a line height, then clamp to the plot.
   */
  const labelRows = [];
  if (showDirectLabels) {
    const ends = series
      .map((s) => {
        const valid = s.points.filter((p) => isFinite(p[1]));
        return valid.length ? { name: s.name, point: valid[valid.length - 1] } : null;
      })
      .filter(Boolean)
      .sort((a, b) => sy(a.point[1]) - sy(b.point[1]));
    let previous = -Infinity;
    for (const end of ends) {
      const wanted = sy(end.point[1]);
      const placed = Math.max(wanted, previous + 13);
      labelRows.push({ ...end, y: placed });
      previous = placed;
    }
    // Clamping each label to the baseline would defeat the whole pass when
    // several series sit at the same value — they would all clamp to the same
    // y and overstrike again. Shift the group up by the overflow instead, so
    // the separation survives and the order still matches the lines.
    const overflow = previous - (PAD.top + plotH);
    if (overflow > 0) labelRows.forEach((row) => { row.y -= overflow; });
  }

  return (
    <div ref={wrapRef} style={{ position: 'relative' }}>
      <svg
        width="100%" height={height} viewBox={`0 0 ${w} ${height}`}
        role="img" aria-label={`Time series, ${series.length} series`}
        onMouseMove={onMove} onMouseLeave={() => setHover(null)}
        style={{ display: 'block', overflow: 'visible' }}
      >
        {model.ticks.map((t) => (
          <g key={t}>
            <line x1={PAD.left} x2={w - PAD.right} y1={sy(t)} y2={sy(t)}
                  stroke="var(--grid)" strokeWidth="1" />
            <text x={PAD.left - 10} y={sy(t)} dy="0.32em" textAnchor="end"
                  fill="var(--ink-muted)" fontSize="11">
              {formatValue(t, unit)}
            </text>
          </g>
        ))}

        {xTicks.map((t, i) => (
          <text key={i} x={sx(t)} y={height - 10}
                textAnchor={i === 0 ? 'start' : i === xCount ? 'end' : 'middle'}
                fill="var(--ink-muted)" fontSize="11">
            {timeLabel(t)}
          </text>
        ))}

        <line x1={PAD.left} x2={w - PAD.right} y1={PAD.top + plotH} y2={PAD.top + plotH}
              stroke="var(--axis)" strokeWidth="1" />

        {hover && (
          <line x1={sx(hover.at)} x2={sx(hover.at)} y1={PAD.top} y2={PAD.top + plotH}
                stroke="var(--line-strong)" strokeWidth="1" strokeDasharray="3 3" />
        )}

        {series.map((s) => {
          const color = colorFor(s.name);
          const valid = s.points.filter((p) => isFinite(p[1]));
          if (!valid.length) return null;
          const d = valid.map((p, i) => `${i ? 'L' : 'M'}${sx(p[0]).toFixed(1)},${sy(p[1]).toFixed(1)}`).join('');
          const last = valid[valid.length - 1];
          return (
            <g key={s.name}>
              <path d={d} fill="none" stroke={color} strokeWidth="2"
                    strokeLinejoin="round" strokeLinecap="round" />
              {showDirectLabels && (
                /* 2px surface ring keeps the end dot legible where lines overlap */
                <circle cx={sx(last[0])} cy={sy(last[1])} r="4"
                        fill={color} stroke="var(--surface)" strokeWidth="2" />
              )}
            </g>
          );
        })}

        {labelRows.map((row) => (
          <text key={row.name} x={sx(row.point[0]) + 9} y={row.y} dy="0.32em"
                fill="var(--ink-secondary)" fontSize="11">
            {row.name.length > 11 ? `${row.name.slice(0, 10)}…` : row.name}
          </text>
        ))}

        {hover && hover.rows.map((r) => (
          isFinite(r.point[1]) && (
            <circle key={r.name} cx={sx(r.point[0])} cy={sy(r.point[1])} r="4"
                    fill={r.color} stroke="var(--surface)" strokeWidth="2" />
          )
        ))}
      </svg>

      {hover && (
        <div className="tooltip" style={{
          left: Math.min(hover.clientX + 14, window.innerWidth - 230),
          top: hover.clientY,
        }}>
          <div className="tooltip-head">{timeLabel(hover.at)}</div>
          {hover.rows.slice(0, 8).map((r) => (
            <div key={r.name} className="tooltip-row">
              <span className="name">
                <span className="legend-swatch" style={{ background: r.color }} />
                {r.name}
              </span>
              <span className="val">{formatValue(r.point[1], unit)}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/* Stable name -> color slot. Assigned in fixed order on first sight and
 * remembered, so removing a device from the filter never recolors the rest. */
export function makeColorScale() {
  const assigned = new Map();
  return (name) => {
    if (!assigned.has(name)) assigned.set(name, SERIES[assigned.size % SERIES.length]);
    return assigned.get(name);
  };
}
