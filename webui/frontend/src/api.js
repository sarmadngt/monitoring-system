/* Thin fetch wrapper.
 *
 * One place that knows how the backend reports failure, so every page shows a
 * real message instead of "[object Object]". FastAPI puts validation and
 * HTTPException text in `detail`, which may be a string or a list of field
 * errors — both are flattened here.
 */

async function request(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
  } catch (err) {
    throw new Error('Cannot reach the backend. Is it running?');
  }

  const text = await response.text();
  let body = null;
  if (text) {
    try { body = JSON.parse(text); } catch { body = text; }
  }

  if (!response.ok) {
    const detail = body && typeof body === 'object' ? body.detail : body;
    if (Array.isArray(detail)) {
      throw new Error(detail.map((d) => `${(d.loc || []).slice(1).join('.')}: ${d.msg}`).join('; '));
    }
    throw new Error(detail || `${response.status} ${response.statusText}`);
  }
  return body;
}

const post = (path, payload) =>
  request(path, { method: 'POST', body: JSON.stringify(payload ?? {}) });

export const api = {
  status: () => request('/api/status'),

  subnets: () => request('/api/subnets'),
  saveSubnets: (subnets) =>
    request('/api/subnets', { method: 'PUT', body: JSON.stringify({ subnets }) }),

  devices: () => request('/api/devices'),
  addDevices: (payload) => post('/api/devices', payload),
  patchDevice: (ip, patch) =>
    request(`/api/devices/${encodeURIComponent(ip)}`, {
      method: 'PATCH', body: JSON.stringify(patch),
    }),
  deleteDevices: (ips) => post('/api/devices/delete', { ips }),

  discover: (subnets) => post('/api/discover', { subnets }),
  probe: (ips) => post('/api/probe', { ips }),
  probeLatest: () => request('/api/probe/latest'),

  walkOids: (ips, groups) => post('/api/oids', { ips, groups }),
  oidsIndex: () => request('/api/oids'),
  oidsForDevice: (ip) => request(`/api/oids/${encodeURIComponent(ip)}`),

  profiles: () => request('/api/profiles'),
  telegraf: () => request('/api/telegraf'),
  generate: (verify) => post('/api/telegraf/generate', { verify }),

  mibCatalog: () => request('/api/mib/catalog'),
  mibCatalogBuild: () => post('/api/mib/catalog/build'),
  mibResolve: (ips) => post('/api/mib/resolve', { ips }),

  mibFleetStatus: () => request('/api/mib/fleet'),
  mibFleetGenerate: () => post('/api/mib/fleet/generate'),
  generateSelected: (ips) => post('/api/telegraf/generate-selected', { ips }),

  inventory: () => request('/api/inventory'),

  deploy: () => post('/api/deploy'),

  job: (id) => request(`/api/jobs/${id}`),

  metricNames: () => request('/api/metrics/names'),
  metricDevices: () => request('/api/metrics/devices'),
  queryRange: (query, minutes, step) =>
    request(`/api/metrics/query?query=${encodeURIComponent(query)}&minutes=${minutes}&step=${step}`),
  queryInstant: (query) =>
    request(`/api/metrics/instant?query=${encodeURIComponent(query)}`),
};

/* Poll a job to completion. onTick receives every snapshot so the UI can show
 * live progress; the promise settles once the job leaves "running". */
export async function followJob(id, onTick, intervalMs = 900) {
  for (;;) {
    const job = await api.job(id);
    onTick?.(job);
    if (job.status !== 'running') return job;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
}
