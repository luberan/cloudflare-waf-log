const $ = (s) => document.querySelector(s);
const state = { actions: new Set(), charts: {}, tab: 'waf', httpLimits: {}, wafLimits: {}, rangeSel: { waf: '24', http: '24' }, queryWindows: {}, incompleteAccounts: [], wafLoading: false, exporting: false };
let loadSeq = 0;
let zonesSeq = 0;
let rangeSeq = 0;

const PALETTE = ['#e74c3c','#f1c40f','#3498db','#2ecc71','#9b59b6','#1abc9c','#e67e22','#34495e','#ff7675','#74b9ff'];
const ACTION_COLOR = { block:'#e74c3c', managed_challenge:'#f1c40f', jschallenge:'#f39c12', challenge:'#e67e22', allow:'#2ecc71', log:'#3498db', skip:'#9b59b6' };

// When the Cloudflare Access session expires, Access answers API calls with a redirect to its
// cross-origin login page. Following it would only surface an opaque "Failed to fetch", so redirects
// are not followed and the user is told to reload (which runs the interactive Access login).
const SESSION_EXPIRED = 'Your Cloudflare Access session has expired. Reload the page to sign in again.';

async function apiFetch(path) {
  let r;
  try {
    r = await fetch(path, { redirect: 'manual', credentials: 'same-origin' });
  } catch (e) {
    throw new Error('Network error while contacting the dashboard API: ' + (e?.message || e));
  }
  if (r.type === 'opaqueredirect' || (r.status >= 300 && r.status < 400)) throw new Error(SESSION_EXPIRED);
  if (!r.ok) {
    const body = await r.json().catch(() => null);
    throw new Error(body?.error || r.statusText || `HTTP ${r.status}`);
  }
  return r;
}

async function api(path) {
  const r = await apiFetch(path);
  return r.json();
}

function cacheTag(cache) {
  return cache === 'HIT' ? '⚡ cache HIT' : (cache === 'MISS' ? '☁ cache MISS' : '');
}

function showTiming(t0, cache) {
  const tag = cacheTag(cache);
  $('#perf').textContent = `${Math.round(performance.now() - t0)} ms` + (tag ? `  ·  ${tag}` : '');
}

function buildQuery() {
  const p = new URLSearchParams(buildBaseQuery());
  if (state.actions.size) p.set('action', [...state.actions].join(','));
  const appendFilter = (param, inputId) => {
    for (const value of parseFilterSet(inputId)) p.append(param, value);
  };
  appendFilter('host', 'hostFilter');
  appendFilter('path', 'pathFilter');
  appendFilter('rule', 'ruleFilter');
  appendFilter('country', 'countryFilter');
  appendFilter('asn', 'asnFilter');
  appendFilter('ua', 'uaFilter');
  return p.toString();
}

// Shared account/zone/time-range params, without the WAF-only facet filters (used by the HTTP tab).
function buildBaseQuery() {
  const p = new URLSearchParams();
  p.set('account', $('#account').value);
  p.set('zone', $('#zone').value);
  const hours = Number($('#range').value);
  const key = JSON.stringify([p.get('account'), p.get('zone'), hours]);
  let snapshot = state.queryWindows[state.tab];
  if (!snapshot || snapshot.key !== key) {
    const untilMs = Date.now();
    snapshot = { key, since: new Date(untilMs - hours*3600*1000).toISOString(), until: new Date(untilMs).toISOString() };
    state.queryWindows[state.tab] = snapshot;
  }
  p.set('since', snapshot.since);
  p.set('until', snapshot.until);
  return p.toString();
}

function showMessage(selector, msg) {
  const e = $(selector);
  e.textContent = msg || '';
  e.style.display = msg ? 'block' : 'none';
}
function showError(msg) { showMessage('#error', msg); }
function showWarn(msg) { showMessage('#warn', msg); }

function notes(...items) { return items.filter(Boolean).join('  '); }

// Shown with every load: an account that misses a secret is otherwise simply absent from the list.
function incompleteAccountsNote() {
  return state.incompleteAccounts.length
    ? `Not listed, because a LABEL, ACCOUNT or TOKEN secret is missing: ${state.incompleteAccounts.join(', ')}.`
    : '';
}

// ── Facet (multi-select) helpers ────────────────────────────────────────────
// Path and User-Agent use one exact value per line because commas are valid data;
// the shorter facets accept comma- or newline-separated values.
function normalizeFilterValue(inputId, value) {
  const normalized = String(value).trim();
  if (inputId === 'countryFilter') return normalized.toUpperCase();
  if (inputId === 'asnFilter') {
    const digits = normalized.replace(/^AS/i, '');
    return /^\d+$/.test(digits) ? String(Number(digits)) : digits;
  }
  return normalized;
}

const FILTER_INPUTS = ['hostFilter','pathFilter','ruleFilter','countryFilter','asnFilter','uaFilter'];

// Events without a value are counted under a placeholder key, which cannot be used as a filter.
function isFilterable(value) {
  return value !== undefined && value !== null && value !== '' && value !== '(unknown)';
}

function parseFilterSet(inputId) {
  const exactLines = inputId === 'pathFilter' || inputId === 'uaFilter';
  const separator = exactLines ? /\r?\n/ : /[,\r\n]+/;
  const raw = ($('#'+inputId).value || '').split(separator).map(value => normalizeFilterValue(inputId, value)).filter(Boolean);
  return new Set(raw);
}
function writeFilterSet(inputId, set) {
  const exactLines = inputId === 'pathFilter' || inputId === 'uaFilter';
  $('#'+inputId).value = [...set].join(exactLines ? '\n' : ',');
}
function toggleFilter(inputId, value) {
  if (!isFilterable(value)) return;
  const normalized = normalizeFilterValue(inputId, value);
  const set = parseFilterSet(inputId);
  if (set.has(normalized)) set.delete(normalized); else set.add(normalized);
  writeFilterSet(inputId, set);
  // Open the filter bar so the user can see / edit active filters
  const d = $('#filtersDetails'); if (d && !d.open) d.open = true;
  load(false);
}
function updateFiltersBadge() {
  const n = FILTER_INPUTS.reduce((sum, id) => sum + parseFilterSet(id).size, 0);
  const b = $('#filtersActiveCount');
  if (n > 0) { b.textContent = n; b.style.display = 'inline-block'; }
  else { b.style.display = 'none'; }
}
const ACTIVE_BAR = '#f6821f';
const INACTIVE_BAR = '#3a414e';
function barColors(keys, active, fallback) {
  if (!active.size) return keys.map(() => fallback);
  return keys.map(k => active.has(k) ? ACTIVE_BAR : INACTIVE_BAR);
}

function destroyChart(key) {
  const canvas = $('#'+key);
  if (canvas?._tickClickHandler) {
    canvas.removeEventListener('click', canvas._tickClickHandler);
    delete canvas._tickClickHandler;
  }
  if (state.charts[key]) { state.charts[key].destroy(); delete state.charts[key]; }
}

function clearDashboard() {
  Object.keys(state.charts).forEach(destroyChart);
  document.querySelectorAll('main tbody, .chart-a11y-controls').forEach(element => element.replaceChildren());
  document.querySelectorAll('main .stat .v').forEach(element => { element.textContent = '-'; });
  document.querySelectorAll('main canvas').forEach(canvas => canvas.setAttribute('aria-label', 'No data.'));
  ['eventsCount', 'httpWindow', 'perf'].forEach(id => { $('#'+id).textContent = ''; });
  $('#hkpiVisitsLabel').textContent = 'Visits';
  showWarn('');
}

function describeChart(canvasId, title, labels, values, formatter = fmtNum) {
  const details = labels.slice(0, 20).map((label, index) => `${label}: ${formatter(values[index])}`);
  $('#'+canvasId).setAttribute('aria-label', details.length ? `${title}. ${details.join('; ')}` : `${title}. No data.`);
}

// Re-rendering replaces the control that was just activated. Give the focus back to its successor, so
// that keyboard users can toggle several values without starting over from the top of the page.
function renderKeepingFocus(container, render) {
  const focusedKey = container.contains(document.activeElement) ? document.activeElement.dataset.key : undefined;
  render();
  if (focusedKey === undefined) return;
  [...container.querySelectorAll('[data-key]')].find(element => element.dataset.key === focusedKey)?.focus();
}

function renderChartControls(canvasId, labels, values, onPick, active) {
  const container = $('#'+canvasId+'Controls');
  if (!container || !onPick) return;
  renderKeepingFocus(container, () => {
    container.replaceChildren(...labels.flatMap((label, index) =>
      isFilterable(label) ? [chartControl(label, values[index], onPick, active)] : []));
  });
}

function chartControl(label, value, onPick, active) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'chip';
  button.dataset.key = label;
  button.textContent = `${label} (${fmtNum(value)})`;
  button.setAttribute('aria-pressed', String(active?.has(label) || false));
  button.addEventListener('click', () => onPick(label));
  return button;
}

function barChart(canvasId, labels, values, colors, onPick, active) {
  destroyChart(canvasId);
  describeChart(canvasId, 'Bar chart', labels, values);
  renderChartControls(canvasId, labels, values, onPick, active);
  const chart = new Chart($('#'+canvasId), {
    type: 'bar',
    data: { labels, datasets: [{ data: values, backgroundColor: colors || PALETTE, borderWidth: 0 }] },
    options: {
      indexAxis: 'y',
      plugins: { legend: { display: false } },
      scales: { x: { ticks: { color: '#8a93a6' } }, y: { ticks: { color: '#e6e8ee' } } },
      maintainAspectRatio: false,
      onClick: onPick ? (_evt, els) => {
        if (els.length) onPick(chart.data.labels[els[0].index]);
      } : undefined,
      onHover: onPick ? (evt, els) => {
        const native = evt.native; if (!native) return;
        const canvas = native.target;
        let cursor = els.length ? 'pointer' : '';
        if (!els.length) {
          const area = chart.chartArea;
          const rect = canvas.getBoundingClientRect();
          const x = native.clientX - rect.left;
          const y = native.clientY - rect.top;
          if (x < area.left && y >= area.top && y <= area.bottom) cursor = 'pointer';
        }
        canvas.style.cursor = cursor;
      } : undefined,
    }
  });
  state.charts[canvasId] = chart;
  if (onPick) {
    // Native click listener for the tick label area (Chart.js onClick is unreliable here)
    const canvas = chart.canvas;
    // destroyChart() removes this listener again — otherwise each redraw would stack
    // another handler that still closes over a stale chart (with stale labels from a
    // previous zone/filter), causing flicker and unrelated values being toggled.
    const handler = (e) => {
      const rect = canvas.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      const area = chart.chartArea;
      const lbls = chart.data.labels;
      if (!lbls || !lbls.length) return;
      if (x >= area.left) return; // clicks inside chart area are handled by Chart.js onClick
      if (y < area.top || y > area.bottom) return;
      const slot = (area.bottom - area.top) / lbls.length;
      const idx = Math.floor((y - area.top) / slot);
      if (idx >= 0 && idx < lbls.length) onPick(lbls[idx]);
    };
    canvas._tickClickHandler = handler;
    canvas.addEventListener('click', handler);
  }
}

function doughnut(canvasId, labels, values, colors) {
  destroyChart(canvasId);
  describeChart(canvasId, 'Doughnut chart', labels, values);
  state.charts[canvasId] = new Chart($('#'+canvasId), {
    type: 'doughnut',
    data: { labels, datasets: [{ data: values, backgroundColor: colors, borderColor: '#171a21', borderWidth: 2 }] },
    options: { plugins: { legend: { position: 'bottom', labels: { color: '#e6e8ee' } } }, maintainAspectRatio: false }
  });
}

function timeStepMs(dim) {
  return dim === 'date' ? 86400000 : (dim === 'datetimeMinute' ? 60000 : 3600000);
}

function timeBuckets(range, dim, timestamps) {
  const snapshot = state.queryWindows[state.tab];
  const sinceMs = Date.parse(range?.effectiveSince ?? snapshot?.since);
  const untilMs = Date.parse(range?.effectiveUntil ?? snapshot?.until);
  const available = timestamps.map(value => Date.parse(value)).filter(Number.isFinite);
  const start = Number.isFinite(sinceMs) ? sinceMs : Math.min(...available);
  const end = Number.isFinite(untilMs) ? untilMs : Math.max(...available);
  if (!Number.isFinite(start) || !Number.isFinite(end) || start > end) return [];
  const step = timeStepMs(dim);
  const slots = [];
  for (let timestamp = Math.floor(start / step) * step; timestamp <= end; timestamp += step) slots.push(timestamp);
  return slots;
}

function completeTimeSeries(series, dim, range, empty) {
  const step = timeStepMs(dim);
  const byTime = new Map(series.map(point => [Math.floor(Date.parse(point.t) / step) * step, point]));
  return timeBuckets(range, dim, series.map(point => point.t)).map(timestamp => ({
    ...empty, ...byTime.get(timestamp), t: new Date(timestamp).toISOString(),
  }));
}

function timeSeries(canvasId, series, range) {
  destroyChart(canvasId);
  // pivot to per-action
  const hours = timeBuckets(range, 'datetimeHour', series.map(point => point.hour));
  const actions = [...new Set(series.map(s => s.action))];
  describeChart(canvasId, 'Sampled WAF rows by action over time', actions,
    actions.map(action => series.filter(point => point.action === action).reduce((sum, point) => sum + point.count, 0)));
  const datasets = actions.map(action => {
    const counts = new Map(series.filter(point => point.action === action).map(point => [Date.parse(point.hour), point.count]));
    return {
      label: action,
      data: hours.map(timestamp => counts.get(timestamp) ?? 0),
      backgroundColor: ACTION_COLOR[action] || '#888',
      borderColor: ACTION_COLOR[action] || '#888',
      stack: 's',
    };
  });
  state.charts[canvasId] = new Chart($('#'+canvasId), {
    type: 'bar',
    data: { labels: hours.map(timestamp => fmtTimeLabel(new Date(timestamp).toISOString(), 'datetimeHour')), datasets },
    options: { plugins: { legend: { labels: { color: '#e6e8ee' } } }, scales: { x: { stacked: true, ticks: { color: '#8a93a6' } }, y: { stacked: true, ticks: { color: '#8a93a6' } } }, maintainAspectRatio: false }
  });
}

function truncateText(text, max) {
  return text.length > max ? text.slice(0, max) + '…' : text;
}

const FACET_TABLES = {
  rule: { table: '#tblRules', input: 'ruleFilter', limit: 30, cells: r => `<td>${escapeHtml(r.key)}</td>` },
  path: { table: '#tblPaths', input: 'pathFilter', limit: 50, cells: r => textCell(r.key, 100) },
  asn: { table: '#tblAsn', input: 'asnFilter', limit: 50, cells: r => `<td>AS${escapeHtml(r.key)}</td>${textCell(r.label || '', 60)}` },
  ua: { table: '#tblUa', input: 'uaFilter', limit: 50, cells: r => textCell(r.key, 120) },
};

function textCell(text, max) {
  return `<td title="${escapeHtml(text)}">${escapeHtml(truncateText(text, max))}</td>`;
}

// One table whose rows toggle a filter value. Rows without a filterable value stay plain text.
function renderFacetTable(name, rows) {
  const { table, input, limit, cells } = FACET_TABLES[name];
  const active = parseFilterSet(input);
  const tbody = $(table + ' tbody');
  renderKeepingFocus(tbody, () => {
    tbody.innerHTML = rows.slice(0, limit).map(r => {
      const content = `${cells(r)}<td class="num">${fmtNum(r.count)}</td>`;
      const cls = active.has(r.key) ? 'active' : (active.size ? 'inactive' : '');
      if (!isFilterable(r.key)) return `<tr class="${cls}">${content}</tr>`;
      const key = escapeHtml(r.key);
      return `<tr class="row-toggle ${cls}" data-key="${key}" data-${name}="${key}" role="button" tabindex="0" aria-pressed="${active.has(r.key)}">${content}</tr>`;
    }).join('');
  });
  tbody.querySelectorAll('.row-toggle').forEach(tr => {
    const activate = () => toggleFilter(input, tr.dataset.key);
    tr.addEventListener('click', activate);
    tr.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        activate();
      }
    });
  });
}

function renderEvents(events, total) {
  $('#eventsCount').textContent = total > events.length
    ? `(latest ${fmtNum(events.length)} of ${fmtNum(total)})`
    : `(${fmtNum(events.length)})`;
  const tbody = $('#tblEvents tbody');
  tbody.innerHTML = events.map(e => `
    <tr>
      <td>${escapeHtml((e.datetime||'').replace('T',' ').slice(0,19))}</td>
      <td><span class="badge b-${escapeHtml(e.action||'')}">${escapeHtml(e.action||'')}</span></td>
      <td>${escapeHtml(e.source||'')}</td>
      <td>${escapeHtml(e.clientCountryName||'')}</td>
      <td>${escapeHtml(e.clientIP||'')}</td>
      <td title="${escapeHtml(e.clientASNDescription||'')}">AS${escapeHtml(e.clientAsn ?? 0)}</td>
      <td>${escapeHtml(e.clientRequestHTTPHost||'')}</td>
      ${textCell(e.clientRequestPath||'', 60)}
      <td>${escapeHtml(e.clientRequestHTTPMethodName||'')}</td>
      <td>${escapeHtml(e.ruleId||'')}</td>
      <td>${escapeHtml(e.rayName||'')}</td>
    </tr>
  `).join('');
}

function escapeHtml(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function loadZones() {
  const seq = ++zonesSeq;
  ++rangeSeq;
  ++loadSeq;
  const acc = $('#account').value;
  clearDashboard();
  $('#zone').replaceChildren();
  ['zone', 'range', 'refresh', 'exportCsv'].forEach(id => { $('#'+id).disabled = true; });
  if (!acc) return;
  showError('');
  try {
    const { zones } = await api('/api/zones?account=' + encodeURIComponent(acc));
    if (seq !== zonesSeq || $('#account').value !== acc) return;
    if (!zones.length) { showError('Account has no zones, or the token is missing Zone: Read.'); return; }
    $('#zone').innerHTML = zones.map(z => `<option value="${escapeHtml(z.id)}">${escapeHtml(z.name)} (${escapeHtml(z.plan||'?')})</option>`).join('');
    $('#zone').disabled = false;
    $('#range').disabled = false;
    await applyTabRangeAndLoad();
  } catch (e) { if (seq === zonesSeq) showError(e.message); }
}

function updateExportButton() {
  $('#exportCsv').disabled = !$('#zone').value || state.exporting || state.wafLoading;
}

async function load(refreshWindow = true) {
  if (!$('#zone').value) return;
  const seq = ++loadSeq;
  if (refreshWindow) delete state.queryWindows.waf;
  showError(''); showWarn(''); $('#refresh').disabled = true;
  state.wafLoading = true;
  updateExportButton();
  updateFiltersBadge();
  const t0 = performance.now();
  try {
    const q = buildQuery();
    const summary = await api('/api/stats?'+q);
    if (seq !== loadSeq) return; // superseded by a newer load()
    showTiming(t0, summary.cache);
    if (summary.range && summary.range.maxRangeSeconds) {
      const key = $('#account').value + '|' + $('#zone').value;
      const maxH = Math.max(1, Math.floor(summary.range.maxRangeSeconds / 3600));
      if (summary.range.limitSource === 'cloudflare') state.wafLimits[key] = maxH;
      setRangeOptions(maxH, $('#range').value);
    }

    // KPIs
    const total = summary.byAction.reduce((s, r) => s + r.count, 0);
    const get = (k) => summary.byAction.find(r => r.key === k)?.count || 0;
    $('#kpiTotal').textContent = total.toLocaleString('en-US');
    $('#kpiBlock').textContent = get('block').toLocaleString('en-US');
    $('#kpiChallenge').textContent = (get('managed_challenge')+get('jschallenge')+get('challenge')).toLocaleString('en-US');
    $('#kpiAllow').textContent = (get('allow')+get('log')).toLocaleString('en-US');

    timeSeries('chartSeries', summary.series, summary.range);
    doughnut('chartAction', summary.byAction.map(r=>r.key), summary.byAction.map(r=>r.count),
      summary.byAction.map(r => ACTION_COLOR[r.key] || '#888'));
    const countryKeys = summary.byCountry.slice(0,15).map(r=>r.key);
    const activeCountry = parseFilterSet('countryFilter');
    barChart('chartCountry', countryKeys, summary.byCountry.slice(0,15).map(r=>r.count),
      barColors(countryKeys, activeCountry, '#3498db'), (label) => toggleFilter('countryFilter', label), activeCountry);
    const hostKeys = summary.byHost.slice(0,15).map(r=>r.key);
    const activeHost = parseFilterSet('hostFilter');
    barChart('chartHost', hostKeys, summary.byHost.slice(0,15).map(r=>r.count),
      barColors(hostKeys, activeHost, '#3498db'), (label) => toggleFilter('hostFilter', label), activeHost);
    doughnut('chartSource', summary.bySource.map(r=>r.key), summary.bySource.map(r=>r.count), PALETTE);
    renderFacetTable('rule', summary.byRule || []);
    renderFacetTable('path', summary.byPath || []);
    renderFacetTable('asn', summary.byAsn || []);
    renderFacetTable('ua', summary.byUserAgent || []);
    renderEvents(summary.events || [], total);
    showWarn(notes(
      'Cloudflare may adaptively sample WAF event logs. Counts show returned log rows, not estimated event totals.',
      summary.sampling?.rowLimitReached &&
        `The response also reached its ${fmtNum(summary.sampledRows)}-row limit, so older sampled rows are omitted.`,
      summary.range?.clamped &&
        `Range limited to the most recent ${fmtDuration(summary.range.effectiveSeconds)} for this zone.`,
      summary.range?.limitSource === 'fallback' &&
        'The zone limit lookup was unavailable; the requested range was sent unchanged.',
      incompleteAccountsNote(),
    ));
  } catch (e) {
    if (seq === loadSeq) { clearDashboard(); showError(e.message); }
  } finally {
    if (seq === loadSeq) { $('#refresh').disabled = false; state.wafLoading = false; updateExportButton(); }
  }
}

// ── HTTP Traffic tab ────────────────────────────────────────────────────────
const STATUS_COLOR = { '2xx':'#2ecc71', '3xx':'#3498db', '4xx':'#f1c40f', '5xx':'#e74c3c', 'other':'#9b59b6' };

function fmtNum(n) { return Math.round(n || 0).toLocaleString('en-US'); }
function fmtBytes(n) {
  n = Number(n) || 0;
  const u = ['B','KB','MB','GB','TB','PB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(n >= 10 ? 0 : 1)) + ' ' + u[i];
}
function fmtDuration(secs) {
  secs = Number(secs) || 0;
  if (secs >= 48 * 3600) return Math.round(secs / 86400) + ' days';
  const h = Math.max(1, Math.round(secs / 3600));
  return h + (h === 1 ? ' hour' : ' hours');
}
function fmtTimeLabel(t, dim) {
  const s = String(t || '');
  if (dim === 'date') return s.slice(5, 10);
  return dim === 'datetimeMinute' ? s.slice(11, 16) : s.replace('T', ' ').slice(5, 16);
}
function statusClass(code) {
  const n = Number(code);
  if (n >= 200 && n < 300) return '2xx';
  if (n >= 300 && n < 400) return '3xx';
  if (n >= 400 && n < 500) return '4xx';
  if (n >= 500 && n < 600) return '5xx';
  return 'other';
}
function togglePanel(id, show) { const el = $('#'+id); if (el) el.style.display = show ? '' : 'none'; }

// Re-flow the HTTP breakdown panels by view. Short (adaptive) view keeps the document order: two rows
// of thirds, then paths and status codes as halves. Long (roll-up) view — where hostnames, paths and
// performance are hidden — arranges the remaining breakdowns into two rows of thirds, reordering via
// CSS `order` so "status codes" sits next to top countries + cache (col classes keep it responsive).
function layoutHttpPanels(long) {
  const set = (id, cols, order) => {
    const el = $('#' + id); if (!el) return;
    el.classList.remove('col-3', 'col-4', 'col-6', 'col-8', 'col-12');
    el.classList.add('col-' + cols);
    el.style.order = order == null ? '' : String(order);
  };
  if (long) {
    set('panelHttpCountry', 4, 1);
    set('panelHttpCache', 4, 2);
    set('panelHttpStatusCodes', 4, 3);
    set('panelHttpContentType', 4, 4);
    set('panelHttpVersion', 4, 5);
    set('panelHttpStatusClass', 4, 6);
  } else {
    set('panelHttpCountry', 4, null);
    set('panelHttpHost', 4, null);
    set('panelHttpContentType', 4, null);
    set('panelHttpCache', 4, null);
    set('panelHttpVersion', 4, null);
    set('panelHttpStatusClass', 4, null);
    set('panelHttpPath', 6, null);
    set('panelHttpStatusCodes', 6, null);
  }
}

function comboChart(canvasId, labels, bars, line, barLabel, lineLabel) {
  destroyChart(canvasId);
  const barTotal = bars.reduce((sum, value) => sum + (Number(value) || 0), 0);
  const lineTotal = line.reduce((sum, value) => sum + (Number(value) || 0), 0);
  $('#'+canvasId).setAttribute('aria-label', `${barLabel}: ${fmtNum(barTotal)}. ${lineLabel}: ${fmtBytes(lineTotal)}.`);
  state.charts[canvasId] = new Chart($('#'+canvasId), {
    data: { labels, datasets: [
      { type:'bar', label:barLabel, data:bars, backgroundColor:'#3498db', borderWidth:0, yAxisID:'y', order:2 },
      { type:'line', label:lineLabel, data:line, borderColor:'#f6821f', backgroundColor:'#f6821f', tension:.3, pointRadius:0, borderWidth:2, yAxisID:'y1', order:1 },
    ]},
    options: {
      maintainAspectRatio:false,
      interaction:{ mode:'index', intersect:false },
      plugins:{ legend:{ labels:{ color:'#e6e8ee' } },
        tooltip:{ callbacks:{ label:(c)=> c.dataset.yAxisID==='y1' ? `${c.dataset.label}: ${fmtBytes(c.parsed.y)}` : `${c.dataset.label}: ${fmtNum(c.parsed.y)}` } } },
      scales:{
        x:{ ticks:{ color:'#8a93a6', maxRotation:0, autoSkip:true, maxTicksLimit:12 }, grid:{ color:'#262b36' } },
        y:{ position:'left', beginAtZero:true, ticks:{ color:'#8a93a6' }, grid:{ color:'#262b36' } },
        y1:{ position:'right', beginAtZero:true, ticks:{ color:'#8a93a6', callback:(v)=>fmtBytes(v) }, grid:{ display:false } },
      }
    }
  });
}

function perfChart(canvasId, series, dim, range) {
  destroyChart(canvasId);
  series = completeTimeSeries(series, dim, range, { originMs: null, ttfbMs: null });
  const labels = series.map(s => fmtTimeLabel(s.t, dim));
  const available = series.filter(point => point.originMs != null || point.ttfbMs != null);
  $('#'+canvasId).setAttribute('aria-label', available.length
    ? `Performance chart with ${available.length} time points.`
    : 'Performance chart. No timing data.');
  state.charts[canvasId] = new Chart($('#'+canvasId), {
    type:'line',
    data:{ labels, datasets:[
      { label:'Origin response (ms)', data:series.map(s=>s.originMs), borderColor:'#e67e22', backgroundColor:'#e67e22', tension:.3, pointRadius:2, borderWidth:2, spanGaps:false },
      { label:'Edge TTFB (ms)', data:series.map(s=>s.ttfbMs), borderColor:'#3498db', backgroundColor:'#3498db', tension:.3, pointRadius:2, borderWidth:2, spanGaps:false },
    ]},
    options:{ maintainAspectRatio:false, plugins:{ legend:{ labels:{ color:'#e6e8ee' } } },
      scales:{ x:{ ticks:{ color:'#8a93a6', maxRotation:0, autoSkip:true, maxTicksLimit:12 }, grid:{ color:'#262b36' } }, y:{ beginAtZero:true, ticks:{ color:'#8a93a6' }, grid:{ color:'#262b36' } } } }
  });
}

function renderHttpStatusDoughnut(byStatus) {
  const m = new Map();
  for (const r of byStatus) { const c = statusClass(r.key); m.set(c, (m.get(c)||0) + r.requests); }
  const order = ['2xx','3xx','4xx','5xx','other'];
  const labels = order.filter(k => m.has(k));
  doughnut('chartHttpStatus', labels, labels.map(k=>m.get(k)), labels.map(k=>STATUS_COLOR[k]));
}

function renderHttpPaths(rows) {
  $('#tblHttpPaths tbody').innerHTML = rows.slice(0, 50).map(r =>
    `<tr>${textCell(r.key, 100)}<td class="num">${fmtNum(r.requests)}</td><td class="num">${fmtBytes(r.bytes)}</td></tr>`
  ).join('');
}

function renderHttpStatusTable(rows) {
  const sorted = [...rows].sort((a,b) => b.requests - a.requests);
  $('#tblHttpStatus tbody').innerHTML = sorted.slice(0, 30).map(r =>
    `<tr><td><span class="badge b-status-${statusClass(r.key)}">${escapeHtml(String(r.key))}</span></td><td class="num">${fmtNum(r.requests)}</td></tr>`
  ).join('');
}

async function loadHttp() {
  if (!$('#zone').value) return;
  const seq = ++loadSeq;
  delete state.queryWindows.http;
  showError(''); showWarn(''); $('#refresh').disabled = true;
  const t0 = performance.now();
  try {
    const d = await api('/api/http-stats?' + buildBaseQuery());
    if (seq !== loadSeq) return; // superseded by a newer load
    showTiming(t0, d.cache);
    if (d.range && d.range.maxRangeSeconds) {
      const key = $('#account').value + '|' + $('#zone').value;
      const maxH = Math.max(1, Math.floor(d.range.maxRangeSeconds / 3600));
      state.httpLimits[key] = maxH;
      setRangeOptions(maxH, $('#range').value);
    }
    $('#httpWindow').textContent = d.range?.calendarDays
      ? `· ${d.range.calendarDays} calendar days`
      : (d.range?.effectiveSeconds ? '· last ' + fmtDuration(d.range.effectiveSeconds) : '');
    layoutHttpPanels(d.dataset && d.dataset !== 'adaptive');

    $('#hkpiReq').textContent = fmtNum(d.totals.requests);
    $('#hkpiBytes').textContent = fmtBytes(d.totals.bytes);
    const usesUniqueIps = d.totals.visits == null;
    $('#hkpiVisitsLabel').textContent = usesUniqueIps ? 'Unique IPs' : 'Visits';
    const visitorValue = usesUniqueIps ? d.totals.uniqueIps : d.totals.visits;
    $('#hkpiVisits').textContent = visitorValue == null ? '—' : fmtNum(visitorValue);
    $('#hkpiCached').textContent = (d.totals.cachedPct == null) ? '—' : d.totals.cachedPct.toFixed(0) + '%';

    const series = completeTimeSeries(d.series, d.timeDim, d.range, { requests: 0, bytes: 0 });
    const labels = series.map(point => fmtTimeLabel(point.t, d.timeDim));
    comboChart('chartHttpSeries', labels, series.map(point=>point.requests), series.map(point=>point.bytes), 'Requests', 'Data transfer');

    renderHttpStatusDoughnut(d.byStatus || []);

    togglePanel('panelHttpCountry', (d.byCountry || []).length);
    if ((d.byCountry || []).length) {
      const cKeys = d.byCountry.slice(0,15).map(r => r.key || '?');
      barChart('chartHttpCountry', cKeys, d.byCountry.slice(0,15).map(r=>r.requests), cKeys.map(()=>'#3498db'));
    }
    togglePanel('panelHttpHost', (d.byHost || []).length);
    if ((d.byHost || []).length) {
      const hKeys = d.byHost.slice(0,15).map(r => r.key || '?');
      barChart('chartHttpHost', hKeys, d.byHost.slice(0,15).map(r=>r.requests), hKeys.map(()=>'#2ecc71'));
    }

    togglePanel('panelHttpCache', d.byCacheStatus && d.byCacheStatus.length);
    if (d.byCacheStatus && d.byCacheStatus.length)
      doughnut('chartHttpCache', d.byCacheStatus.map(r=>r.key), d.byCacheStatus.map(r=>r.requests), d.byCacheStatus.map((_,i)=>PALETTE[i%PALETTE.length]));
    togglePanel('panelHttpContentType', d.byContentType && d.byContentType.length);
    if (d.byContentType && d.byContentType.length)
      doughnut('chartHttpContentType', d.byContentType.slice(0,8).map(r=>r.key), d.byContentType.slice(0,8).map(r=>r.requests), PALETTE);
    togglePanel('panelHttpVersion', d.byHttpVersion && d.byHttpVersion.length);
    if (d.byHttpVersion && d.byHttpVersion.length)
      doughnut('chartHttpVersion', d.byHttpVersion.map(r=>r.key), d.byHttpVersion.map(r=>r.requests), PALETTE);

    togglePanel('panelHttpPath', (d.byPath || []).length);
    if ((d.byPath || []).length) renderHttpPaths(d.byPath);
    renderHttpStatusTable(d.byStatus || []);

    togglePanel('panelHttpPerf', !!d.perf);
    if (d.perf) {
      $('#hkpiOrigin').textContent = d.perf.originMs == null ? '—' : Math.round(d.perf.originMs) + ' ms';
      $('#hkpiTtfb').textContent = d.perf.ttfbMs == null ? '—' : Math.round(d.perf.ttfbMs) + ' ms';
      perfChart('chartHttpPerf', d.perf.series || [], d.timeDim, d.range);
    }

    showWarn(notes(
      d.range?.clamped &&
        `Range limited to the most recent ${fmtDuration(d.range.effectiveSeconds)} (plan limit for this zone).`,
      d.dataset && d.dataset !== 'adaptive' &&
        `Long-range view uses Cloudflare’s ${d.dataset === 'daily' ? 'daily calendar-day' : 'hourly'} roll-up. The visitor KPI is globally aggregated Unique IPs; Top paths, Top hostnames and Edge performance aren’t available at this range.`,
      !d.series.length && 'No HTTP traffic in the selected range for this zone.',
      incompleteAccountsNote(),
    ));
  } catch (e) {
    if (seq === loadSeq) { clearDashboard(); showError(e.message); }
  } finally { if (seq === loadSeq) $('#refresh').disabled = false; }
}

// ── Tab routing ─────────────────────────────────────────────────────────────
function loadActive() { return state.tab === 'http' ? loadHttp() : load(); }
// The range dropdown is shared by both tabs. WAF options come from the per-zone Settings endpoint;
// HTTP starts generous and is refined from the range metadata returned with the first stats load.
const RANGE_OPTIONS = [
  { h: 1, l: '1 h' }, { h: 6, l: '6 h' }, { h: 24, l: '24 h' },
  { h: 72, l: '3 d' }, { h: 168, l: '7 d' }, { h: 336, l: '14 d' }, { h: 720, l: '30 d' },
];
const WAF_FALLBACK_MAX_H = 720;

function setRangeOptions(maxHours, preferValue) {
  const opts = RANGE_OPTIONS.filter(o => o.h <= maxHours);
  if (!opts.length) opts.push(RANGE_OPTIONS[2]); // safety net: always offer at least 24 h
  const sel = $('#range');
  const want = String(preferValue ?? sel.value ?? '24');
  sel.innerHTML = opts.map(o => `<option value="${o.h}">${o.l}</option>`).join('');
  const valid = opts.some(o => String(o.h) === want);
  sel.value = valid ? want : String(opts[opts.length - 1].h);
  state.rangeSel[state.tab] = sel.value;
  sel.title = state.tab === 'http'
    ? `HTTP analytics for this zone reaches back up to ${opts[opts.length - 1].l}`
    : `WAF events for this zone reach back up to ${opts[opts.length - 1].l}`;
}

// HTTP data is retained well beyond the 24 h WAF cap, so when the Settings lookup can't pin an exact
// limit we still offer the full set (the backend clamps the actual query to what the plan allows).
const HTTP_FALLBACK_MAX_H = 720; // 30 d
async function fetchWafLimits(acc, zone) {
  if (!acc || !zone) return WAF_FALLBACK_MAX_H;
  const key = acc + '|' + zone;
  if (state.wafLimits[key] != null) return state.wafLimits[key];
  let h = WAF_FALLBACK_MAX_H;
  try {
    const s = await api('/api/waf-settings?account=' + encodeURIComponent(acc) + '&zone=' + encodeURIComponent(zone));
    const secs = Number(s.maxRangeSeconds) || 0;
    if (secs >= 3600) h = Math.max(1, Math.floor(secs / 3600));
    if (s.source === 'cloudflare') state.wafLimits[key] = h;
  } catch { /* keep the generous, non-sticky fallback */ }
  return h;
}

// Rebuild the range dropdown for the active tab (HTTP needs an async limits lookup), then load.
async function applyTabRangeAndLoad() {
  const seq = ++rangeSeq;
  ++loadSeq;
  const tab = state.tab;
  const acc = $('#account').value;
  const zone = $('#zone').value;
  clearDashboard();
  $('#refresh').disabled = true;
  state.wafLoading = true; // until the load that follows has finished
  updateExportButton();
  if (!acc || !zone) return;
  if (tab === 'http') {
    const key = acc + '|' + zone;
    setRangeOptions(state.httpLimits[key] || HTTP_FALLBACK_MAX_H, state.rangeSel.http);
  } else {
    const maxH = await fetchWafLimits(acc, zone);
    if (seq !== rangeSeq || state.tab !== tab || $('#account').value !== acc || $('#zone').value !== zone) return;
    setRangeOptions(maxH, state.rangeSel.waf);
  }
  if (seq !== rangeSeq || state.tab !== tab || $('#account').value !== acc || $('#zone').value !== zone) return;
  return loadActive();
}
function setTab(tab) {
  if (state.tab === tab) return;
  ++loadSeq;
  state.tab = tab;
  document.querySelectorAll('#tabs .tab').forEach(b => {
    const selected = b.dataset.tab === tab;
    b.classList.toggle('active', selected);
    b.setAttribute('aria-selected', String(selected));
    b.tabIndex = selected ? 0 : -1;
  });
  const isHttp = tab === 'http';
  $('#view-waf').hidden = isHttp;
  $('#view-http').hidden = !isHttp;
  // WAF-only header controls (action chips, filters, Clear/Export) make no sense on the HTTP tab.
  ['wafActions','filtersDetails','wafControls'].forEach(id => { const el = $('#'+id); if (el) el.style.display = isHttp ? 'none' : ''; });
  // Without a zone nothing is loaded, and the error still explains why the dashboard is empty.
  if ($('#zone').value) showError('');
  showWarn(''); $('#perf').textContent = '';
  applyTabRangeAndLoad();
}

// ── CSV export ──────────────────────────────────────────────────────────────
function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function exportCsv() {
  const zone = $('#zone').value;
  if (!zone || state.exporting) return;
  state.exporting = true;
  updateExportButton();
  showError('');
  try {
    const r = await apiFetch('/api/export.csv?' + buildQuery());
    const blob = await r.blob();
    const filename = (r.headers.get('content-disposition') || '').match(/filename="?([^"]+)"?/i)?.[1];
    saveBlob(blob, filename || 'waf-export.csv');
    if (r.headers.get('x-truncated') === '1' && $('#zone').value === zone) {
      const note = `The CSV export reached its ${fmtNum(r.headers.get('x-event-count'))}-row limit, so older rows are missing from the file.`;
      const shown = $('#warn').textContent;
      if (!shown.includes(note)) showWarn(notes(shown, note));
    }
  } catch (e) {
    showError('Export failed: ' + e.message);
  } finally {
    state.exporting = false;
    updateExportButton();
  }
}

// ── Startup ─────────────────────────────────────────────────────────────────
function clearFilters() {
  state.actions.clear();
  document.querySelectorAll('#actionChips .chip').forEach(c => {
    c.classList.remove('active');
    c.setAttribute('aria-pressed', 'false');
  });
  FILTER_INPUTS.forEach(id => { $('#'+id).value = ''; });
  updateFiltersBadge();
  load(false);
}

function bindControls() {
  document.querySelectorAll('#actionChips .chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const a = chip.dataset.action;
      if (state.actions.has(a)) state.actions.delete(a); else state.actions.add(a);
      chip.classList.toggle('active', state.actions.has(a));
      chip.setAttribute('aria-pressed', String(state.actions.has(a)));
    });
  });
  $('#refresh').addEventListener('click', loadActive);
  $('#exportCsv').addEventListener('click', exportCsv);
  $('#clearFilters').addEventListener('click', clearFilters);
  $('#account').addEventListener('change', loadZones);
  $('#zone').addEventListener('change', applyTabRangeAndLoad);
  $('#range').addEventListener('change', () => {
    ++rangeSeq;
    state.rangeSel[state.tab] = $('#range').value;
    clearDashboard();
    loadActive();
  });
  const tabs = [...document.querySelectorAll('#tabs .tab')];
  tabs.forEach((button, index) => {
    button.addEventListener('click', () => setTab(button.dataset.tab));
    button.addEventListener('keydown', event => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      const direction = event.key === 'ArrowRight' ? 1 : -1;
      const next = tabs[(index + direction + tabs.length) % tabs.length];
      setTab(next.dataset.tab);
      next.focus();
    });
  });
}

async function init() {
  // Bound before the first request, so that the tabs keep working even when the lookup fails.
  bindControls();
  try {
    const { accounts, incomplete } = await api('/api/accounts');
    state.incompleteAccounts = incomplete || [];
    if (!accounts.length) {
      showError(state.incompleteAccounts.length
        ? `No usable account. ${incompleteAccountsNote()}`
        : 'No accounts configured — set CFACC_<ID>_LABEL, _ACCOUNT, _TOKEN as Worker secrets.');
      return;
    }
    $('#account').innerHTML = accounts.map(a => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.label)}</option>`).join('');
    await loadZones();
  } catch (e) { showError(e.message); }
}
init();
