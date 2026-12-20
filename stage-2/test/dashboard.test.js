import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { ExposureStore } from '../src/store.js';
import { createAppServer } from '../src/server.js';

async function startServer(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return `http://127.0.0.1:${addr.port}`;
}

async function apiReq(baseUrl, method, path, { token, idemKey, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (idemKey) headers['Idempotency-Key'] = idemKey;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(baseUrl + path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text, json: text ? JSON.parse(text) : null };
}

/**
 * Minimal standard DOM implementation for executing the dashboard's inline <script>
 * directly against the live HTTP server without external dependencies.
 */
class MiniElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.attributes = new Map();
    this.children = [];
    this.parentNode = null;
    this.textContent = '';
    this.value = '';
    this.className = '';
    this.listeners = new Map();
  }
  setAttribute(name, val) {
    this.attributes.set(name, String(val));
    if (name === 'class') this.className = String(val);
    if (name === 'value') this.value = String(val);
  }
  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }
  get id() {
    return this.getAttribute('id') || '';
  }
  set id(v) {
    this.setAttribute('id', v);
  }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    for (const c of this.children) c.parentNode = null;
    this.children = [];
    for (const n of nodes) this.appendChild(n);
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatchEvent(type, ev = {}) {
    const fns = this.listeners.get(type) || [];
    for (const fn of fns) fn(ev);
  }
  walk(fn) {
    fn(this);
    for (const c of this.children) c.walk(fn);
  }
}

function mountDashboardDom(html, baseUrl) {
  const root = new MiniElement('body');

  const tokenInput = new MiniElement('input');
  tokenInput.setAttribute('id', 'token-input');
  tokenInput.setAttribute('type', 'text');
  tokenInput.setAttribute('data-testid', 'dashboard-token');

  const ecoSelect = new MiniElement('select');
  ecoSelect.setAttribute('id', 'ecosystem-select');
  ecoSelect.setAttribute('data-testid', 'exposures-ecosystem');
  ecoSelect.value = '';
  for (const val of ['', 'plain', 'wren', 'heron', 'crane']) {
    const opt = new MiniElement('option');
    opt.setAttribute('value', val);
    ecoSelect.appendChild(opt);
  }

  const openBtn = new MiniElement('button');
  openBtn.setAttribute('data-testid', 'dashboard-open');
  const refreshBtn = new MiniElement('button');
  refreshBtn.setAttribute('data-testid', 'dashboard-refresh');
  const errorSlot = new MiniElement('div');
  errorSlot.setAttribute('id', 'error-slot');
  const fleetSlot = new MiniElement('div');
  fleetSlot.setAttribute('id', 'fleet-slot');

  for (const el of [tokenInput, ecoSelect, openBtn, refreshBtn, errorSlot, fleetSlot]) {
    root.appendChild(el);
  }

  const doc = {
    createElement: (tag) => new MiniElement(tag),
    getElementById: (id) => {
      let found = null;
      root.walk((n) => {
        if (!found && n.id === id) found = n;
      });
      return found;
    },
    querySelector: (sel) => {
      const m = /^\[data-testid="([^"]+)"\]$/.exec(sel);
      if (!m) return null;
      const target = m[1];
      let found = null;
      root.walk((n) => {
        if (!found && n.getAttribute('data-testid') === target) found = n;
      });
      return found;
    },
    queryAllByTestIdPrefix: (prefix) => {
      const out = [];
      root.walk((n) => {
        const tid = n.getAttribute('data-testid');
        if (tid && tid.startsWith(prefix)) out.push(n);
      });
      return out;
    },
  };

  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(scriptMatch, 'Dashboard HTML must contain an inline <script>');

  const fetchLog = [];
  const wrappedFetch = async (urlPath, opts) => {
    fetchLog.push(urlPath);
    assert.ok(urlPath.startsWith('/'), `Dashboard must only fetch relative same-origin URLs, got: ${urlPath}`);
    return fetch(baseUrl + urlPath, opts);
  };

  const ctx = vm.createContext({
    document: doc,
    fetch: wrappedFetch,
    Headers,
    Promise,
    encodeURIComponent,
    String,
    Array,
  });
  vm.runInContext(scriptMatch[1], ctx);

  return { doc, tokenInput, ecoSelect, openBtn, refreshBtn, fetchLog };
}

async function flushAsync() {
  for (let i = 0; i < 6; i++) {
    await new Promise((r) => setTimeout(r, 15));
  }
}

test('GET /dashboard: no auth, zero external hosts, safe DOM, full interactive contract + 50-row cap', async () => {
  const store = new ExposureStore(':memory:');
  const server = createAppServer(store);
  const base = await startServer(server);

  try {
    // 1. Served without auth as text/html; charset=utf-8, zero external hosts, no innerHTML
    const pageRes = await fetch(base + '/dashboard');
    assert.equal(pageRes.status, 200);
    assert.equal(pageRes.headers.get('content-type'), 'text/html; charset=utf-8');
    const html = await pageRes.text();
    assert.ok(!/https?:\/\//i.test(html), 'Dashboard HTML must not reference any external http/https URL');
    assert.ok(!/innerHTML/i.test(html), 'Dashboard script must not use innerHTML');
    assert.ok(/<input[^>]*type="text"[^>]*data-testid="dashboard-token"/.test(html));
    for (const opt of ['value=""', 'value="plain"', 'value="wren"', 'value="heron"', 'value="crane"']) {
      assert.ok(html.includes(opt), `Missing ecosystem select option ${opt}`);
    }

    // Seed backend with 60 exposures across ecosystems + exploited + overdue + open states
    const deployments = [];
    for (let i = 0; i < 30; i++) {
      deployments.push({
        deployment_id: `dep-${String(i).padStart(2, '0')}`,
        team_id: 't1',
        criticality: 2,
        windows: [0, 3],
      });
    }
    await apiReq(base, 'POST', '/_test/reset', {
      body: {
        feed_token: 'f-tok',
        scanner_token: 's-tok',
        ops_token: 'o-tok',
        teams: [{ team_id: 't1', token: 't1-tok' }],
        deployments,
      },
    });

    await apiReq(base, 'POST', '/releases', {
      token: 'f-tok',
      idemKey: 'r1',
      body: { ecosystem: 'heron', package: 'libz', version: '1.0', day: 0 },
    });
    await apiReq(base, 'POST', '/releases', {
      token: 'f-tok',
      idemKey: 'r2',
      body: { ecosystem: 'crane', package: 'openssl', version: '1.0~rc1', day: 0 },
    });
    await apiReq(base, 'POST', '/advisories', {
      token: 'f-tok',
      idemKey: 'a1',
      body: {
        advisory_id: 'ADV-1',
        ecosystem: 'heron',
        package: 'libz',
        ranges: [{ introduced: '1.0', fixed: null }],
        severity: 95, // fix_by = opened + 7
        likelihood: 100,
        day: 0,
      },
    });
    await apiReq(base, 'POST', '/advisories', {
      token: 'f-tok',
      idemKey: 'a2',
      body: {
        advisory_id: 'ADV-2',
        ecosystem: 'crane',
        package: 'openssl',
        ranges: [{ introduced: '1.0~rc1', fixed: null }],
        severity: 50, // fix_by = opened + 90
        likelihood: 100,
        day: 0,
      },
    });

    for (let i = 0; i < 30; i++) {
      await apiReq(base, 'POST', `/deployments/dep-${String(i).padStart(2, '0')}/scans`, {
        token: 's-tok',
        idemKey: `sc-${i}`,
        body: {
          day: 0,
          packages: [
            { ecosystem: 'heron', package: 'libz', version: '1.0' },
            { ecosystem: 'crane', package: 'openssl', version: '1.0~rc1' },
          ],
        },
      });
    }
    // Advance day to 10 so ADV-1 (fix_by=7) is overdue!
    await apiReq(base, 'POST', '/releases', {
      token: 'f-tok',
      idemKey: 'r-day10',
      body: { ecosystem: 'plain', package: 'noop', version: '1.0.0', day: 10 },
    });

    // Mount dashboard DOM and run script
    const ui = mountDashboardDom(html, base);

    // 2. Initial state: no error, no summary-*, no exposure-*
    assert.equal(ui.doc.querySelector('[data-testid="dashboard-error"]'), null);
    assert.equal(ui.doc.queryAllByTestIdPrefix('summary-').length, 0);
    assert.equal(ui.doc.queryAllByTestIdPrefix('exposure-').length, 0);

    // 3. Team token (non-ops) -> error shown, no fleet shown
    ui.tokenInput.value = 't1-tok';
    ui.openBtn.dispatchEvent('click');
    await flushAsync();
    const errEl = ui.doc.querySelector('[data-testid="dashboard-error"]');
    assert.ok(errEl && errEl.textContent.length > 0);
    assert.equal(ui.doc.queryAllByTestIdPrefix('summary-').length, 0);
    assert.equal(ui.doc.queryAllByTestIdPrefix('exposure-').length, 0);

    // 4. Valid ops token -> error gone, summary exact decimal integers, exposures has EXACTLY 50 direct children
    ui.tokenInput.value = 'o-tok';
    ui.openBtn.dispatchEvent('click');
    await flushAsync();
    assert.equal(ui.doc.querySelector('[data-testid="dashboard-error"]'), null);
    assert.equal(ui.doc.querySelector('[data-testid="summary-day"]').textContent, '10');
    assert.equal(ui.doc.querySelector('[data-testid="summary-open-exposures"]').textContent, '60');
    assert.equal(ui.doc.querySelector('[data-testid="summary-overdue"]').textContent, '30');
    assert.equal(ui.doc.querySelector('[data-testid="summary-exploited-open"]').textContent, '0');
    assert.equal(ui.doc.querySelector('[data-testid="summary-risk"]').textContent, String(30 * (2 * 95 * 5) + 30 * (2 * 50)));

    const exposuresContainer = ui.doc.querySelector('[data-testid="exposures"]');
    assert.equal(exposuresContainer.children.length, 50);
    assert.equal(exposuresContainer.children[0].getAttribute('data-testid'), 'exposure-dep-00/ADV-1');
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-1-package"]').textContent, 'heron libz');
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-1-version"]').textContent, '1.0');
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-1-due"]').textContent, '7');
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-1-state"]').textContent, 'overdue');
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-2-package"]').textContent, 'crane openssl');
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-2-state"]').textContent, 'open');

    // 5. Filter by ecosystem = "heron" -> 30 heron rows only
    ui.ecoSelect.value = 'heron';
    ui.ecoSelect.dispatchEvent('change');
    await flushAsync();
    const heronRows = ui.doc.querySelector('[data-testid="exposures"]').children;
    assert.equal(heronRows.length, 30);
    assert.equal(heronRows[0].getAttribute('data-testid'), 'exposure-dep-00/ADV-1');

    // 6. Mark ADV-1 exploited on backend and click dashboard-refresh (keeps token & heron filter!)
    await apiReq(base, 'POST', '/advisories/ADV-1/exploited', {
      token: 'f-tok',
      idemKey: 'exp-1',
      body: { day: 11 },
    });
    ui.refreshBtn.dispatchEvent('click');
    await flushAsync();
    assert.equal(ui.doc.querySelector('[data-testid="summary-day"]').textContent, '11');
    assert.equal(ui.doc.querySelector('[data-testid="summary-exploited-open"]').textContent, '30');
    assert.equal(ui.doc.querySelector('[data-testid="exposures"]').children.length, 30);
    assert.equal(ui.doc.querySelector('[data-testid="exposure-dep-00/ADV-1-state"]').textContent, 'exploited');

    // 7. Switching to invalid token and clicking open unmounts fleet and shows error
    ui.tokenInput.value = 'bogus-token';
    ui.openBtn.dispatchEvent('click');
    await flushAsync();
    assert.ok(ui.doc.querySelector('[data-testid="dashboard-error"]'));
    assert.equal(ui.doc.queryAllByTestIdPrefix('summary-').length, 0);
    assert.equal(ui.doc.queryAllByTestIdPrefix('exposure-').length, 0);
  } finally {
    server.close();
    store.close();
  }
});
