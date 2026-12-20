export const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="data:,">
  <title>Exposure — Operations Dashboard</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f4f6f9;
      --surface: #ffffff;
      --border: #d8dee9;
      --text: #1c2430;
      --muted: #5a677a;
      --accent: #1d4ed8;
      --accent-hover: #1e40af;
      --danger-bg: #fef2f2;
      --danger-border: #fca5a5;
      --danger-text: #991b1b;
      --warn-bg: #fffbeb;
      --warn-text: #92400e;
      --open-bg: #eff6ff;
      --open-text: #1e40af;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }
    header {
      background: #0f172a;
      color: #f8fafc;
      padding: 18px 24px;
      border-bottom: 1px solid #1e293b;
    }
    header h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    header p {
      margin: 4px 0 0;
      font-size: 13px;
      color: #94a3b8;
    }
    main {
      max-width: 1120px;
      margin: 24px auto;
      padding: 0 20px 40px;
    }
    .toolbar {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: flex-end;
    }
    .field {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .field.grow {
      flex: 1 1 280px;
    }
    .field label {
      font-size: 12px;
      font-weight: 600;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    input[type="text"], select {
      height: 38px;
      padding: 0 12px;
      border: 1px solid var(--border);
      border-radius: 7px;
      font-size: 14px;
      font-family: inherit;
      background: #fff;
      color: var(--text);
    }
    input[type="text"] {
      font-family: var(--mono);
    }
    button {
      height: 38px;
      padding: 0 16px;
      border: 1px solid transparent;
      border-radius: 7px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      color: #fff;
    }
    button.primary:hover {
      background: var(--accent-hover);
    }
    button.secondary {
      background: #fff;
      color: var(--text);
      border-color: var(--border);
    }
    button.secondary:hover {
      background: #f8fafc;
    }
    .error-banner {
      margin-top: 16px;
      padding: 12px 16px;
      border-radius: 8px;
      border: 1px solid var(--danger-border);
      background: var(--danger-bg);
      color: var(--danger-text);
      font-size: 14px;
      font-weight: 500;
    }
    .fleet {
      margin-top: 20px;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 12px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }
    .card-label {
      font-size: 12px;
      font-weight: 600;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .card-value {
      margin-top: 6px;
      font-size: 26px;
      font-weight: 700;
      font-family: var(--mono);
      color: var(--text);
    }
    .table-panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
    }
    .table-header {
      padding: 14px 16px;
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .table-header h2 {
      margin: 0;
      font-size: 16px;
      font-weight: 600;
    }
    .table-meta {
      font-size: 13px;
      color: var(--muted);
    }
    .table-wrap {
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 14px;
    }
    th {
      text-align: left;
      padding: 10px 14px;
      font-size: 12px;
      font-weight: 600;
      color: var(--muted);
      background: #f8fafc;
      border-bottom: 1px solid var(--border);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    td {
      padding: 10px 14px;
      border-bottom: 1px solid #eef2f6;
      font-family: var(--mono);
      font-size: 13px;
    }
    tbody tr:last-child td {
      border-bottom: none;
    }
    .state-exploited {
      color: var(--danger-text);
      font-weight: 700;
    }
    .state-overdue {
      color: var(--warn-text);
      font-weight: 700;
    }
    .state-open {
      color: var(--open-text);
      font-weight: 600;
    }
    .empty-note {
      padding: 20px 16px;
      color: var(--muted);
      font-size: 14px;
      margin: 0;
      border-top: 1px solid #eef2f6;
    }
  </style>
</head>
<body>
  <header>
    <h1>Exposure Operations Dashboard</h1>
    <p>Fleet exposure summary and active vulnerability tracking</p>
  </header>
  <main>
    <section class="toolbar" aria-label="Dashboard controls">
      <div class="field grow">
        <label for="token-input">Ops Token</label>
        <input id="token-input" type="text" data-testid="dashboard-token" autocomplete="off" spellcheck="false" placeholder="Enter ops bearer token">
      </div>
      <div class="field">
        <label for="ecosystem-select">Ecosystem</label>
        <select id="ecosystem-select" data-testid="exposures-ecosystem">
          <option value="">All ecosystems</option>
          <option value="plain">plain</option>
          <option value="wren">wren</option>
          <option value="heron">heron</option>
          <option value="crane">crane</option>
        </select>
      </div>
      <button type="button" class="primary" data-testid="dashboard-open">Open</button>
      <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    </section>

    <div id="error-slot"></div>
    <div id="fleet-slot"></div>
  </main>

  <script>
    (function () {
      'use strict';

      var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
      var openBtn = document.querySelector('[data-testid="dashboard-open"]');
      var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
      var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
      var errorSlot = document.getElementById('error-slot');
      var fleetSlot = document.getElementById('fleet-slot');

      var activeToken = '';
      var fleetLoaded = false;
      var requestSeq = 0;

      function clearError() {
        errorSlot.replaceChildren();
      }

      function clearFleet() {
        fleetLoaded = false;
        fleetSlot.replaceChildren();
      }

      function showError(message) {
        clearFleet();
        var box = document.createElement('div');
        box.setAttribute('data-testid', 'dashboard-error');
        box.setAttribute('role', 'alert');
        box.className = 'error-banner';
        box.textContent = message || 'Access denied: valid ops token required.';
        errorSlot.replaceChildren(box);
      }

      function makeSummaryCard(labelText, testId, valueNum) {
        var card = document.createElement('div');
        card.className = 'card';

        var label = document.createElement('div');
        label.className = 'card-label';
        label.textContent = labelText;

        var value = document.createElement('div');
        value.className = 'card-value';
        value.setAttribute('data-testid', testId);
        value.textContent = String(valueNum);

        card.appendChild(label);
        card.appendChild(value);
        return card;
      }

      function renderFleet(summary, exposuresData) {
        clearError();
        fleetLoaded = true;

        var fleet = document.createElement('section');
        fleet.className = 'fleet';

        var grid = document.createElement('div');
        grid.className = 'summary-grid';
        grid.appendChild(makeSummaryCard('Day', 'summary-day', summary.day));
        grid.appendChild(makeSummaryCard('Open Exposures', 'summary-open-exposures', summary.open_exposures));
        grid.appendChild(makeSummaryCard('Overdue', 'summary-overdue', summary.overdue));
        grid.appendChild(makeSummaryCard('Exploited Open', 'summary-exploited-open', summary.exploited_open));
        grid.appendChild(makeSummaryCard('Risk', 'summary-risk', summary.risk));
        fleet.appendChild(grid);

        var panel = document.createElement('div');
        panel.className = 'table-panel';

        var headBar = document.createElement('div');
        headBar.className = 'table-header';
        var title = document.createElement('h2');
        title.textContent = 'Open Exposures';
        var meta = document.createElement('span');
        meta.className = 'table-meta';
        var rows = Array.isArray(exposuresData.exposures) ? exposuresData.exposures.slice(0, 50) : [];
        meta.textContent = exposuresData.has_more
          ? 'Showing first ' + rows.length + ' exposures (more available)'
          : 'Showing ' + rows.length + ' exposure' + (rows.length === 1 ? '' : 's');
        headBar.appendChild(title);
        headBar.appendChild(meta);
        panel.appendChild(headBar);

        var wrap = document.createElement('div');
        wrap.className = 'table-wrap';

        var table = document.createElement('table');
        var thead = document.createElement('thead');
        var headerRow = document.createElement('tr');
        var headers = ['Deployment', 'Advisory', 'Package', 'Version', 'Due Day', 'State'];
        for (var h = 0; h < headers.length; h++) {
          var th = document.createElement('th');
          th.textContent = headers[h];
          headerRow.appendChild(th);
        }
        thead.appendChild(headerRow);
        table.appendChild(thead);

        var tbody = document.createElement('tbody');
        tbody.setAttribute('data-testid', 'exposures');

        for (var i = 0; i < rows.length; i++) {
          var exp = rows[i];
          var key = exp.deployment_id + '/' + exp.advisory_id;
          var tr = document.createElement('tr');
          tr.setAttribute('data-testid', 'exposure-' + key);

          var tdDep = document.createElement('td');
          tdDep.textContent = exp.deployment_id;
          tr.appendChild(tdDep);

          var tdAdv = document.createElement('td');
          tdAdv.textContent = exp.advisory_id;
          tr.appendChild(tdAdv);

          var tdPkg = document.createElement('td');
          tdPkg.setAttribute('data-testid', 'exposure-' + key + '-package');
          tdPkg.textContent = exp.ecosystem + ' ' + exp.package;
          tr.appendChild(tdPkg);

          var tdVer = document.createElement('td');
          tdVer.setAttribute('data-testid', 'exposure-' + key + '-version');
          tdVer.textContent = exp.version;
          tr.appendChild(tdVer);

          var tdDue = document.createElement('td');
          tdDue.setAttribute('data-testid', 'exposure-' + key + '-due');
          tdDue.textContent = String(exp.fix_by);
          tr.appendChild(tdDue);

          var stateText = exp.exploited ? 'exploited' : (exp.overdue ? 'overdue' : 'open');
          var tdState = document.createElement('td');
          tdState.setAttribute('data-testid', 'exposure-' + key + '-state');
          tdState.className = 'state-' + stateText;
          tdState.textContent = stateText;
          tr.appendChild(tdState);

          tbody.appendChild(tr);
        }

        table.appendChild(tbody);
        wrap.appendChild(table);
        panel.appendChild(wrap);

        if (rows.length === 0) {
          var empty = document.createElement('p');
          empty.className = 'empty-note';
          empty.textContent = 'No open exposures for the current filter.';
          panel.appendChild(empty);
        }

        fleet.appendChild(panel);
        fleetSlot.replaceChildren(fleet);
      }

      async function extractErrorMessage(res) {
        try {
          var body = await res.json();
          if (body && body.error && body.error.message) {
            return body.error.message;
          }
        } catch (e) {
          // ignore parse error
        }
        if (res.status === 401) return 'Authentication failed: invalid or missing ops token.';
        if (res.status === 403) return 'Access denied: token is not an ops token.';
        return 'Failed to load fleet data (HTTP ' + res.status + ').';
      }

      async function loadFleet(token) {
        var seq = ++requestSeq;
        if (typeof token !== 'string' || token.length === 0) {
          activeToken = '';
          showError('Please enter a valid ops token.');
          return;
        }

        var headers;
        try {
          headers = new Headers({ Authorization: 'Bearer ' + token });
        } catch (e) {
          activeToken = '';
          showError('Invalid token characters.');
          return;
        }

        var eco = ecoSelect.value;
        var expUrl = eco ? '/exposures?limit=50&ecosystem=' + encodeURIComponent(eco) : '/exposures?limit=50';

        try {
          var results = await Promise.all([
            fetch('/summary', { method: 'GET', headers: headers, cache: 'no-store' }),
            fetch(expUrl, { method: 'GET', headers: headers, cache: 'no-store' })
          ]);
          if (seq !== requestSeq) return;

          var sumRes = results[0];
          var expRes = results[1];

          if (!sumRes.ok) {
            activeToken = '';
            showError(await extractErrorMessage(sumRes));
            return;
          }
          if (!expRes.ok) {
            activeToken = '';
            showError(await extractErrorMessage(expRes));
            return;
          }

          var parsed = await Promise.all([sumRes.json(), expRes.json()]);
          if (seq !== requestSeq) return;

          activeToken = token;
          renderFleet(parsed[0], parsed[1]);
        } catch (err) {
          if (seq !== requestSeq) return;
          activeToken = '';
          showError('Unable to reach the Exposure service.');
        }
      }

      openBtn.addEventListener('click', function () {
        loadFleet(tokenInput.value);
      });

      tokenInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          loadFleet(tokenInput.value);
        }
      });

      refreshBtn.addEventListener('click', function () {
        var tokenToUse = fleetLoaded && activeToken ? activeToken : tokenInput.value;
        loadFleet(tokenToUse);
      });

      ecoSelect.addEventListener('change', function () {
        if (fleetLoaded && activeToken) {
          loadFleet(activeToken);
        }
      });
    })();
  </script>
</body>
</html>
`;
