import http from 'node:http';
import { DASHBOARD_HTML } from './dashboard.js';
import {
  HttpError,
  hashRequest,
  validateAcceptanceBody,
  validateAdvisoryBody,
  validateAmendmentBody,
  validateDeploymentChangesBody,
  validateExploitedBody,
  validateExposuresQuery,
  validateFreezeBody,
  validateOnlyAsOfQuery,
  validatePlanBody,
  validateReleaseBody,
  validateResetBody,
  validateScanBody,
  validateSummaryQuery,
  validateTokenRotationBody,
  validateWithdrawalBody,
  validateYankBody,
} from './validation.js';

const MAX_BODY_BYTES = 64 * 1024 * 1024; // 64 MiB for large /_test/import payloads
const DASHBOARD_HTML_BUF = Buffer.from(DASHBOARD_HTML, 'utf8');

function getSingleHeader(req, targetLower) {
  const raw = req.rawHeaders;
  let count = 0;
  let value = null;
  for (let i = 0; i < raw.length; i += 2) {
    if (raw[i].toLowerCase() === targetLower) {
      count++;
      value = raw[i + 1];
    }
  }
  return { count, value };
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;

    req.on('data', (chunk) => {
      if (tooLarge) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        tooLarge = true;
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (tooLarge) {
        reject(new HttpError(422, 'validation_failed', 'Request body too large'));
        return;
      }
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      reject(err);
    });
  });
}

function parseJsonBody(rawText) {
  if (!rawText || rawText.trim().length === 0) {
    throw new HttpError(422, 'validation_failed', 'Request body must be valid JSON');
  }
  try {
    return JSON.parse(rawText);
  } catch {
    throw new HttpError(422, 'validation_failed', 'Malformed JSON body');
  }
}

function requireAuth(req, store) {
  const { count, value } = getSingleHeader(req, 'authorization');
  if (count !== 1 || typeof value !== 'string' || !value.startsWith('Bearer ')) {
    throw new HttpError(401, 'unauthenticated', 'Missing or malformed Bearer token');
  }
  const token = value.slice(7);
  if (token.length === 0) {
    throw new HttpError(401, 'unauthenticated', 'Missing Bearer token');
  }
  const caller = store.getCallerByToken(token);
  if (!caller) {
    throw new HttpError(401, 'unauthenticated', 'Unknown or revoked token');
  }
  return caller;
}

function requireRoles(caller, allowedTypes) {
  if (!allowedTypes.includes(caller.type)) {
    throw new HttpError(403, 'forbidden', 'Caller is not permitted to perform this operation');
  }
}

function requireIdempotencyKey(req) {
  const { count, value } = getSingleHeader(req, 'idempotency-key');
  if (count !== 1 || typeof value !== 'string') {
    throw new HttpError(422, 'validation_failed', 'Missing or duplicate Idempotency-Key header');
  }
  if (
    value.length < 1 ||
    value.length > 200 ||
    value.trim().length === 0 ||
    /[\x00-\x1f\x7f]/.test(value)
  ) {
    throw new HttpError(422, 'validation_failed', 'Invalid Idempotency-Key header');
  }
  return value;
}

function decodeSegment(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    return null;
  }
}

function sendJson(res, status, obj) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload, 'utf8'),
  });
  res.end(payload);
}

function sendHtml(res, status, buf) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': buf.length,
    'Content-Security-Policy':
      "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:",
  });
  res.end(buf);
}

function sendNoContent(res) {
  res.writeHead(204);
  res.end();
}

// Strictly 21 Stage 1-4 routes.
function matchRoute(method, pathname) {
  if (pathname === '/health') {
    return method === 'GET' ? { name: 'health' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/dashboard') {
    return method === 'GET' ? { name: 'dashboard' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/_test/reset') {
    return method === 'POST' ? { name: 'test_reset' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/_test/export') {
    return method === 'GET' ? { name: 'test_export' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/_test/import') {
    return method === 'POST' ? { name: 'test_import' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/tokens') {
    return method === 'POST' ? { name: 'tokens_rotate' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/releases') {
    return method === 'POST' ? { name: 'releases_create' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/yanks') {
    return method === 'POST' ? { name: 'yanks_create' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/freezes') {
    return method === 'POST' ? { name: 'freezes_create' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/advisories') {
    return method === 'POST' ? { name: 'advisories_create' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/acceptances') {
    return method === 'POST' ? { name: 'acceptances_create' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/exposures') {
    return method === 'GET' ? { name: 'exposures_list' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/plans') {
    return method === 'POST' ? { name: 'plans_create' } : { name: 'method_not_allowed' };
  }
  if (pathname === '/summary') {
    return method === 'GET' ? { name: 'summary_get' } : { name: 'method_not_allowed' };
  }

  let m = /^\/advisories\/([^/]+)\/amendments$/.exec(pathname);
  if (m) {
    return method === 'POST'
      ? { name: 'advisories_amend', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  m = /^\/advisories\/([^/]+)\/withdrawal$/.exec(pathname);
  if (m) {
    return method === 'POST'
      ? { name: 'advisories_withdraw', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  m = /^\/advisories\/([^/]+)\/exploited$/.exec(pathname);
  if (m) {
    return method === 'POST'
      ? { name: 'advisories_exploited', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  m = /^\/advisories\/([^/]+)$/.exec(pathname);
  if (m) {
    return method === 'GET'
      ? { name: 'advisories_get', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  m = /^\/deployments\/([^/]+)\/scans$/.exec(pathname);
  if (m) {
    return method === 'POST'
      ? { name: 'deployments_scan', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  m = /^\/deployments\/([^/]+)\/changes$/.exec(pathname);
  if (m) {
    return method === 'POST'
      ? { name: 'deployments_change', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  m = /^\/deployments\/([^/]+)$/.exec(pathname);
  if (m) {
    return method === 'GET'
      ? { name: 'deployments_get', id: decodeSegment(m[1]) }
      : { name: 'method_not_allowed' };
  }

  return { name: 'not_found' };
}

export function createAppServer(store) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      const method = req.method || 'GET';
      const route = matchRoute(method, url.pathname);

      let rawBody = null;
      if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
        rawBody = await readRawBody(req);
      }

      switch (route.name) {
        case 'not_found':
          throw new HttpError(404, 'not_found', 'Unknown endpoint');

        case 'method_not_allowed':
          throw new HttpError(405, 'method_not_allowed', `Method ${method} not allowed`);

        case 'health':
          sendJson(res, 200, { status: 'ok' });
          return;

        case 'dashboard':
          sendHtml(res, 200, DASHBOARD_HTML_BUF);
          return;

        case 'test_reset': {
          const parsed = parseJsonBody(rawBody);
          const validated = validateResetBody(parsed);
          store.reset(validated);
          sendNoContent(res);
          return;
        }

        case 'test_export': {
          const doc = store.exportState();
          sendJson(res, 200, doc);
          return;
        }

        case 'test_import': {
          const parsed = parseJsonBody(rawBody);
          store.importState(parsed);
          sendNoContent(res);
          return;
        }

        case 'tokens_rotate': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateTokenRotationBody(parsed);
          const reqHash = hashRequest('/tokens', parsed);
          const result = store.rotateToken(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'releases_create': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['feed']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateReleaseBody(parsed);
          const reqHash = hashRequest('/releases', parsed);
          const result = store.publishRelease(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'yanks_create': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['feed']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateYankBody(parsed);
          const reqHash = hashRequest('/yanks', parsed);
          const result = store.yankRelease(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'freezes_create': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['team', 'ops']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateFreezeBody(parsed);
          const reqHash = hashRequest('/freezes', parsed);
          const result = store.createFreeze(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'advisories_create': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['feed']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateAdvisoryBody(parsed);
          const reqHash = hashRequest('/advisories', parsed);
          const result = store.publishAdvisory(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'advisories_amend': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['feed']);
          const adv = route.id === null ? null : store.getAdvisoryObject(route.id);
          if (!adv) {
            throw new HttpError(404, 'not_found', 'Unknown advisory');
          }
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateAmendmentBody(parsed, adv.ecosystem);
          const reqHash = hashRequest(`/advisories/${route.id}/amendments`, parsed);
          const result = store.amendAdvisory(caller, idemKey, reqHash, route.id, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'advisories_withdraw': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['feed']);
          if (route.id === null || !store.hasAdvisory(route.id)) {
            throw new HttpError(404, 'not_found', 'Unknown advisory');
          }
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateWithdrawalBody(parsed);
          const reqHash = hashRequest(`/advisories/${route.id}/withdrawal`, parsed);
          const result = store.withdrawAdvisory(caller, idemKey, reqHash, route.id, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'advisories_exploited': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['feed']);
          if (route.id === null || !store.hasAdvisory(route.id)) {
            throw new HttpError(404, 'not_found', 'Unknown advisory');
          }
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateExploitedBody(parsed);
          const reqHash = hashRequest(`/advisories/${route.id}/exploited`, parsed);
          const result = store.markAdvisoryExploited(caller, idemKey, reqHash, route.id, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'advisories_get': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops']);
          if (route.id === null || !store.hasAdvisory(route.id)) {
            throw new HttpError(404, 'not_found', 'Unknown advisory');
          }
          sendJson(res, 200, store.getAdvisory(route.id));
          return;
        }

        case 'deployments_scan': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['scanner']);
          if (route.id === null || !store.hasDeployment(route.id)) {
            throw new HttpError(404, 'not_found', 'Unknown deployment');
          }
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateScanBody(parsed);
          const reqHash = hashRequest(`/deployments/${route.id}/scans`, parsed);
          const result = store.submitScan(caller, idemKey, reqHash, route.id, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'deployments_change': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops']);
          if (route.id === null || !store.hasDeployment(route.id)) {
            throw new HttpError(404, 'not_found', 'Unknown deployment');
          }
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateDeploymentChangesBody(parsed);
          const reqHash = hashRequest(`/deployments/${route.id}/changes`, parsed);
          const result = store.changeDeployment(caller, idemKey, reqHash, route.id, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'deployments_get': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops', 'team']);
          if (route.id === null || !store.canAccessDeployment(caller, route.id)) {
            throw new HttpError(404, 'not_found', 'Unknown deployment');
          }
          const asOf = validateOnlyAsOfQuery(
            url.searchParams,
            store.getMinAsOfDay(),
            store.getHighestDay()
          );
          sendJson(res, 200, store.getDeployment(caller, route.id, asOf));
          return;
        }

        case 'acceptances_create': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['team', 'ops']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validateAcceptanceBody(parsed);
          const reqHash = hashRequest('/acceptances', parsed);
          const result = store.createAcceptance(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'exposures_list': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops', 'team']);
          const query = validateExposuresQuery(
            url.searchParams,
            store.getMinAsOfDay(),
            store.getMinKnownDay(),
            store.getHighestDay()
          );
          sendJson(res, 200, store.getExposures(caller, query));
          return;
        }

        case 'plans_create': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops']);
          const idemKey = requireIdempotencyKey(req);
          const parsed = parseJsonBody(rawBody);
          const spec = validatePlanBody(parsed);
          const reqHash = hashRequest('/plans', parsed);
          const result = store.createPlan(caller, idemKey, reqHash, spec);
          sendJson(res, result.status, result.body);
          return;
        }

        case 'summary_get': {
          const caller = requireAuth(req, store);
          requireRoles(caller, ['ops']);
          const { as_of, known } = validateSummaryQuery(
            url.searchParams,
            store.getMinAsOfDay(),
            store.getMinKnownDay(),
            store.getHighestDay()
          );
          sendJson(res, 200, store.getSummary(as_of, known));
          return;
        }
      }
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.status, {
          error: {
            code: err.code,
            message: err.message,
          },
        });
        return;
      }
      console.error('Unhandled server error:', err);
      if (!res.headersSent) {
        sendJson(res, 500, {
          error: {
            code: 'internal_error',
            message: 'Internal server error',
          },
        });
      }
    }
  });
}
