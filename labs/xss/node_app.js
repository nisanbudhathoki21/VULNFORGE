'use strict';
/*
 * Synthetic reflected-XSS lab in Node.js (loopback only, no dependencies, no real data).
 * Second implementation of the same behaviour family as labs/xss/app.py, written separately.
 * Ground truth: labs/xss/expected_node.json.
 *
 *   node labs/xss/node_app.js [port]
 */
const http = require('http');

const app = {
  routes: [],
  get(path, handler) { this.routes.push({ method: 'GET', path, handler }); },
  post(path, handler) { this.routes.push({ method: 'POST', path, handler }); },
};

const PARAMS = {
  'GET /api/v1/search': [['q', 'query']],
  'GET /api/v1/news/:slug': [['slug', 'path']],
  'GET /api/v1/greet': [['name', 'query']],
  'GET /api/v1/safe': [['q', 'query']],
  'GET /api/v1/js': [['cb', 'query']],
  'GET /api/v1/csp': [['q', 'query']],
  'GET /api/v1/ua': [['X-Display-Name', 'header']],
};

function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Shared rendering helper. VULNERABLE: content is inserted as trusted HTML.
function renderPage(title, content) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body><main>${content}</main></body></html>`;
}

function send(res, body, headers) {
  const h = Object.assign({ 'Content-Type': 'text/html; charset=utf-8' }, headers || {});
  res.writeHead(200, h);
  res.end(body);
}

function searchV1(req, res) { send(res, renderPage('Search', req.query.q)); }
function newsV1(req, res) { send(res, renderPage('News', req.params.slug)); }
function safeV1(req, res) { send(res, renderPage('Safe', escapeHtml(req.query.q))); }
function cspV1(req, res) {
  send(res, renderPage('Search', req.query.q), { 'Content-Security-Policy': "script-src 'self'" });
}

app.get('/api/v1/search', searchV1);
app.get('/api/v1/news/:slug', newsV1);
app.get('/api/v1/safe', safeV1);
app.get('/api/v1/csp', cspV1);
app.get('/api/v1/greet', (req, res) => {
  const name = req.query.name;
  send(res, `<!doctype html><html><body><input value="${name}"></body></html>`);
});
app.get('/api/v1/js', (req, res) => {
  send(res, `<!doctype html><html><body><script>var cb = "${req.query.cb}";</script></body></html>`);
});
app.get('/api/v1/ua', (req, res) => {
  const v = req.headers['x-display-name'] || '';
  send(res, `<!doctype html><html><body><span>${v}</span></body></html>`);
});

function openapi() {
  const paths = {};
  for (const r of app.routes) {
    const params = (PARAMS[`${r.method} ${r.path}`] || []).map(([name, loc]) => ({
      name, in: loc, required: loc === 'path', schema: { type: 'string' },
    }));
    const tpl = r.path.replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, '{$1}');
    paths[tpl] = paths[tpl] || {};
    paths[tpl][r.method.toLowerCase()] = { parameters: params };
  }
  return { openapi: '3.0.0', info: { title: 'Synthetic Node XSS lab', version: '1' }, paths };
}

function match(method, pathname) {
  const parts = pathname.split('/').filter(Boolean);
  for (const r of app.routes) {
    if (r.method !== method) continue;
    const pp = r.path.split('/').filter(Boolean);
    if (pp.length !== parts.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < pp.length; i++) {
      if (pp[i].startsWith(':')) params[pp[i].slice(1)] = decodeURIComponent(parts[i]);
      else if (pp[i] !== parts[i]) { ok = false; break; }
    }
    if (ok) return { route: r, params };
  }
  return null;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (req.method === 'GET' && url.pathname === '/api/openapi.json') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify(openapi()));
  }
  const m = match(req.method, url.pathname);
  if (!m) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('no route'); }
  req.query = Object.fromEntries(url.searchParams.entries());
  req.params = m.params;
  req.headers = req.headers || {};
  return m.route.handler(req, res);
});

const port = parseInt(process.argv[2] || '0', 10);
server.listen(port, '127.0.0.1', () => {
  console.log(`node xss lab listening on http://127.0.0.1:${server.address().port}`);
});
