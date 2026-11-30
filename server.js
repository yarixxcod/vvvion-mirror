const http = require('node:http');
const https = require('node:https');
const { createHmac, randomBytes } = require('node:crypto');
const { isIP } = require('node:net');

const UPSTREAM = new URL('https://vvvion.space');
const VERIFIED_HOSTS = new Set([
  'rus.vvvion.space',
  'vvvion-mirror.layero.app',
  'sauerkraut-neat-kangaroo.abasthan.app',
]);
const PROBE_TARGET = '/api/mirror/ready?probe=mirror%2F1%2B&check=1&check=2';
const HOP_HEADERS = [
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
];
const NO_STORE = 'private, no-store';

function cleanHeaders(headers) {
  const clean = { ...headers };
  const connectionFields = String(headers.connection || '').toLowerCase().split(',').map((key) => key.trim());
  for (const field of [...HOP_HEADERS, ...connectionFields]) delete clean[field];
  return clean;
}

function list(value) {
  return String(value || '').split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);
}

function incomingHost(value) {
  const match = /^([a-z0-9.-]+)(?::[0-9]{1,5})?$/.exec(String(value || '').toLowerCase());
  return match?.[1] || '';
}

function targetOf(value) {
  if (!value?.startsWith('/') || value.startsWith('//') || /[\\#\x00-\x20\x7f]/.test(value)) return null;
  const parsed = new URL(value, UPSTREAM);
  const target = parsed.pathname + parsed.search;
  return parsed.origin === UPSTREAM.origin && target === value ? target : null;
}

function address(value) {
  const ip = typeof value === 'string' ? value.toLowerCase().replace(/^::ffff:(?=\d+\.)/, '') : '';
  return isIP(ip) ? ip : '';
}

function clientIdentity(env, request, trustedPeers) {
  if (!trustedPeers.has(address(request.socket.remoteAddress))) return { ip: '', country: '' };
  const ip = address(request.headers[env.MIRROR_TRUSTED_IP_HEADER?.toLowerCase()]);
  const country = request.headers[env.MIRROR_TRUSTED_COUNTRY_HEADER?.toLowerCase()];
  return { ip, country: ip && typeof country === 'string' && /^[A-Z]{2}$/.test(country) ? country : '' };
}

function sign(secret, method, target, host, { ip, country }) {
  if (!secret) return {};
  const time = String(Date.now());
  const nonce = randomBytes(16).toString('hex');
  const payload = JSON.stringify(['vvvion-mirror/1.1', time, host, method, target, nonce, ip, country]);
  return {
    'x-vvvion-mirror-host': host,
    'x-vvvion-mirror-time': time,
    'x-vvvion-mirror-nonce': nonce,
    'x-vvvion-mirror-signature': createHmac('sha256', secret).update(payload).digest('hex'),
    ...(ip ? { 'x-vvvion-mirror-ip': ip } : {}),
    ...(country ? { 'x-vvvion-mirror-country': country } : {}),
  };
}

function upstreamHeaders(request, signedHeaders) {
  const headers = cleanHeaders(request.headers);
  for (const key of Object.keys(headers)) {
    if (/^(?:x-vvvion-mirror-|x-forwarded-|x-vercel-|x-now-|x-middleware-)/.test(key) ||
        ['forwarded', 'x-real-ip', 'true-client-ip', 'cf-connecting-ip', 'cf-ipcountry', 'expect'].includes(key)) {
      delete headers[key];
    }
  }
  // Do not let a client-supplied Connection token suppress CSRF inputs.
  for (const key of ['origin', 'referer', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest']) {
    if (request.headers[key] !== undefined) headers[key] = request.headers[key];
  }
  return { ...headers, host: UPSTREAM.host, ...signedHeaders };
}

function send(res, status, message = '', extra = {}) {
  res.writeHead(status, { 'cache-control': NO_STORE, 'content-type': 'text/plain; charset=utf-8', ...extra });
  res.end(message);
}

function responseHeaders(response, target, host) {
  const headers = cleanHeaders(response.headers);
  const location = headers.location;
  // If origin-side routing is enabled and authentication is temporarily out
  // of sync, fail this request before a browser can follow it back here.
  if (headers['x-vvvion-geo-redirect'] === '1' && response.statusCode >= 300 && response.statusCode < 400) return null;
  delete headers['x-vvvion-geo-redirect'];
  for (const name of Object.keys(headers)) {
    if (name === 'surrogate-control' || name === 'expires' || name.endsWith('cdn-cache-control') ||
        name.startsWith('x-vvvion-mirror-')) delete headers[name];
  }
  headers['cache-control'] = NO_STORE;
  if (headers['set-cookie']) {
    // Preserve host-only session cookies and never propagate a cookie scope
    // that would share state with another origin.
    headers['set-cookie'] = headers['set-cookie'].filter((value) => !/;\s*domain\s*=/i.test(value));
  }
  if (location) {
    let destination;
    try {
      destination = new URL(location, UPSTREAM.origin + target);
    } catch {
      return null;
    }
    if (destination.hostname === host && destination.pathname + destination.search === target) return null;
    if (destination.origin === UPSTREAM.origin && /^(?:https:\/\/|\/\/)/i.test(location)) {
      const local = destination.pathname + destination.search + destination.hash;
      if (local.startsWith('//') || local === target) return null;
      headers.location = local;
    }
  }
  if (String(headers['content-type'] || '').toLowerCase().startsWith('text/event-stream')) {
    headers['x-accel-buffering'] = 'no';
  }
  return headers;
}

function createMirrorServer({
  env = process.env,
  requestUpstream = https.request,
  connectTimeout = 8_000,
  idleTimeout = 180_000,
  probeTimeout = 3_500,
  maxActive = 64,
} = {}) {
  const hosts = new Set(list(env.MIRROR_ALLOWED_HOSTS || [...VERIFIED_HOSTS].join(','))
    .filter((host) => VERIFIED_HOSTS.has(host)));
  const publicHost = incomingHost(env.MIRROR_PUBLIC_HOST);
  const internalHosts = new Set(list(env.MIRROR_INTERNAL_HOSTS));
  const trustedPeers = new Set(list(env.MIRROR_TRUSTED_PEERS).map(address).filter(Boolean));
  const secret = env.MIRROR_PROXY_SECRET;
  if (secret && Buffer.byteLength(secret) < 32) throw new Error('MIRROR_PROXY_SECRET is too short');
  if (env.MIRROR_REQUIRE_SIGNATURE === 'true' && !secret) throw new Error('MIRROR_PROXY_SECRET is required');
  if (internalHosts.size && !hosts.has(publicHost)) throw new Error('MIRROR_PUBLIC_HOST must be allowed');
  const agent = new https.Agent({
    keepAlive: true, keepAliveMsecs: 1_000, maxSockets: maxActive + 1, maxFreeSockets: 12,
  });
  const probes = new Map();
  let active = 0;

  function upstream(method, path, headers, onResponse) {
    return requestUpstream({
      hostname: UPSTREAM.hostname, port: 443, servername: UPSTREAM.hostname,
      method, path, headers, agent,
    }, onResponse);
  }

  function ready(host) {
    if (!secret) return Promise.resolve(false);
    const cached = probes.get(host);
    const now = Date.now();
    if (cached && cached.expires > now) return cached.result;
    const result = new Promise((resolve) => {
      const request = upstream('GET', PROBE_TARGET, {
        host: UPSTREAM.host,
        ...sign(secret, 'GET', PROBE_TARGET, host, { ip: '', country: '' }),
      }, (response) => {
        response.destroy();
        clearTimeout(timer);
        resolve(response.statusCode === 204);
      });
      const timer = setTimeout(() => request.destroy(), probeTimeout);
      request.once('error', () => {
        clearTimeout(timer);
        resolve(false);
      });
      request.once('close', () => {
        clearTimeout(timer);
        resolve(false);
      });
      request.end();
    }).catch(() => false);
    probes.set(host, { result, expires: now + 30_000 });
    return result;
  }

  const server = http.createServer({
    headersTimeout: 15_000, requestTimeout: 600_000, keepAliveTimeout: 5_000,
    maxHeaderSize: 32 * 1024,
  }, async (req, res) => {
    const target = targetOf(req.url);
    const hostHeader = incomingHost(req.headers.host);
    const host = hosts.has(hostHeader) ? hostHeader : internalHosts.has(hostHeader) ? publicHost : '';
    const read = req.method === 'GET' || req.method === 'HEAD';
    if (target === '/__mirror_health') {
      return read ? send(res, 200, 'ok') : send(res, 405, '', { allow: 'GET, HEAD' });
    }
    if (!target || !host || req.method === 'CONNECT') return send(res, 400, 'Invalid request');
    if (target === '/__mirror_ready') {
      if (!read) return send(res, 405, '', { allow: 'GET, HEAD' });
      return send(res, await ready(host) ? 204 : 503);
    }
    if (active >= maxActive) return send(res, 503, 'Mirror busy', { 'retry-after': '2' });

    active++;
    let connectTimer;
    let headerTimer;
    let timedOut = false;
    let response;
    let request;

    const abort = () => {
      response?.destroy();
      request?.destroy();
    };
    function expire() {
      timedOut = true;
      request.destroy(new Error('Upstream timeout'));
    }
    function cleanup() {
      clearTimeout(connectTimer);
      clearTimeout(headerTimer);
    }
    res.once('close', () => {
      active--;
      if (!res.writableFinished) abort();
    });
    req.once('aborted', abort);
    req.once('error', abort);

    try {
      const signing = sign(secret, req.method, target, host, clientIdentity(env, req, trustedPeers));
      request = upstream(req.method, target, upstreamHeaders(req, signing), (upstreamResponse) => {
        response = upstreamResponse;
        cleanup();
        response.once('error', () => res.destroy());
        const headers = responseHeaders(response, target, host);
        if (!headers) {
          response.destroy();
          return send(res, 502, 'Invalid upstream redirect');
        }
        res.writeHead(response.statusCode, headers);
        if (headers['x-accel-buffering'] === 'no') res.flushHeaders();
        response.pipe(res);
      });
    } catch {
      return send(res, 502, 'Upstream unavailable');
    }

    connectTimer = setTimeout(expire, connectTimeout);
    request.once('socket', (socket) => {
      if (request.reusedSocket || (socket.encrypted ? socket.authorized : !socket.connecting)) clearTimeout(connectTimer);
      else {
        const connected = () => clearTimeout(connectTimer);
        // Integration tests use a local HTTP origin through the injected
        // transport. Production always waits for the TLS handshake.
        const event = socket.encrypted ? 'secureConnect' : 'connect';
        socket.once(event, connected);
        request.once('close', () => socket.removeListener(event, connected));
      }
    });
    request.once('finish', () => {
      headerTimer = setTimeout(expire, idleTimeout);
    });
    request.setTimeout(idleTimeout, expire);
    request.once('error', () => {
      cleanup();
      if (res.destroyed) return;
      if (!res.headersSent) send(res, timedOut ? 504 : 502, timedOut ? 'Upstream timeout' : 'Upstream unavailable');
      else res.destroy();
    });
    request.once('close', cleanup);
    req.pipe(request);
  });
  server.maxConnections = 256;
  server.on('close', () => agent.destroy());
  return server;
}

if (require.main === module) {
  createMirrorServer().listen(Number(process.env.PORT || 3000), '0.0.0.0');
}

module.exports = { createMirrorServer };
