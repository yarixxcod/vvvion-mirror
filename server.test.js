const assert = require('node:assert/strict');
const { createHmac } = require('node:crypto');
const { once } = require('node:events');
const http = require('node:http');
const { test } = require('node:test');
const { gzipSync } = require('node:zlib');
const { createMirrorServer } = require('./server');

const secret = 'local-test-mirror-secret-32-characters';
const host = 'rus.vvvion.space';

async function setup(t, handler, config = {}) {
  const upstream = http.createServer(handler);
  upstream.listen(0, '127.0.0.1');
  await once(upstream, 'listening');
  const agent = new http.Agent({ keepAlive: true });
  const mirror = createMirrorServer({
    env: { MIRROR_PROXY_SECRET: secret },
    requestUpstream: (options, callback) => {
      assert.equal(options.hostname, 'vvvion.space');
      assert.equal(options.port, 443);
      return http.request({ ...options, hostname: '127.0.0.1', port: upstream.address().port, agent }, callback);
    },
    ...config,
  });
  mirror.listen(0, '127.0.0.1');
  await once(mirror, 'listening');
  t.after(() => {
    agent.destroy();
    mirror.closeAllConnections();
    upstream.closeAllConnections();
    mirror.close();
    upstream.close();
  });
  function request(path, options = {}) {
    const { headers, method = 'GET', body } = options;
    return new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1', port: mirror.address().port, method, path,
        headers: { host, ...headers },
      }, resolve);
      req.on('error', reject);
      req.end(body);
    });
  }
  return request;
}

async function bytes(response) {
  const chunks = [];
  for await (const chunk of response) chunks.push(chunk);
  return Buffer.concat(chunks);
}

test('signs the exact target, forwards browser origin and drops spoofable headers', async (t) => {
  let headers;
  let target;
  const request = await setup(t, (req, res) => {
    headers = req.headers;
    target = req.url;
    res.setHeader('Set-Cookie', [
      '__Host-session=opaque; Path=/; Secure; HttpOnly; SameSite=Lax',
      'old=opaque; Domain=vvvion.space; Path=/',
    ]);
    res.setHeader('CDN-Cache-Control', 'public, max-age=300');
    res.end('ok');
  });
  const path = '/c/services?probe=mirror%2F1%2B&check=1&check=2';
  const response = await request(path, {
    headers: {
      origin: 'https://rus.vvvion.space',
      referer: 'https://rus.vvvion.space/login',
      'x-forwarded-for': '198.51.100.1',
      'x-forwarded-host': 'vvvion.space',
      'x-vercel-ip-country': 'DE',
      'x-vvvion-mirror-signature': 'spoof',
      'x-vvvion-mirror-ip': '198.51.100.1',
      'x-vvvion-mirror-country': 'DE',
      connection: 'origin, x-hop',
      'x-hop': 'strip',
    },
  });
  assert.equal(response.statusCode, 200);
  assert.equal((await bytes(response)).toString(), 'ok');
  assert.equal(target, path);
  assert.equal(headers.host, 'vvvion.space');
  assert.equal(headers.origin, 'https://rus.vvvion.space');
  assert.equal(headers.referer, 'https://rus.vvvion.space/login');
  for (const key of ['x-forwarded-for', 'x-forwarded-host', 'x-vercel-ip-country', 'x-vvvion-mirror-ip', 'x-vvvion-mirror-country', 'x-hop']) {
    assert.equal(headers[key], undefined, key);
  }
  const nonce = headers['x-vvvion-mirror-nonce'];
  const timestamp = headers['x-vvvion-mirror-time'];
  const expected = createHmac('sha256', secret).update(JSON.stringify([
    'vvvion-mirror/1.1', timestamp, host, 'GET', path, nonce, '', '',
  ])).digest('hex');
  assert.equal(headers['x-vvvion-mirror-signature'], expected);
  assert.equal(response.headers['cache-control'], 'private, no-store');
  assert.equal(response.headers['cdn-cache-control'], undefined);
  assert.deepEqual(response.headers['set-cookie'], ['__Host-session=opaque; Path=/; Secure; HttpOnly; SameSite=Lax']);
  assert.equal((await request('/about', { headers: { host: 'ru.vvvion.space' } })).statusCode, 400);
  assert.equal((await request('//example.test/foo')).statusCode, 400);
  assert.equal((await request('https://example.test/')).statusCode, 400);
  assert.equal((await request('/foo/%2e%2e/')).statusCode, 400);
});

test('public host mapping is explicit and signed client IP requires the configured ingress peer', async (t) => {
  let received;
  const request = await setup(t, (req, res) => {
    received = req.headers;
    res.end();
  }, {
    env: {
      MIRROR_PROXY_SECRET: secret,
      MIRROR_PUBLIC_HOST: host,
      MIRROR_INTERNAL_HOSTS: 'origin.internal',
      MIRROR_TRUSTED_PEERS: '127.0.0.1',
      MIRROR_TRUSTED_IP_HEADER: 'x-forwarded-for',
      MIRROR_TRUSTED_COUNTRY_HEADER: 'x-ingress-country',
    },
  });
  let response = await request('/', { headers: {
    host: 'origin.internal:3000', 'x-forwarded-host': 'ru.vvvion.space',
    'x-forwarded-for': '203.0.113.10', 'x-ingress-country': 'KZ',
  } });
  await bytes(response);
  assert.equal(received['x-vvvion-mirror-host'], host);
  assert.equal(received['x-vvvion-mirror-ip'], '203.0.113.10');
  assert.equal(received['x-vvvion-mirror-country'], 'KZ');
  response = await request('/', { headers: { host: 'origin.internal', 'x-forwarded-for': '203.0.113.4, 203.0.113.5' } });
  await bytes(response);
  assert.equal(received['x-vvvion-mirror-ip'], undefined);
  assert.equal((await request('/', { headers: { host: 'unknown.internal', 'x-forwarded-host': host } })).statusCode, 400);
});

test('keeps large uploads, byte ranges, gzip and privately cached responses intact', async (t) => {
  const compressed = gzipSync('compressed upstream payload');
  const original = Buffer.alloc(5 * 1024 * 1024, 113);
  let receivedLength;
  let sockets = new Set();
  const request = await setup(t, async (req, res) => {
    sockets.add(req.socket);
    if (req.method === 'POST') {
      let length = 0;
      for await (const chunk of req) length += chunk.length;
      receivedLength = length;
      res.end('uploaded');
      return;
    }
    assert.equal(req.headers.range, 'bytes=0-31');
    res.writeHead(206, {
      'content-encoding': 'gzip', 'content-length': compressed.length,
      'accept-ranges': 'bytes', 'content-range': 'bytes 0-31/100',
    });
    res.end(compressed);
  });
  const upload = await request('/api/disk', { method: 'POST', body: original });
  assert.equal((await bytes(upload)).toString(), 'uploaded');
  assert.equal(receivedLength, original.length);
  const download = await request('/app/release.apk', { headers: { range: 'bytes=0-31' } });
  assert.equal(download.statusCode, 206);
  assert.equal(download.headers['content-encoding'], 'gzip');
  assert.equal(download.headers['content-range'], 'bytes 0-31/100');
  assert.deepEqual(await bytes(download), compressed);
  assert.equal(sockets.size, 1);
});

test('SSE flushes before upstream completion and cancels upstream on disconnect', async (t) => {
  let end;
  const upstreamClosed = new Promise((resolve) => { end = resolve; });
  const request = await setup(t, (_req, res) => {
    res.once('close', end);
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    res.write('data: first\n\n');
  });
  const response = await request('/api/chat');
  assert.equal(response.headers['x-accel-buffering'], 'no');
  const [first] = await once(response, 'data');
  assert.equal(first.toString(), 'data: first\n\n');
  response.destroy();
  await upstreamClosed;
});

test('separates liveness, signed cached readiness, overload, timeout and loop errors', async (t) => {
  let probes = 0;
  const request = await setup(t, (req, res) => {
    if (req.url.startsWith('/api/mirror/ready?')) {
      assert.ok(req.headers['x-vvvion-mirror-signature']);
      probes++;
      res.writeHead(204);
      return res.end();
    }
    if (req.url === '/go') {
      res.writeHead(307, { location: 'https://vvvion.space/about' });
      return res.end();
    }
    if (req.url === '/loop') {
      res.writeHead(307, { location: 'https://rus.vvvion.space/loop', 'x-vvvion-geo-redirect': '1' });
      return res.end();
    }
    if (req.url === '/close') return res.destroy();
    res.writeHead(200, { 'content-type': 'text/event-stream' });
    if (req.url === '/stream') res.write('first');
  }, { idleTimeout: 100, maxActive: 1 });
  assert.equal((await request('/__mirror_health')).statusCode, 200);
  const checks = await Promise.all([request('/__mirror_ready'), request('/__mirror_ready')]);
  for (const response of checks) assert.equal(response.statusCode, 204);
  assert.equal(probes, 1);
  assert.equal((await request('/go')).headers.location, '/about');
  assert.equal((await request('/loop')).statusCode, 502);
  assert.equal((await request('/close')).statusCode, 502);
  assert.equal((await request('/hang')).statusCode, 504);
  const stream = await request('/stream');
  assert.equal((await request('/overload')).statusCode, 503);
  stream.destroy();
});
