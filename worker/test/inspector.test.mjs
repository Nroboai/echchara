// Run: node --test worker/test/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspect, isBlockedIp, assertPublicUrl, extractPage } from '../inspector.js';
import { fakeDeps } from '../../tests/fake-internet.mjs';

test('blocks private, loopback, link-local and mapped addresses', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '224.0.0.1'])
    assert.equal(isBlockedIp(ip), true, ip);
  for (const ip of ['203.0.113.10', '8.8.8.8', '2606:4700::1111']) assert.equal(isBlockedIp(ip), false, ip);
});

test('refuses SSRF targets before fetching', async () => {
  const deps = fakeDeps();
  for (const [url, reason] of [
    ['http://127.0.0.1/', 'blocked_private_ip'], ['http://2130706433/', 'blocked_private_ip'], ['http://[::1]/', 'blocked_private_ip'],
    ['http://localhost/', 'blocked_host'], ['http://intranet-trick.com/', 'blocked_private_ip'], ['http://169.254.169.254/latest/meta-data', 'blocked_private_ip'],
    ['file:///etc/passwd', 'bad_scheme'], ['http://example-shop.in:22/', 'blocked_port'], ['https://no-such-domain-xyz.com/', 'dns_nxdomain'],
  ]) await assert.rejects(assertPublicUrl(url, deps.resolve), { message: reason }, url);
  let fetched = false;
  const r = await inspect('http://intranet-trick.com/', fakeDeps({ fetch: async () => { fetched = true; throw new Error('should not fetch'); } }));
  assert.equal(fetched, false); assert.equal(r.fetchError, 'blocked_private_ip'); assert.equal(r.page, null);
});

test('a redirect to a private address is stopped mid-chain', async () => {
  const deps = fakeDeps({ fetch: async u => new URL(u).hostname === 'bit.ly' ? new Response(null, { status: 302, headers: { location: 'http://10.0.0.1/admin' } }) : new Response('x') });
  const r = await inspect('https://bit.ly/evil', deps);
  assert.equal(r.fetchError, 'blocked_private_ip'); assert.equal(r.chain.length, 1);
});

test('follows HTTP and meta-refresh redirects from a short link to the final page', async () => {
  const r = await inspect('https://bit.ly/3xWinPrize', fakeDeps());
  assert.deepEqual(r.chain.map(s => [new URL(s.url).hostname, s.status, s.via]), [['bit.ly', 301, 'start'], ['win-daily.in', 200, 'http'], ['luckyspin-pro.com', 200, 'meta']]);
  assert.equal(r.finalUrl, 'https://luckyspin-pro.com/claim');
  assert.match(r.page.title, /Lucky Spin/);
  assert.deepEqual(r.page.forms[0].sensitive.sort(), ['card', 'otp']);
  assert.equal(r.page.forms[0].actionDomain, 'collect-data.xyz');
  assert.equal(r.rdap.ageDays, 9);
});

test('follows a JavaScript location redirect', async () => {
  const deps = fakeDeps({ fetch: async u => new URL(u).hostname === 'win-daily.in'
    ? new Response('<script>window.location.href = "https://example-shop.in/";</script>', { headers: { 'content-type': 'text/html' } })
    : fakeDeps().fetch(u) });
  const r = await inspect('https://win-daily.in/r', deps);
  assert.equal(r.chain[1].via, 'js'); assert.equal(r.finalUrl, 'https://example-shop.in/');
});

test('extracts title, description, text, forms, APKs and UPI links from a betting page', async () => {
  const r = await inspect('royalwin777.com', fakeDeps());
  assert.equal(r.status, 200);
  assert.match(r.page.title, /Royal Win/); assert.match(r.page.description, /Aviator/); assert.match(r.page.text, /first deposit bonus/);
  assert.deepEqual(r.page.downloads, ['https://royalwin777.com/download/RoyalWin.apk']);
  assert.equal(r.page.payLinks.length, 1); assert.ok(r.page.sensitiveInputs.includes('password'));
  assert.equal(r.rdap.ageDays, 20); assert.equal(r.rdap.registrar, 'Example Registrar Ltd');
  assert.deepEqual(r.dns.a, ['203.0.113.10']); assert.equal(r.dns.spf, null);
});

test('reads DNS mail records and DMARC', async () => {
  const r = await inspect('https://example-shop.in/', fakeDeps());
  assert.deepEqual(r.dns.mx, ['mx.example-shop.in']); assert.match(r.dns.spf, /^v=spf1/); assert.match(r.dns.dmarc, /p=reject/);
  assert.ok(r.rdap.ageDays > 2000);
});

test('caps the body size and times out slow servers', async () => {
  const big = '<title>big</title>' + 'a'.repeat(3_000_000);
  const r = await inspect('https://example-shop.in/', fakeDeps({ fetch: async () => new Response(big, { headers: { 'content-type': 'text/html' } }) }));
  assert.equal(r.truncated, true); assert.equal(r.page.title, 'big');
  const slow = await inspect('https://example-shop.in/', fakeDeps({ fetch: (u, init) => new Promise((_, rej) => init.signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' })))) }));
  assert.equal(slow.fetchError, 'timeout');
});

test('worker handler: CORS preflight, allowed origin, missing url', async () => {
  const { default: worker } = await import('../inspector.js');
  const env = { ALLOWED_ORIGINS: 'https://manishshetty-17.github.io' };
  const pre = await worker.fetch(new Request('https://w.dev/', { method: 'OPTIONS', headers: { origin: 'https://manishshetty-17.github.io' } }), env);
  assert.equal(pre.status, 204); assert.equal(pre.headers.get('access-control-allow-origin'), 'https://manishshetty-17.github.io');
  const other = await worker.fetch(new Request('https://w.dev/', { method: 'OPTIONS', headers: { origin: 'https://evil.example' } }), env);
  assert.notEqual(other.headers.get('access-control-allow-origin'), 'https://evil.example');
  const missing = await worker.fetch(new Request('https://w.dev/'), env);
  assert.equal(missing.status, 400); assert.equal((await missing.json()).error, 'missing_url');
  assert.equal((await worker.fetch(new Request('https://w.dev/?url=x', { method: 'POST' }), env)).status, 405);
});

test('extractPage ignores script and style text', () => {
  const p = extractPage('<title>t</title><style>.x{}</style><script>var casino=1</script><p>hello</p>', 'https://a.com/');
  assert.equal(p.text, 't hello');
});
