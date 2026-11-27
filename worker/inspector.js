/* Echchara live inspector: a Cloudflare Worker that inspects a link for the static website.
 *
 * GET /?url=<link>  ->  JSON report: redirect chain, final page facts, domain age (RDAP), DNS, threat intel.
 *
 * The browser cannot fetch other websites (CORS), so this worker does it on the server side, with
 * SSRF protection: only http/https on normal ports, every hop's host must resolve to public IPs only,
 * per-hop timeouts, a total time budget, a body size cap and a hop limit.
 *
 * `inspect(url, deps)` holds all the logic and takes its network functions as arguments, so the
 * tests run it in Node with a fake internet (see worker/test and tests/live-e2e.mjs).
 */

const MAX_HOPS = 8;
const HOP_TIMEOUT_MS = 6000;
const TOTAL_BUDGET_MS = 15000;
const MAX_BODY_BYTES = 1_000_000;
const ALLOWED_PORTS = new Set(['', '80', '443', '8080', '8443']);
const UA = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Mobile Safari/537.36 EchcharaInspector/1.0';

/* ---------------- SSRF protection ---------------- */
function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
const V4_BLOCKS = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
].map(([base, bits]) => [ipv4ToInt(base), bits]);
export function isBlockedIp(ip) {
  ip = String(ip).replace(/^\[|\]$/g, '').toLowerCase();
  if (ip.includes(':')) {
    const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);   // IPv4-mapped IPv6
    if (mapped) return isBlockedIp(mapped[1]);
    if (ip === '::' || ip === '::1') return true;
    const first = parseInt(ip.split(':')[0] || '0', 16);
    if ((first & 0xfe00) === 0xfc00) return true;   // fc00::/7 unique local
    if ((first & 0xffc0) === 0xfe80) return true;   // fe80::/10 link-local
    if ((first & 0xff00) === 0xff00) return true;   // multicast
    if (ip.startsWith('64:ff9b:') || ip.startsWith('2001:db8')) return true;  // NAT64 / documentation
    return false;
  }
  const n = ipv4ToInt(ip);
  if (n == null) return true;
  return V4_BLOCKS.some(([base, bits]) => ((n ^ base) >>> (32 - bits)) === 0);
}
const isIpLiteral = h => /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.startsWith('[');

/** Throws an Error whose message is the reason code when the URL may not be fetched. */
export async function assertPublicUrl(raw, resolve) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('bad_url'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('bad_scheme');
  if (u.username || u.password) u.username = u.password = '';
  if (!ALLOWED_PORTS.has(u.port)) throw new Error('blocked_port');
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (!host || host === 'localhost' || /\.(localhost|local|internal|lan|home|corp|intranet)$/.test(host) || !host.includes('.') && !isIpLiteral(host))
    throw new Error('blocked_host');
  const ips = isIpLiteral(host) ? [host] : await resolve(host);
  if (!ips.length) throw new Error('dns_nxdomain');
  if (ips.some(isBlockedIp)) throw new Error('blocked_private_ip');
  return u;
}

/* ---------------- helpers ---------------- */
const SLD = new Set(['co', 'com', 'gov', 'org', 'net', 'ac', 'edu', 'nic', 'res', 'gen', 'firm', 'ind', 'bank']);
export function registeredDomain(host) {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (labels.length < 2 || /^\d+$/.test(labels[labels.length - 1])) return host;
  const rc = labels.length >= 3 && SLD.has(labels[labels.length - 2]) && labels[labels.length - 1].length === 2 ? 3 : 2;
  return labels.slice(-rc).join('.');
}
function withTimeout(ms, outer) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(new Error('timeout')), ms);
  if (outer) outer.addEventListener('abort', () => c.abort(outer.reason), { once: true });
  return { signal: c.signal, done: () => clearTimeout(t) };
}
async function readCapped(res, cap) {
  if (!res.body) return { text: '', truncated: false };
  const reader = res.body.getReader();
  const chunks = []; let size = 0, truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > cap) { chunks.push(value.slice(0, value.byteLength - (size - cap))); truncated = true; await reader.cancel(); break; }
    chunks.push(value);
  }
  const all = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let o = 0; for (const c of chunks) { all.set(c, o); o += c.byteLength; }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(all), truncated };
}
const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
const decode = s => s.replace(/&(#x?[0-9a-f]+|\w+);/gi, (m, e) => {
  if (e[0] === '#') { const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return Number.isFinite(n) ? String.fromCodePoint(n) : m; }
  return ENT[e.toLowerCase()] ?? m;
});
const attr = (tag, name) => { const m = tag.match(new RegExp(`\\b${name}\\s*=\\s*("([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i')); return m ? decode(m[2] ?? m[3] ?? m[4] ?? '') : ''; };
const abs = (href, base) => { try { return new URL(href, base).href; } catch { return null; } };

/* ---------------- page extraction ---------------- */
const SENSITIVE = [
  ['password', /password|passwd|\bpwd\b/i], ['otp', /\botp\b|one.?time|verification.?code/i], ['card', /card.?(no|num)|cc-?number|cardnumber|\bcvv\b|\bcvc\b|expiry|cc-exp/i],
  ['pan', /\bpan\b|pan.?(no|number|card)/i], ['aadhaar', /aadhaa?r|\buid\b/i], ['upi', /\bupi\b|\bvpa\b/i], ['pin', /\b(m|atm|upi)?pin\b/i],
];
function classifyInput(tag) {
  const blob = [attr(tag, 'type'), attr(tag, 'name'), attr(tag, 'id'), attr(tag, 'placeholder'), attr(tag, 'autocomplete'), attr(tag, 'aria-label')].join(' ');
  if (/type\s*=\s*["']?password/i.test(tag)) return 'password';
  const hit = SENSITIVE.find(([, re]) => re.test(blob));
  return hit ? hit[0] : null;
}
export function extractPage(html, baseUrl) {
  const pageReg = registeredDomain(new URL(baseUrl).hostname);
  const title = decode((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '').replace(/\s+/g, ' ').trim().slice(0, 300);
  const metas = [...html.matchAll(/<meta\b[^>]*>/gi)].map(m => m[0]);
  const descTag = metas.find(m => /name\s*=\s*["']?description|property\s*=\s*["']?og:description/i.test(m));
  const description = descTag ? attr(descTag, 'content').replace(/\s+/g, ' ').trim().slice(0, 500) : '';
  const text = decode(html.replace(/<!--[\s\S]*?-->/g, ' ').replace(/<(script|style|noscript|template|svg)\b[\s\S]*?<\/\1>/gi, ' ').replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ').trim().slice(0, 5000);
  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)].map(m => {
    const action = abs(attr('<form ' + m[1] + '>', 'action') || baseUrl, baseUrl);
    const sensitive = [...new Set([...m[2].matchAll(/<(input|select|textarea)\b[^>]*>/gi)].map(x => classifyInput(x[0])).filter(Boolean))];
    return { action, actionDomain: action ? registeredDomain(new URL(action).hostname) : null, method: (attr('<form ' + m[1] + '>', 'method') || 'get').toLowerCase(), sensitive };
  });
  const sensitiveInputs = [...new Set([...html.matchAll(/<input\b[^>]*>/gi)].map(x => classifyInput(x[0])).filter(Boolean))];
  const scripts = [...new Set([...html.matchAll(/<script\b[^>]*\bsrc\s*=[^>]*>/gi)].map(m => abs(attr(m[0], 'src'), baseUrl)).filter(Boolean)
    .map(u => new URL(u).hostname).filter(h => registeredDomain(h) !== pageReg))].slice(0, 30);
  const hrefs = [...html.matchAll(/<a\b[^>]*>/gi)].map(m => attr(m[0], 'href')).filter(Boolean);
  const downloads = [...new Set(hrefs.map(h => abs(h, baseUrl)).filter(u => u && /\.(apk|xapk|apks|exe|msi|zip|rar|bat|scr)(\?|#|$)/i.test(u)))].slice(0, 20);
  const payLinks = [...new Set([...hrefs.filter(h => /^(upi|intent|phonepe|paytmmp|tez|gpay):/i.test(h)), ...(html.match(/upi:\/\/pay\?[^"'\s<>]+/gi) || [])])].slice(0, 20);
  return { title, description, text, forms, sensitiveInputs, scripts, downloads, payLinks };
}
function findClientRedirect(html, baseUrl) {
  const meta = [...html.matchAll(/<meta\b[^>]*>/gi)].map(m => m[0]).find(m => /http-equiv\s*=\s*["']?refresh/i.test(m));
  if (meta) { const m = attr(meta, 'content').match(/url\s*=\s*['"]?([^'";]+)/i); if (m) return { url: abs(m[1].trim(), baseUrl), via: 'meta' }; }
  const js = html.match(/(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.(?:replace|assign)\(\s*["']([^"']+)["']/i);
  if (js) return { url: abs(js[1] || js[2], baseUrl), via: 'js' };
  return null;
}

/* ---------------- DNS & RDAP ---------------- */
const RRTYPE = { A: 1, AAAA: 28, MX: 15, TXT: 16 };
export async function dnsReport(domain, doh) {
  const q = async (name, type) => {
    const j = await doh(name, type);
    return { nx: j.Status === 3, data: (j.Answer || []).filter(a => a.type === RRTYPE[type]).map(a => String(a.data).replace(/"\s*"/g, '').replace(/^"|"$/g, '')) };
  };
  const [a, aaaa, mx, txt, dm] = await Promise.all([q(domain, 'A'), q(domain, 'AAAA'), q(domain, 'MX'), q(domain, 'TXT'), q('_dmarc.' + domain, 'TXT')]);
  return {
    nx: a.nx && aaaa.nx && mx.nx, a: a.data, aaaa: aaaa.data,
    mx: mx.data.map(x => x.split(' ').pop().replace(/\.$/, '')).filter(Boolean),  // null MX "0 ." means no mail
    spf: txt.data.find(x => /^v=spf1/i.test(x)) || null, dmarc: dm.data.find(x => /^v=dmarc1/i.test(x)) || null,
  };
}
export function parseRdap(j) {
  const ev = (j.events || []).find(e => e.eventAction === 'registration');
  const created = ev ? ev.eventDate : null;
  const reg = (j.entities || []).find(e => (e.roles || []).includes('registrar'));
  const fn = reg && reg.vcardArray && (reg.vcardArray[1] || []).find(v => v[0] === 'fn');
  const ageDays = created ? Math.floor((Date.now() - Date.parse(created)) / 86400000) : null;
  return { created, ageDays: Number.isFinite(ageDays) ? ageDays : null, registrar: fn ? fn[3] : null };
}

/* ---------------- threat intel (optional) ---------------- */
async function threatIntel(urls, env, fetchFn) {
  const out = [];
  if (env.GSB_API_KEY) {
    try {
      const r = await fetchFn(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${env.GSB_API_KEY}`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client: { clientId: 'echchara', clientVersion: '1.0' }, threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: urls.map(url => ({ url })) } }),
      });
      const j = await r.json(); (j.matches || []).forEach(m => out.push({ source: 'Google Safe Browsing', type: m.threatType, url: m.threat && m.threat.url }));
    } catch { out.push({ source: 'Google Safe Browsing', error: true }); }
  }
  if (env.URLHAUS_AUTH_KEY) {
    for (const url of urls) {
      try {
        const r = await fetchFn('https://urlhaus-api.abuse.ch/v1/url/', { method: 'POST', headers: { 'Auth-Key': env.URLHAUS_AUTH_KEY, 'content-type': 'application/x-www-form-urlencoded' }, body: 'url=' + encodeURIComponent(url) });
        const j = await r.json(); if (j.query_status === 'ok') out.push({ source: 'URLhaus', type: j.threat || 'malware_download', url });
      } catch { out.push({ source: 'URLhaus', error: true }); }
    }
  }
  return out;
}

/* ---------------- main inspection ---------------- */
/**
 * deps: { fetch(url, init) -> Response, resolve(host) -> [ip], doh(name, type) -> dns-json, rdap(domain) -> rdap-json|null, env }
 */
export async function inspect(input, deps) {
  const started = Date.now();
  const budget = new AbortController();
  const budgetTimer = setTimeout(() => budget.abort(new Error('timeout')), TOTAL_BUDGET_MS);
  const report = { ok: true, source: 'worker', input, finalUrl: null, chain: [], status: null, contentType: null, headers: {}, page: null, truncated: false, fetchError: null, dns: null, rdap: null, threat: [], errors: [] };
  let url = /^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : 'https://' + input;
  try {
    for (let hop = 0; hop <= MAX_HOPS; hop++) {
      if (hop === MAX_HOPS) { report.fetchError = 'too_many_redirects'; break; }
      const u = await assertPublicUrl(url, deps.resolve);
      const t = withTimeout(HOP_TIMEOUT_MS, budget.signal);
      let res;
      try { res = await deps.fetch(u.href, { redirect: 'manual', signal: t.signal, headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml,*/*;q=0.8' } }); }
      finally { t.done(); }
      const step = { url: u.href, status: res.status, via: report.chain.length ? report.chain[report.chain.length - 1].next || 'http' : 'start' };
      report.chain.push(step);
      const loc = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && loc) { step.next = 'http'; url = new URL(loc, u.href).href; continue; }
      report.status = res.status;
      report.contentType = res.headers.get('content-type') || '';
      for (const h of ['server', 'content-security-policy', 'strict-transport-security', 'x-powered-by']) if (res.headers.get(h)) report.headers[h] = res.headers.get(h).slice(0, 200);
      if (/html|xml|text\/plain/i.test(report.contentType) || !report.contentType) {
        const t2 = withTimeout(HOP_TIMEOUT_MS, budget.signal);
        let body;
        try { body = await readCapped(res, MAX_BODY_BYTES); } finally { t2.done(); }
        report.truncated = body.truncated;
        const client = findClientRedirect(body.text, u.href);
        if (client && client.url && client.url !== u.href && /^https?:/i.test(client.url)) { step.next = client.via; url = client.url; continue; }
        report.page = extractPage(body.text, u.href);
      } else if (res.body) { await res.body.cancel(); }
      break;
    }
  } catch (e) {
    const msg = (e && (e.name === 'AbortError' ? 'timeout' : e.message)) || 'fetch_failed';
    report.fetchError = /^(bad_|blocked_|dns_|timeout)/.test(msg) ? msg : 'fetch_failed';
  } finally { clearTimeout(budgetTimer); }
  report.finalUrl = report.chain.length ? report.chain[report.chain.length - 1].url : null;

  let host; try { host = new URL(report.finalUrl || url).hostname; } catch { host = null; }
  if (host && !isIpLiteral(host)) {
    const reg = registeredDomain(host);
    const [dns, rdap] = await Promise.allSettled([dnsReport(reg, deps.doh), deps.rdap(reg)]);
    report.dns = dns.status === 'fulfilled' ? dns.value : null; if (dns.status === 'rejected') report.errors.push('dns');
    report.rdap = rdap.status === 'fulfilled' && rdap.value ? parseRdap(rdap.value) : null; if (!report.rdap) report.errors.push('rdap');
  }
  const urls = [...new Set([report.input, report.finalUrl].filter(Boolean))];
  report.threat = await threatIntel(urls, deps.env || {}, deps.fetch);
  report.ms = Date.now() - started;
  return report;
}

/* ---------------- Cloudflare Worker entry ---------------- */
async function cfDoh(name, type) {
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
  if (!r.ok) throw new Error('doh'); return r.json();
}
async function cfResolve(host) {
  const [a, aaaa] = await Promise.all([cfDoh(host, 'A'), cfDoh(host, 'AAAA')]);
  // answers already end in the final A/AAAA records when the name is a CNAME
  return [...(a.Answer || []).filter(x => x.type === 1), ...(aaaa.Answer || []).filter(x => x.type === 28)].map(x => x.data);
}
async function cfRdap(domain) {
  const r = await fetch('https://rdap.org/domain/' + encodeURIComponent(domain), { headers: { accept: 'application/rdap+json' } });
  return r.ok ? r.json() : null;
}
function corsHeaders(req, env) {
  const allowed = (env.ALLOWED_ORIGINS || 'https://nroboai.github.io,https://manishshetty-17.github.io,http://localhost:8765,http://127.0.0.1:8765').split(',').map(s => s.trim());
  const origin = req.headers.get('origin');
  return { 'access-control-allow-origin': allowed.includes('*') ? '*' : (allowed.includes(origin) ? origin : allowed[0]), 'access-control-allow-methods': 'GET, OPTIONS', 'access-control-max-age': '86400', vary: 'origin' };
}
export default {
  async fetch(req, env) {
    const cors = corsHeaders(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (req.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: cors });
    const target = new URL(req.url).searchParams.get('url');
    if (!target || target.length > 2048) return Response.json({ ok: false, error: 'missing_url' }, { status: 400, headers: cors });
    const report = await inspect(target, { fetch: (u, i) => fetch(u, i), resolve: cfResolve, doh: cfDoh, rdap: cfRdap, env });
    return Response.json(report, { headers: { ...cors, 'cache-control': 'public, max-age=300' } });
  },
};
