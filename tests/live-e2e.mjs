// End-to-end test of the live Link / Email / QR checks in docs/index.html, in a real browser.
// Run: node tests/live-e2e.mjs     (needs the agent-browser CLI: npm i -g agent-browser)
//
// Port 8766 serves docs/. Port 8767 is a separate origin that plays the deployed worker
// (worker/inspector.js inspect() over a fake internet) plus DNS-over-HTTPS and RDAP.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { join, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from '../worker/inspector.js';
import { fakeDeps, dohAnswer, RDAP } from './fake-internet.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', 'docs');
const SITE = 8766, API = 8767;
const log = [];
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.mp3': 'audio/mpeg' };

const site = http.createServer(async (req, res) => {
  const path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  try { const body = await readFile(join(ROOT, path === '/' ? 'index.html' : path.replace(/\.\.+/g, ''))); res.writeHead(200, { 'content-type': MIME[extname(path)] || 'text/html; charset=utf-8' }); res.end(body); }
  catch { res.writeHead(404); res.end(); }
});
const api = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json', 'access-control-allow-origin': '*' }); res.end(obj == null ? '' : JSON.stringify(obj)); };
  if (u.pathname === '/inspect') { log.push('inspect ' + u.searchParams.get('url')); return send(200, await inspect(u.searchParams.get('url'), fakeDeps())); }
  if (u.pathname === '/resolve') { log.push(`doh ${u.searchParams.get('name')} ${u.searchParams.get('type')}`); return send(200, dohAnswer(u.searchParams.get('name'), u.searchParams.get('type'))); }
  if (u.pathname.startsWith('/rdap/domain/')) { const d = decodeURIComponent(u.pathname.slice(13)); log.push('rdap ' + d); return RDAP[d] ? send(200, RDAP[d]) : send(404, null); }
  send(404, null);
});
await Promise.all([new Promise(r => site.listen(SITE, '127.0.0.1', r)), new Promise(r => api.listen(API, '127.0.0.1', r))]);

// async on purpose: a blocking call would freeze the test servers in this same process
const run = promisify(execFile);
const ab = async (...args) => (await run('agent-browser', args, { encoding: 'utf8', timeout: 60000 })).stdout.trim();
const evalJSON = async js => { const out = await ab('eval', js); let v = JSON.parse(out); return typeof v === 'string' ? JSON.parse(v) : v; };
const CFG_LIVE = { inspector: `http://127.0.0.1:${API}/inspect`, doh: `http://127.0.0.1:${API}/resolve`, rdap: `http://127.0.0.1:${API}/rdap/domain/` };
const CFG_DOWN = { inspector: 'http://127.0.0.1:9/inspect', doh: 'http://127.0.0.1:9/resolve', rdap: 'http://127.0.0.1:9/rdap/domain/' };

/* sets inputs, runs the scan the way a user action does, waits for live checks, returns a summary */
async function scan(cfg, setup) {
  return evalJSON(`(async()=>{
    store.set('ec-live-cfg', ${JSON.stringify(cfg)}); LIVE_CACHE.clear(); lang='en';
    ${setup}
    for(let i=0;i<150 && (!last || last.pending); i++) await new Promise(r=>setTimeout(r,100));
    const s=finalScore(), b=vband(s);
    return JSON.stringify({band:b, verdict:t('v.'+b), score:s, floor:last.floor||0, unverified:!!last.unverified,
      flags:(last.flags||[]).filter(f=>f.sev!=='safe'&&f.sev!=='low').map(f=>f.label.en),
      chain:((last.live||[])[0]?.rep?.chain||[]).map(c=>new URL(c.url).hostname),
      cats:(last.live||[]).flatMap(it=>it.d.cats.map(c=>c.label.en)),
      mail:last.mail?{dns:!!last.mail.dns, mx:last.mail.dns&&last.mail.dns.mx.length, spf:!!(last.mail.dns&&last.mail.dns.spf), dmarc:!!(last.mail.dns&&last.mail.dns.dmarc)}:null,
      panel:document.getElementById('verdict').innerText.includes('Detailed analysis')});
  })()`);
}
const setMode = m => `mode='${m}'; renderTabs(); renderPane();`;
const results = [];
function check(name, cond, info) { results.push({ name, pass: !!cond }); console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}\n      ${JSON.stringify(info)}`); }

try {
  await ab('open', `http://127.0.0.1:${SITE}/#check`);
  await ab('wait', '1500');

  let r = await scan(CFG_LIVE, `${setMode('url')} inputs.url='https://royalwin777.com'; runScan(true);`);
  check('1 clean-looking betting URL is inspected and not "Looks safe"', r.band !== 'safe' && r.band === 'danger' && r.flags.includes('Betting or gambling site') && r.cats.includes('Betting / gambling') && log.includes('inspect https://royalwin777.com') && r.panel, r);

  r = await scan(CFG_LIVE, `${setMode('url')} inputs.url='https://bit.ly/3xWinPrize'; runScan(true);`);
  check('2 short link is unshortened and the destination is flagged', r.band === 'danger' && r.chain.join('>') === 'bit.ly>win-daily.in>luckyspin-pro.com' && r.flags.includes('Redirects to a different website') && r.flags.includes('Page asks for passwords, OTP or card details'), r);

  log.length = 0;
  const email = 'From: MESCOM Billing <billing@mescom-alerts.in>\nReply-To: help@mescom-billpay-support.in\nSubject: Pending electricity bill\n\nDear consumer, your bill is pending. Pay at https://mescom-billpay-support.in/pay to avoid disconnection.';
  r = await scan(CFG_LIVE, `${setMode('email')} inputs.email=${JSON.stringify(email)}; runScan(true);`);
  const dohSeen = ['doh mescom-alerts.in MX', 'doh mescom-alerts.in TXT', 'doh _dmarc.mescom-alerts.in TXT'].every(x => log.includes(x));
  check('3 email without Authentication-Results: live MX/SPF/DMARC via DoH + embedded link inspected', r.band !== 'safe' && dohSeen && log.includes('inspect https://mescom-billpay-support.in/pay') && r.mail && r.mail.dns && r.mail.mx === 0 && !r.mail.spf && !r.mail.dmarc && r.flags.includes('The sender’s domain cannot receive email') && r.flags.includes('Page asks for passwords, OTP or card details'), { ...r, dohSeen });

  r = await scan(CFG_LIVE, `${setMode('qr')} qrFile=new File(['x'],'qr.png',{type:'image/png'}); qrState={status:'done', key:currentKey(), text:'https://qr-reward.in/claim'}; runScan(true);`);
  check('4 QR code URL gets full redirect + website inspection', r.band === 'danger' && r.chain.join('>') === 'qr-reward.in>kisan-reward-claim.com' && r.flags.includes('Page asks for passwords, OTP or card details') && r.panel, r);

  r = await scan(CFG_DOWN, `${setMode('url')} inputs.url='https://example-shop.in/'; runScan(true);`);
  check('5 unreachable inspector/DNS shows "Unverified · Needs caution", not "Looks safe"', r.band === 'unv' && r.unverified && r.verdict.startsWith('Unverified') && r.flags.includes('Could not inspect the live website'), r);

  r = await scan(CFG_LIVE, `${setMode('url')} inputs.url='https://example-shop.in/'; runScan(true);`);
  check('control: an old, ordinary site that was inspected stays "Looks safe"', r.band === 'safe' && !r.unverified, r);

  r = await scan(CFG_LIVE, `${setMode('url')} inputs.url='https://old-portal.in/login'; runScan(true);`);
  check('false alarm guard: login form on an 11-year-old site is not flagged', r.band === 'safe', r);

  r = await scan(CFG_LIVE, `${setMode('url')} inputs.url='https://tinyurl.com/oldportal'; runScan(true);`);
  check('false alarm guard: short link ending on an established site is not Dangerous', r.band === 'safe' && r.chain.join('>') === 'tinyurl.com>old-portal.in', r);

  r = await scan(CFG_LIVE, `${setMode('url')} inputs.url='https://big-shop.in/'; runScan(true);`);
  check('false alarm guard: offer-heavy shop page on an old domain stays safe', r.band === 'safe', r);

  const errs = await ab('errors');
  check('no JavaScript errors on the page', !errs || !/error/i.test(errs), errs || 'none');
} finally {
  try { await ab('close'); } catch {}
  site.close(); api.close();
}
const failed = results.filter(x => !x.pass).length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
