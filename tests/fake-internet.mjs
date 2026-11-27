/* A small fake internet for the tests: websites, DNS (dns.google JSON format) and RDAP.
 * Nothing here touches the real network, so the tests give the same result every time. */

const daysAgo = n => new Date(Date.now() - n * 86400000).toISOString();
const rdapRec = (days, registrar = 'Example Registrar Ltd') => ({
  events: [{ eventAction: 'registration', eventDate: daysAgo(days) }],
  entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', registrar]]] }],
});
const html = (title, body, head = '') => `<!doctype html><html><head><title>${title}</title>${head}</head><body>${body}</body></html>`;

/* host -> path -> response (a string is a 200 HTML page) */
export const SITES = {
  /* 1) betting site whose address has no scam words at all */
  'royalwin777.com': {
    '/': html('Royal Win – Play & Win Real Cash',
      `<h1>India's No.1 Aviator & Teen Patti</h1><p>Get 200% first deposit bonus. Minimum deposit ₹100, instant withdrawal to UPI in 5 minutes.</p>
       <p>Play Andar Bahar, Rummy and Colour Prediction. Refer friends and earn.</p>
       <a href="/download/RoyalWin.apk">Download app</a> <a href="upi://pay?pa=royalwin.deposit@ybl&pn=RoyalWin&cu=INR">Deposit now</a>
       <form action="/register" method="post"><input name="mobile"><input type="password" name="pass"></form>`,
      '<meta name="description" content="Play Aviator, Teen Patti and win real money daily">'),
  },
  /* 2) shortener -> redirect hop -> meta refresh -> phishing + betting page */
  'bit.ly': { '/3xWinPrize': { status: 301, headers: { location: 'https://win-daily.in/r?id=88' } } },
  'win-daily.in': { '/r': html('Redirecting…', 'Please wait', '<meta http-equiv="refresh" content="0;url=https://luckyspin-pro.com/claim">') },
  'luckyspin-pro.com': {
    '/claim': html('Lucky Spin – Claim your ₹5,000 bonus',
      `<p>You won a casino bonus! Verify your SBI account to withdraw.</p>
       <form action="https://collect-data.xyz/save" method="post"><input name="acc"><input name="otp" placeholder="Enter OTP"><input name="cardnumber"></form>`),
  },
  /* 3) link inside an email */
  'mescom-billpay-support.in': {
    '/pay': html('MESCOM Bill Payment', `<p>Pay your pending electricity bill to avoid disconnection tonight.</p>
       <form action="/pay/submit" method="post"><input name="card" placeholder="Card number"><input name="cvv"><input type="password" name="atmpin"></form>`),
  },
  /* 4) QR code target: 302 then a page that asks for Aadhaar and OTP */
  'qr-reward.in': { '/claim': { status: 302, headers: { location: 'https://kisan-reward-claim.com/' } } },
  'kisan-reward-claim.com': {
    '/': html('PM Kisan Reward', `<p>Claim ₹6,000 subsidy. Enter Aadhaar and OTP.</p>
       <form action="/go" method="post"><input name="aadhaar" placeholder="Aadhaar number"><input name="otp"></form>`),
  },
  /* false-alarm guards: an old site with a normal login form, a short link to it, a shop page full of offers */
  'old-portal.in': { '/login': html('Sign in · Old Portal', '<p>Welcome back. Sign in to your account to verify your details.</p><form action="/session" method="post"><input name="user"><input type="password" name="pass"></form>') },
  'tinyurl.com': { '/oldportal': { status: 301, headers: { location: 'https://old-portal.in/login' } } },
  'big-shop.in': { '/': html('Big Shop – Mega Sale', '<p>Congratulations! Exclusive offer: win big discounts, claim your free gift today, limited time deal, click now. Buy now and get cashback.</p>') },
  /* control: an old, ordinary site */
  'example-shop.in': { '/': html('Example Shop – Handmade Pottery', '<p>Hand-thrown mugs and plates from Channapatna.</p>') },
};
export const RDAP = {
  'royalwin777.com': rdapRec(20), 'win-daily.in': rdapRec(12), 'luckyspin-pro.com': rdapRec(9), 'mescom-billpay-support.in': rdapRec(6),
  'kisan-reward-claim.com': rdapRec(4), 'qr-reward.in': rdapRec(30), 'example-shop.in': rdapRec(2900), 'bit.ly': rdapRec(6000),
  'mescom-alerts.in': rdapRec(15), 'old-portal.in': rdapRec(4000), 'tinyurl.com': rdapRec(8000), 'big-shop.in': rdapRec(3000),
};
/* DNS zone: name -> records. Names not listed are NXDOMAIN. */
export const ZONE = {
  'royalwin777.com': { A: ['203.0.113.10'] }, 'win-daily.in': { A: ['203.0.113.11'] }, 'luckyspin-pro.com': { A: ['203.0.113.12'] },
  'mescom-billpay-support.in': { A: ['203.0.113.13'] }, 'qr-reward.in': { A: ['203.0.113.14'] }, 'kisan-reward-claim.com': { A: ['203.0.113.15'] },
  'example-shop.in': { A: ['203.0.113.16'], MX: ['10 mx.example-shop.in.'], TXT: ['v=spf1 mx -all'] }, '_dmarc.example-shop.in': { TXT: ['v=DMARC1; p=reject'] },
  'bit.ly': { A: ['203.0.113.17'] }, 'old-portal.in': { A: ['203.0.113.20'] }, 'tinyurl.com': { A: ['203.0.113.21'] }, 'big-shop.in': { A: ['203.0.113.22'] }, 'collect-data.xyz': { A: ['203.0.113.18'] },
  // email sender domain: resolves, but has no MX, no SPF and no DMARC
  'mescom-alerts.in': { A: ['203.0.113.19'] },
  // a public-looking name that points into a private network (SSRF bait)
  'intranet-trick.com': { A: ['10.0.0.5'] },
};
const TYPE_NUM = { A: 1, AAAA: 28, MX: 15, TXT: 16 };
export function dohAnswer(name, type) {
  name = name.toLowerCase().replace(/\.$/, '');
  const z = ZONE[name];
  if (!z) return { Status: 3, Answer: [] };
  return { Status: 0, Answer: (z[type] || []).map(data => ({ name: name + '.', type: TYPE_NUM[type], TTL: 300, data: type === 'TXT' ? `"${data}"` : data })) };
}
export function fakeFetch(url) {
  const u = new URL(url);
  const page = (SITES[u.hostname] || {})[u.pathname];
  if (!page) return Promise.resolve(new Response('not found', { status: 404, headers: { 'content-type': 'text/html' } }));
  if (typeof page === 'string') return Promise.resolve(new Response(page, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } }));
  return Promise.resolve(new Response(page.body || null, { status: page.status, headers: page.headers }));
}
export function fakeDeps(extra = {}) {
  return {
    fetch: fakeFetch,
    resolve: async host => (ZONE[host.toLowerCase()] || {}).A || [],
    doh: async (name, type) => dohAnswer(name, type),
    rdap: async domain => RDAP[domain] || null,
    env: {},
    ...extra,
  };
}
