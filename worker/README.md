# Echchara live inspector (Cloudflare Worker)

The website is static (GitHub Pages), and browsers block a page from reading other websites (CORS).
This small worker opens a link on the server side and returns a JSON report the website turns into
the **Detailed analysis** panel:

- the full redirect chain (HTTP 3xx, `<meta http-equiv="refresh">` and `location = …` scripts), so short links are unshortened
- the final page: status, content type, title, meta description, visible text, forms and their `action`
  targets, password / OTP / card / PAN / Aadhaar / UPI inputs, outside script domains, `.apk` / `.exe` / `.zip`
  downloads and `upi://` payment links
- domain age and registrar (RDAP via rdap.org) and DNS (A, AAAA, MX, SPF, DMARC via Cloudflare DNS-over-HTTPS)
- optional threat intel: Google Safe Browsing and URLhaus, when their keys are set

Without the worker the website still works: it checks DNS and domain age directly from the browser
(dns.google and rdap.org allow this), but it cannot see what is on the page, so unknown sites are shown as
**Unverified · Needs caution** instead of "Looks safe".

## Safety limits

- only `http` and `https`, on ports 80, 443, 8080 and 8443
- every hop's hostname is resolved first; private, loopback, link-local, CGNAT, multicast and
  IPv6 unique-local addresses are refused (also for redirects, and IPv4-mapped IPv6)
- `localhost`, `*.local`, `*.internal` and similar names are refused
- at most 8 redirects, 6 s per request, 15 s in total, and 1 MB of page body
- it returns only extracted facts, never the raw page, so it can't be used as an open proxy
- CORS answers only the origins in `ALLOWED_ORIGINS`

## Deploy (about 5 minutes, free plan is enough)

1. Create a free Cloudflare account at https://dash.cloudflare.com/sign-up
2. From this folder:
   ```sh
   cd worker
   npx wrangler login
   npx wrangler deploy
   ```
   Wrangler prints the URL, for example `https://echchara-inspector.<your-subdomain>.workers.dev`.
3. Put that URL in `docs/index.html`:
   ```js
   const INSPECTOR_API_URL = 'https://echchara-inspector.<your-subdomain>.workers.dev';
   ```
   and push. To try it first without editing the file, run this in the browser console on the site:
   `localStorage.setItem('ec-live-cfg', JSON.stringify({inspector:'https://…workers.dev'}))`
4. Optional threat intel:
   ```sh
   npx wrangler secret put GSB_API_KEY        # Google Cloud console → Safe Browsing API key
   npx wrangler secret put URLHAUS_AUTH_KEY   # https://auth.abuse.ch/
   ```
5. Optional but recommended before a public launch: in the Cloudflare dashboard add a rate-limiting
   rule for the worker (for example 30 requests per minute per IP).

Check it works: `curl "https://echchara-inspector.<your-subdomain>.workers.dev/?url=example.com"`

## Tests

```sh
node --test worker/test/          # worker logic: SSRF blocks, redirects, extraction, limits
node tests/live-e2e.mjs           # the website in a real browser (needs: npm i -g agent-browser)
```

Both run against a fake internet in `tests/fake-internet.mjs`, so they need no network access.
