# Costorah Personal: the public website

The landing page lives in [`site/`](../site): plain HTML and CSS, no JavaScript, no build step, no analytics. It is
meant for Cloudflare Pages on a subdomain of costorah.com (planned: `personal.costorah.com`). It is separate from the
cloud server that testers sign in to (`app.costorah.com`, which runs `costorah-cloud` on a VM; see the README).

| File | What |
|---|---|
| `site/index.html` | The page |
| `site/styles.css` | Styles, light and dark (follows the visitor's system setting) |
| `site/_headers` | Security and cache headers that Cloudflare Pages adds to every response (CSP allows only the site's own files) |
| `site/logo.svg` | Logo and favicon |
| `site/img/` | Screenshots from a test build with made-up data (WebP) |
| `site/fonts/` | Plus Jakarta Sans, self-hosted (SIL Open Font License, `OFL.txt`) |

The look follows costorah.com: background `#ECEBE7`, white cards, ink `#141414`, lime `#CFF26A`, soft grey `#F2F1EE`,
green `#2FA36B`, and the warm gradient `#FFA45C → #FED46B → #D2F06A`.

`python3 scripts/check-site.py` checks local links, anchors, image alt text and sizes, and that there are no scripts.
CI runs it on every pull request.

## Cloudflare Pages settings

In the Cloudflare dashboard: **Workers & Pages → your Pages project → Settings → Build**.

| Setting | Value |
|---|---|
| Framework preset | None |
| Build command | empty (if the form insists on one, use `exit 0`) |
| Build output directory | `site` |
| Root directory | empty (the repository root) |
| Production branch | `main` |
| Build watch paths (optional) | include `site/*`, so Rust-only changes don't redeploy the site |

Then **Retry deployment** (or push to `main`). The earlier failure (`npm run build` → no `package.json`) came from the
build command; this repository has no Node project, so the build command must be empty.

Every pull request also gets a preview at `https://<hash>.<project>.pages.dev`, which is the quickest way to see a
change in a real browser.

## Custom domain and DNS

1. In the Pages project: **Custom domains → Set up a custom domain →** `personal.costorah.com`.
2. Because costorah.com's DNS is on Cloudflare, Pages adds the record itself:
   `CNAME  personal  →  <project>.pages.dev`, proxied (orange cloud). Add the domain through Pages first; a CNAME made
   by hand alone gives a 522 error until the domain is added in Pages.
3. Wait for the domain's status to read **Active** (usually a few minutes; the certificate is issued automatically).

**Keep `app.costorah.com` off this Pages project.** It must point at the cloud server's VM (an `A` record, see the
deployment guide). If `app.costorah.com` was added to the Pages project's custom domains, remove it there.

## Changing names later

- **The site's own hostname** is not written anywhere in `site/`, so another subdomain needs only steps 1–3 above.
- **The sign-up and sign-in address** (`https://app.costorah.com/`) appears in `site/index.html`. To change it:
  `sed -i 's#https://app.costorah.com#https://NEW-HOST#g' site/index.html`, and update `ALLOWED_HOSTS` in
  `scripts/check-site.py`.

## Keeping it true

Every claim on the page comes from the README and `docs/` as of the commit that added it. When a feature changes, or
the first signed release is published (the "Get started" section still says to build from source), update the page
in the same pull request.
