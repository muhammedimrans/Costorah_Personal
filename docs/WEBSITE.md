# Costorah Personal: the public website

The website lives in [`site/`](../site): nine plain HTML pages and one stylesheet, no JavaScript, no build step, no analytics. It is
meant for Cloudflare Pages on a subdomain of costorah.com (planned: `personal.costorah.com`). It is separate from the
cloud server that testers sign in to (`app.costorah.com`, which runs `costorah-cloud` on a VM; see the README).

| File | What |
|---|---|
| `site/index.html` | Home (`/`) |
| `site/how-it-works.html` | How it works (`/how-it-works`): the hook, the four checks, failures, limits |
| `site/technology.html` | Technology (`/technology`): each part in plain words, what it is built on, the test behind it |
| `site/follow-a-session.html` | Follow a session (`/follow-a-session`): seven steps of a made-up session, switched with radio buttons and CSS, no JavaScript |
| `site/security.html` | Security (`/security`): what the audit tested, what is fixed, what is open, how to update |
| `site/install.html` | Install (`/install`): laptop, phone, running your own cloud |
| `site/docs.html` | Docs (`/docs`): guides on GitHub, commands, answers, words, tests, questions |
| `site/login.html` | Log in (`/login`): sends visitors on to `app.costorah.com` |
| `site/404.html` | Served by Pages for any unknown address |
| `site/styles.css` | Styles for every page, light and dark (follows the visitor's system setting) |
| `site/_headers` | Security and cache headers that Cloudflare Pages adds to every response (CSP allows only the site's own files) |
| `site/_redirects` | Short install addresses: `/install.sh` and `/install.ps1` redirect (302) to the latest GitHub release's installers |
| `site/logo.svg` | Logo and favicon |
| `site/fonts/` | Plus Jakarta Sans, self-hosted (SIL Open Font License, `OFL.txt`) |

The pages, their order in the header and the footer follow costorah.com (Home, How it works, Technology, Follow a
request, Deploy, Docs, Log in), with Personal's own content: "Follow a request" became "Follow a session" and "Deploy"
became "Install". Links between pages use clean URLs (`/how-it-works`), which Pages serves from `how-it-works.html`;
assets use paths from the site root (`/styles.css`), so the 404 page works at any depth.

The look follows costorah.com: background `#ECEBE7`, white cards, ink `#141414`, lime `#CFF26A`, soft grey `#F2F1EE`,
green `#2FA36B`, and the warm gradient `#FFA45C → #FED46B → #D2F06A`.

`python3 scripts/check-site.py` checks local links (clean URLs included), anchors across pages, that every page has the
same header navigation and footer and marks its own nav item, image alt text and sizes, and that there are no scripts
or inline styles. CI runs it on every pull request. To add a page, add it to `NAV_PAGES` in the script if it belongs in
the header, and copy the header and footer from another page exactly.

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
- **The sign-up and sign-in address** (`https://app.costorah.com`) appears on every page. To change it:
  `sed -i 's#https://app.costorah.com#https://NEW-HOST#g' site/*.html`, and update `ALLOWED_HOSTS` in
  `scripts/check-site.py`.

## Keeping it true

Every claim on the site comes from the code, the README and `docs/` as of the commit that changed it. The messages
quoted on Follow a session and How it works are copied from `crates/aineb-agent/src/service.rs`, `policy.rs` and
`mcpproxy.rs`, and the test counts from `corpus_tests.rs` (89 / 27 / 16). When a feature, a message or a test count
changes, update the pages in the same pull request.

The pages say which fixes are in v0.1.1 and which come with v0.1.2: when v0.1.2 is published, search `site/` and the README for
`0.1.1` and `0.1.2`.

With every release, or when an audit finding is fixed, also check: the version on Home, Install, Docs and Security; the numbers
and lists on Security, Home and Docs (they come from `security/PRE_BETA_SECURITY_AUDIT.md`); and the README's Security and Update
sections.
