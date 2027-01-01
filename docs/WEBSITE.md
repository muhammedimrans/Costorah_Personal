# Costorah Personal: the public website

The website lives in [`site/`](../site): ten plain HTML pages and one stylesheet, no JavaScript, no build step, no analytics. It is
served by Cloudflare Pages at `costorah.com`; every change to `main` goes online by itself. It is separate from the
account server (`app.costorah.com`, which runs `costorah-cloud` on a VM; see [deploy/gcp](../deploy/gcp/README.md)).

| File | What |
|---|---|
| `site/index.html` | Home (`/`) |
| `site/how-it-works.html` | How it works (`/how-it-works`): the hook, the four checks, failures, limits |
| `site/technology.html` | Technology (`/technology`): each part in plain words, what it is built on, the test behind it |
| `site/follow-a-session.html` | Follow a session (`/follow-a-session`): seven steps of a made-up session, switched with radio buttons and CSS, no JavaScript |
| `site/security.html` | Security (`/security`): what the audit tested, what is fixed in which version, what code cannot close, how to update |
| `site/install.html` | Install (`/install`): laptop, phone, day to day |
| `site/plans.html` | Plans (`/plans`): what Free, Pro and Power have, what the beta costs, paying. The limits come from `Plan` in `crates/costorah-cloud/src/billing.rs` |
| `site/docs.html` | Docs (`/docs`): guides on GitHub, commands, answers, words, tests, questions |
| `site/login.html` | Log in (`/login`): sends visitors on to `app.costorah.com` |
| `site/404.html` | Served by Pages for any unknown address |
| `site/styles-….css` | Styles for every page (one dark look) |
| `site/_headers` | Security and cache headers that Cloudflare Pages adds to every response (CSP allows only the site's own files) |
| `site/_redirects` | Short install addresses: `/install.sh` and `/install.ps1` redirect (302) to the latest GitHub release's installers |
| `site/logo.svg` | Logo and favicon |
| `site/img/` | Screenshots of the real dashboard (Undo, Activity) and the phone page, and the still of the film |
| `site/video/` | The film on Home (`/#video`): one minute, with a computer-made voice (Kokoro-82M, voice `af_heart`, Apache 2.0) and music made for it, and captions in `costorah.vtt`. The real v0.1.7 dashboard and phone page with the made-up user "sam". The README plays a copy that was uploaded on GitHub (`user-attachments/...`), because GitHub plays no other videos. When the dashboard, the prices or the free month change, make it again and upload it there again |
| `site/fonts/` | Instrument Sans and Geist Mono, self-hosted (SIL Open Font License, `OFL.txt`) |

The pages, their order in the header and the footer follow the company site (Home, How it works, Technology, Follow a
request, Deploy, Docs, Log in), with Personal's own content: "Follow a request" became "Follow a session" and "Deploy"
became "Install". Links between pages use clean URLs (`/how-it-works`), which Pages serves from `how-it-works.html`;
assets use paths from the site root (`/logo.svg`), so the 404 page works at any depth.

The look is a plain product site: a neutral dark ground so the pictures of the real product are the brightest thing on
the page. Only the logo and lime come from the company site. Keep to these:

- Ground `#121315`, panels one step lighter, thin lines between parts instead of separate floating cards.
- Lime `#CFF26A` is for the logo, small marks and the closing band on Home. Main buttons are white.
- Green, amber and red mean allowed, asked and blocked, and nothing else.
- Instrument Sans for all text, Geist Mono for commands. No capital labels above headings.
- Home opens with one drawing: four calls fall towards a laptop, and Costorah's layer lets two through, holds one
  and stops one. It is an inline SVG in `index.html`, moved by CSS (the `.g-` classes and the 9 s keyframes). It has a Pause
  switch, and visitors who ask for reduced motion see the finished picture. Everywhere else, show the real product.

The agents' logos on Home are inline SVGs, unchanged in shape and color, with a line saying they belong to their owners.
Anthropic, OpenAI and Google ask for permission before their logos are used, so remove a logo at once if its owner asks.

The pictures in `site/img/` are screenshots of the real v0.1.4 dashboard (`aineb-agent dashboard`) and the web app's
Approvals page, run locally with a made-up user ("sam") and project ("webshop"), light theme. Those ending in `-phone`
are shown on small screens. When the dashboard's look or wording changes, take them again the same way, and never use a
real person's activity. The answers under "See what it says before you install it" are the output of
`aineb-agent check`.

`python3 scripts/check-site.py` checks local links (clean URLs included), anchors across pages, that every page has the
same header navigation and footer and marks its own nav item, image alt text and sizes, and that there are no scripts
or inline styles. CI runs it on every pull request. To add a page, add it to `NAV_PAGES` in the script if it belongs in
the header, and copy the header and footer from another page exactly.

Browsers keep the stylesheet for up to four hours, so its file name carries a fingerprint of its content
(`styles-….css`). After a change to it, run `python3 scripts/check-site.py --rename-styles`: that renames the file and
updates the link in all ten pages. A `?v=...` after the name was not enough: a browser that opened the page while a new
version was going live could get the old styles under the new address and keep them.
On Security, the newest version's changes stand open and older versions are folded under "Earlier versions": with a new
version, move the old "New in" section there.
A changed picture needs a new file name for the same reason.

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

1. In the Pages project: **Custom domains → Set up a custom domain →** `costorah.com`.
2. Because costorah.com's DNS is on Cloudflare, Pages adds the record itself:
   `CNAME  costorah.com  →  <project>.pages.dev`, proxied (orange cloud). Add the domain through Pages first; a CNAME made
   by hand alone gives a 522 error until the domain is added in Pages.
3. Wait for the domain's status to read **Active** (usually a few minutes; the certificate is issued automatically).

**Keep the old address, `personal.costorah.com`, for good.** Install commands people copied, old release notes and older
versions of the app still name it. Leave its DNS record (proxied) and its custom domain in place, and send it on with a
Redirect Rule in Cloudflare: hostname equals `personal.costorah.com`, type Dynamic, expression
`concat("https://costorah.com", http.request.uri.path)`, status 301, **Preserve query string** on. Leave the MX and TXT
records of `costorah.com` alone: they are for support@costorah.com.

**Keep `app.costorah.com` off this Pages project.** It must point at the account server's VM (an `A` record, see the
deployment guide). If `app.costorah.com` was added to the Pages project's custom domains, remove it there.

## Changing names later

- **The site's own hostname** (`costorah.com`) is in the install commands on `site/install.html`, and in the README, the docs,
  the install scripts, the npm package, the release workflow and the plans link of the web app. Find them with
  `git grep -n 'costorah\.com/'`, then do steps 1–3 above and redirect the old name.
- **The sign-up and sign-in address** (`https://app.costorah.com`) appears on every page. To change it:
  `sed -i 's#https://app.costorah.com#https://NEW-HOST#g' site/*.html`, and update `ALLOWED_HOSTS` in
  `scripts/check-site.py`.

## Keeping it true

Every claim on the site comes from the code, the README and `docs/` as of the commit that changed it. The messages
quoted on Follow a session and How it works are copied from `crates/aineb-agent/src/service.rs`, `policy.rs` and
`mcpproxy.rs`, and the test counts from `corpus_tests.rs` (89 / 27 / 16). The answers under "Are the skills and tools
your AI uses safe?" on Home were tried with v0.1.4: a skill's script that sends an SSH key is blocked, and a skill file
that runs a program from the internet needs an OK. Its two outside facts link to their sources. When a feature, a message or a test count
changes, update the pages in the same pull request.

With every new version, search `site/` and the README for the old version number (now `0.1.8`).

With every release, or when an audit finding is fixed, also check: the version on Home, Install, Docs and Security; the numbers
and lists on Security, Home and Docs (the detailed reports are kept outside this repository); and the README's Security and Update
sections.
