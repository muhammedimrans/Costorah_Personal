# How we run app.costorah.com

These are the maintainer's notes for the account server behind [app.costorah.com](https://app.costorah.com) (accounts, passkeys,
laptop login, phone approvals). **You don't need any of this to use Costorah:** install the app and, if you like, make an
account at app.costorah.com. We don't offer or support running your own server.

It is one small Google Cloud VM: no failover, and the database is a single SQLite file. Only the account server runs here. The
app (`aineb-agent`) runs on each person's own computer and connects with `aineb-agent login --server https://app.costorah.com`.

```
person's browser / laptop──HTTPS──> [Cloudflare DNS, optional proxy] ──> VM: nginx :443 ──> costorah-cloud 127.0.0.1:8787
                                                                              (TLS, per-IP limit)   (SQLite on its own disk)
```

## What the script creates

All in one GCP project, named so `teardown.sh` can find them:

| Resource | Name | Notes |
|---|---|---|
| VPC network | `costorah-net` | its own network, so the firewall holds only the two rules below |
| Firewall | `costorah-allow-web` | TCP 80 and 443 from anywhere |
| Firewall | `costorah-allow-iap-ssh` | TCP 22 only from Google's IAP range (`35.235.240.0/20`): SSH works through `gcloud compute ssh --tunnel-through-iap`, port 22 is closed to the internet |
| Static IP | `costorah-ip` | the address the DNS record points at |
| Disk | `costorah-data` (10 GB) | holds `costorah-cloud.db` and `costorah-cloud.key`; survives deleting or rebuilding the VM |
| Snapshot schedule | `costorah-daily-snapshots` | daily snapshot of the data disk at 02:30 IST, kept 7 days |
| VM | `costorah-vm` | `e2-small`, Debian 12, Shielded VM, OS Login, no Google service account (the VM needs no GCP API access) |

Everything that Google bills for (IP, disk, snapshot schedule, VM) waits for your `y` first. The GCP pricing
calculator gives the current monthly cost for your region; an `e2-small` with a 20 GB boot disk and a 10 GB data disk
is a small monthly amount, and deleting it all with `teardown.sh` stops the charges (snapshots excepted, see below).

On the VM, `provision.sh` installs from Debian's own packages: nginx, certbot, msmtp and sqlite3, plus the Rust
toolchain (rustup, as an unprivileged build user) to build `costorah-cloud` from the exact commit you deployed. The
server runs as its own `costorah` user under a locked-down systemd unit (`ProtectSystem=strict`, no capabilities,
write access only to `/var/lib/costorah`). Automatic Debian security updates stay on.

## Deploy

1. Open [Google Cloud Shell](https://shell.cloud.google.com) (it is already signed in as you; nothing to paste).
2. Get the code and run the script:

   ```sh
   git clone https://github.com/muhammedimrans/Costorah_Personal.git
   cd Costorah_Personal
   gcloud billing accounts list          # note the ID if you want a new project
   PROJECT_ID=costorah-test-$RANDOM BILLING_ACCOUNT=XXXXXX-XXXXXX-XXXXXX deploy/gcp/deploy.sh
   ```

   Use an existing project instead by giving its id and leaving out `BILLING_ACCOUNT`. Other settings are listed at the
   top of `deploy.sh` (`DOMAIN`, `REGION`, `ZONE`, `MACHINE_TYPE`, `SIGNUP`, `LE_EMAIL`).
3. When the script prints the static IP, set up DNS in Cloudflare (next section), then press Enter in Cloud Shell.
4. On the VM, certbot asks you to agree to the Let's Encrypt terms and for an e-mail for expiry notices. The first
   build takes 10 to 20 minutes on an `e2-small`.
5. Open `https://app.costorah.com`. You should see the Costorah sign-in page.

## Update after a change

When a change to the cloud server is merged into main, run this in Cloud Shell, in the checkout you deployed from:

```sh
cd Costorah_Personal
deploy/gcp/update.sh                                  # after the first update
PROJECT_ID=costorah-personal deploy/gcp/update.sh     # the first time (or if Cloud Shell's home folder was reset)
```

`update.sh` pulls main and runs `deploy.sh --update`, which creates nothing in Google Cloud and leaves the IP, disk,
DNS, certificate, database, signing key, `/etc/costorah/cloud.env` and mail settings alone. It sends the code to the
VM, rebuilds, and restarts the server, which keeps answering until the restart (a few seconds). The project, zone and
domain are remembered in `~/.config/costorah/gcp-deploy.env` in Cloud Shell after each successful run.

The build folder on the VM is kept between runs and only files whose content changed are copied in, so an update
recompiles only the Costorah crates that changed, not the dependencies. On a fast machine that took 9 seconds against
87 for a full build; on the `e2-small` expect a couple of minutes instead of the first build's ~20 (an estimate). A
new Rust compiler forces a full rebuild, so the compiler on the VM is only updated when you ask:
`RUST_UPDATE=yes deploy/gcp/update.sh`.

Only cloud server changes need this. The website (`site/`) goes out through Cloudflare Pages on merge, and laptops
update the agent themselves (below).

Running `deploy.sh` without `--update` is also safe: it keeps everything that exists and deploys the current commit.

### Updating the agent on a laptop or VM

Built from a checkout of this repository: `scripts/update-agent.sh` in that checkout pulls main, builds
`aineb-agent`, puts it where the login service runs it from, restarts the service (systemd `--user` on Linux,
launchd on macOS) and runs `aineb-agent doctor`. Installed from a release (the one-line installer, `npx costorah`,
Homebrew or the `.deb`): `aineb-agent update` gets the newest signed release.

## Cloudflare DNS for app.costorah.com

1. If `app.costorah.com` is attached to your Cloudflare Pages project, remove it there first
   (**Workers & Pages** > the project > **Custom domains**), otherwise Pages keeps its own record for the name.
2. **DNS** > **Records** > add (or edit):
   - Type `A`, Name `app`, IPv4 address: the static IP the script printed
   - Proxy status: **DNS only** (grey cloud)
3. Wait until the script sees the name resolve to the IP and gets the certificate.

Turning the orange-cloud proxy on afterwards is optional:

- Set **SSL/TLS** > **Overview** to **Full (strict)**. Anything less sends traffic from Cloudflare to the VM without
  checking the VM's certificate.
- The per-IP limit keeps working: nginx takes the client address from `CF-Connecting-IP`, but only on requests that
  come from Cloudflare's published ranges (fetched each time `provision.sh` runs), so nobody can fake it by sending
  that header straight to the VM.
- Certificate renewal keeps working with the proxy on, also with **Always Use HTTPS**, because the challenge path is
  answered on both port 80 and 443.
- Passkeys are tied to `app.costorah.com` (the WebAuthn relying party is the host of `COSTORAH_CLOUD_ORIGIN`), not
  to the IP or to whether the proxy is on. If you later move the app to another name, existing passkeys stop working
  there and people make new ones.

## E-mail for sign-up codes

Until mail is set up, the cloud writes each sign-up code to its log instead of sending it (fine for your own first
test: `sudo journalctl -u costorah-cloud | grep -A3 "mail to"`). For everybody else, set up sending:

```sh
gcloud compute ssh costorah-vm --zone=asia-south1-a --tunnel-through-iap --project=PROJECT_ID -- -t sudo costorah-mail-setup
```

It asks for your mail provider's SMTP server, port, user name, the From address and the password (not shown, not
sent anywhere but `/etc/msmtprc` on the VM, readable only by root and the `costorah` group), can send a test message,
and restarts the cloud. **Google Cloud blocks outgoing port 25**, so use the provider's submission port 587 (or 465).
The From address must be one the provider lets you send as.

**As `support@costorah.com`, free of charge:**

1. *Receiving, with Cloudflare:* in Email Routing, make `support@costorah.com` and let it forward to your own mailbox.
   Cloudflare adds the MX records.
2. *Sending, with Resend:* add the domain `costorah.com` and its DNS records (they sign the mail; without them codes land
   in spam). Leave receiving off there, Cloudflare does that. The free plan sends 100 e-mails a day.
3. Make an API key with sending access only, for this domain only.
4. Run the command above: server `smtp.resend.com`, port `465`, user name `resend`, From `support@costorah.com`,
   password: the key.

Any other SMTP relay works too. Each e-mail goes out as plain text and as a page with the logo. The logo is inside the
message, so opening it loads nothing from a server.

## Day to day

```sh
# on the VM (gcloud compute ssh costorah-vm --zone=asia-south1-a --tunnel-through-iap --project=PROJECT_ID)
sudo costorah-admin invite create --count 5 --days 28 --note "first testers"   # codes are shown only once
sudo costorah-admin invite list
sudo costorah-admin stats
sudo journalctl -u costorah-cloud -f                                           # server log
sudoedit /etc/costorah/cloud.env && sudo systemctl restart costorah-cloud      # settings
```

The deployment starts with `COSTORAH_SIGNUP=invite`, so only people with a code can sign up. Send them
`https://app.costorah.com/?invite=CST-XXXX-XXXX-XXXX`. Set `COSTORAH_SIGNUP=open` in `/etc/costorah/cloud.env` to
let anyone sign up. Every account gets every feature until you switch the plans on.

### Plans and plan keys

```sh
# a key for yourself and your helpers: no limits, for 20 accounts. Shown only once; keep it like a password
sudo costorah-admin key create --plan unlimited --uses 20 --days 365 --note "owner and testers"
# somebody who paid you outside the app: Pro for a year (`pro` is up to 3 laptops, `power` up to 10)
sudo costorah-admin account plan someone@example.com pro --for-days 365
sudo costorah-admin account plan someone@example.com none     # take it back
sudo costorah-admin account codes someone@example.com         # new recovery codes for an owner who lost everything; be sure who it is
sudo costorah-admin key list
sudo costorah-admin key revoke CST-XXXX-XXXX-XXXX             # nobody new can use it; accounts keep what they have
```

A plan key works in two ways: as the invite code of a new account, and under **Account and plan > Have a plan key?** in an
account that exists (shown once the plans are on). Each account can use a key once.

**To switch the plans on,** put `COSTORAH_PLANS=on` in `/etc/costorah/cloud.env` and restart the server. From that moment every
account that exists has 30 free days of Pro, and every new one 30 days from its sign-up (`COSTORAH_TRIAL_DAYS` changes the
number). After that it is on Free and gets an e-mail that says so. Before you do it:

- Real mail must work (`sudo costorah-mail-setup`). Otherwise nobody hears about it, and the server's log says so.
- People must be able to buy a plan, or the e-mail asks for something that cannot be done.
- Use your own key first, so that your laptops stay connected without a limit.

Setting it to `off` again gives everybody everything back. The free days then start anew when it is switched on the next time.

### Settings

In `/etc/costorah/cloud.env`; restart the server after a change.

| Setting | What it does |
|---|---|
| `COSTORAH_SIGNUP` | `invite` (a code is needed, as now), `open` (anyone) or `closed` (nobody new) |
| `COSTORAH_PLANS`, `COSTORAH_TRIAL_DAYS` | Free (1 laptop, the phone included) and Pro, with free days first; off means everything for everybody |
| `COSTORAH_MAIL` | how codes are sent; `costorah-mail-setup` fills it in |
| `COSTORAH_PUSH_HOSTS` | more push services than those of the browsers (Google, Mozilla, Microsoft, Apple) |
| `COSTORAH_MAX_*` | limits against floods, see `Limits` in `crates/costorah-cloud/src/lib.rs` |
| `COSTORAH_STRIPE_SECRET`, `COSTORAH_STRIPE_WEBHOOK_SECRET`, `COSTORAH_STRIPE_PRICE_PRO`, `COSTORAH_STRIPE_PRICE_POWER` | payments with Stripe, off without them. The webhook is `/v1/stripe/webhook` (events `checkout.session.completed`, `customer.subscription.*`). Test keys only, unless `COSTORAH_STRIPE_LIVE=yes` |

## Backups

- **Automatic:** the data disk is snapshotted every day and each snapshot is kept 7 days
  (Compute Engine > Snapshots). To restore: create a disk from a snapshot, stop the VM, swap it in for
  `costorah-data` (same device name), start the VM.
- **A copy you download.** The snapshots live in the same Google project as the server, so they do not help when the
  project itself is lost. Once a week, and before every update, take a copy out. It is encrypted on the way with a
  passphrase you choose (keep that in your password manager), and never lies readable outside the server's own folder:

  ```sh
  vm() { gcloud compute ssh costorah-vm --zone=asia-south1-a --tunnel-through-iap --project=PROJECT_ID -- "$@"; }
  vm 'sudo -u costorah sh -c "umask 077; sqlite3 /var/lib/costorah/costorah-cloud.db \".backup /var/lib/costorah/copy.db\""'
  vm 'sudo cat /var/lib/costorah/copy.db' | gpg --symmetric --cipher-algo AES256 -o costorah-$(date +%F).db.gpg
  vm 'sudo rm /var/lib/costorah/copy.db'
  ```

- **The signing key** `/var/lib/costorah/costorah-cloud.key` signs the rules the laptops check. If it is lost, every
  laptop has to log in again; if it is stolen, someone could sign rules in your name. Take one encrypted copy, once:

  ```sh
  vm 'sudo cat /var/lib/costorah/costorah-cloud.key' | gpg --symmetric --cipher-algo AES256 -o costorah-cloud.key.gpg
  ```

  Download both `.gpg` files from Cloud Shell and keep them outside Google Cloud (for example on a USB drive). Delete the
  database copy of the week before each time: the privacy policy promises that deleted accounts leave the backups after 7 days. To
  restore: `gpg -d` the file, put it back at the same path, owned by `costorah` with mode 0600, and start the server.
- **A missing key stops the server.** If accounts exist but the key file is gone, the server does not start, instead of
  making a new key unnoticed. Put the copy back. Only when there is no copy, start once with
  `COSTORAH_CLOUD_NEW_KEY=yes` in `/etc/costorah/cloud.env`, remove that line again, and tell people to run
  `aineb-agent login` again.
- **Try a restore** before you invite people, and once every few months: a backup that was never restored is a guess.

## Know when it is down

systemd restarts the server when it crashes, and also when it stops answering (its watchdog, one minute). To hear about
an outage yourself, add an uptime check: Google Cloud console > **Monitoring** > **Uptime checks** > **Create**, protocol
HTTPS, host `app.costorah.com`, path `/healthz`, every 5 minutes, with an e-mail notification channel. `/healthz`
answers `ok` only while the server can read its database.

## Remove it all

```sh
PROJECT_ID=... deploy/gcp/teardown.sh                  # asks before each deletion; the database disk only if you type its name
PROJECT_ID=... deploy/gcp/teardown.sh --whole-project  # or shut down the whole project (restorable for about 30 days)
```

Snapshots already taken are kept until you delete them (the script lists them). Remove the `app` record in
Cloudflare too.

## Notes and limits

- The cloud listens only on `127.0.0.1:8787`; nginx is the only thing on the public ports.
- nginx limits `/v1/signup/*`, `/v1/login/*` and `/v1/device/code` to about 30 requests a minute per client IP
  (burst 10), answering 429 above that. The cloud's own caps (`COSTORAH_MAX_*`) still apply.
- Requests to any other host name, or to the bare IP, are dropped.
- The server sends HSTS with a one-year lifetime, so browsers only ever use HTTPS for this name.
- **No visitor log.** nginx writes no access log, and of errors only those that stop it, because the others carry IP addresses. For
  the limits, the client's address is kept in memory, and scrambled for a few minutes in the database. To look into an attack
  you would have to switch the log on first.
