//! costorah-cloud: the hosted part of Costorah. One binary and one SQLite file; put any TLS-terminating proxy in
//! front of it (Caddy, nginx, a load balancer). Nothing here is specific to a hosting provider.
//!
//! Settings (environment):
//!   COSTORAH_CLOUD_ORIGIN   public origin of the web app, e.g. https://app.example.com (required; http only for localhost)
//!   COSTORAH_CLOUD_LISTEN   address to listen on (default 127.0.0.1:8787)
//!   COSTORAH_CLOUD_DB       SQLite file (default ./costorah-cloud.db)
//!   COSTORAH_PUSH_HOSTS     extra Web Push hosts to allow, comma-separated (browser push services are allowed already)
//!   COSTORAH_CLOUD_KEY      the cloud's Ed25519 signing key, created with mode 0600 if missing (default ./costorah-cloud.key)
//!   COSTORAH_CLOUD_NEW_KEY  yes for one start: make a new signing key although accounts exist (the old one is lost)
//!   COSTORAH_MAIL           stderr (default on localhost; elsewhere it must be set) or command:/usr/sbin/sendmail -t
//!   COSTORAH_MAIL_FROM      From address of sign-up e-mails (default Costorah <no-reply@HOST>)
//!   COSTORAH_STRIPE_SECRET  Stripe secret key; without it billing is off and every account has every feature
//!   COSTORAH_STRIPE_WEBHOOK_SECRET, COSTORAH_STRIPE_PRICE_PRO, COSTORAH_STRIPE_PRICE_POWER
//!                           webhook signing secret (whsec_...) and the Stripe price ids of the two paid plans
//!   COSTORAH_STRIPE_LIVE    yes to accept a live key (test keys only otherwise)
//!                           (COSTORAH_STRIPE_PRICE_POWER may be left out: then only Free and Pro are sold)
//!   COSTORAH_SIGNUP         open (default), invite (private beta: an invite code is needed) or closed
//!
//! Commands for the operator (they use COSTORAH_CLOUD_DB and may run while the server runs):
//!   costorah-cloud invite create [--count N] [--uses N] [--days N] [--note TEXT]
//!   costorah-cloud invite list
//!   costorah-cloud invite revoke CODE-or-ID
//!   costorah-cloud stats    counts for watching the beta (accounts, active laptops, plans, phone approvals)

use costorah_cloud::{mail, router, AppState, Config};
use std::sync::Arc;

fn die(m: &str) -> ! {
    eprintln!("costorah-cloud: {m}");
    std::process::exit(1)
}

fn admin(args: &[String], env: &dyn Fn(&str) -> Option<String>) {
    let db_path = env("COSTORAH_CLOUD_DB").unwrap_or_else(|| "costorah-cloud.db".into());
    let c = costorah_cloud::db::open(&db_path).unwrap_or_else(|e| die(&e));
    let t = costorah_cloud::now();
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        ["invite", "create", rest @ ..] => {
            let (mut count, mut uses, mut days, mut note) = (1u32, 1u32, 30u32, String::new());
            let mut it = rest.iter();
            while let Some(f) = it.next() {
                let mut num = |what: &str| it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or_else(|| die(&format!("{what} needs a number")));
                match *f {
                    "--count" => count = num("--count"),
                    "--uses" => uses = num("--uses"),
                    "--days" => days = num("--days"),
                    "--note" => note = it.next().map(|s| s.to_string()).unwrap_or_default(),
                    other => die(&format!("invite create: unknown option {other}")),
                }
            }
            let codes = costorah_cloud::beta::create(&c, count, uses, days, &note, t).unwrap_or_else(|e| die(&e));
            eprintln!("{} code(s), each good for {uses} sign-up(s) within {days} day(s). They are shown only now:", codes.len());
            for code in codes {
                println!("{code}");
            }
        }
        ["invite", "list"] => {
            for v in costorah_cloud::beta::list(&c, t).unwrap_or_else(|e| die(&e)) {
                println!("{}  {}  used {:>3}, {:>3} left, expires in {:>4} day(s)  {}", v["id"].as_str().unwrap_or(""), if v["active"] == true { "active " } else { "stopped" }, v["used"], v["uses_left"],
                    (v["expires_at"].as_i64().unwrap_or(0) - t).max(0) / 86400, v["note"].as_str().unwrap_or(""));
            }
        }
        ["invite", "revoke", which] => match costorah_cloud::beta::revoke(&c, which).unwrap_or_else(|e| die(&e)) {
            0 => die("no such code"),
            n => println!("Stopped {n} code(s)."),
        },
        ["stats"] => println!("{}", serde_json::to_string_pretty(&costorah_cloud::beta::stats(&c, t).unwrap_or_else(|e| die(&e))).unwrap()),
        _ => die("commands: invite create [--count N] [--uses N] [--days N] [--note TEXT] | invite list | invite revoke CODE | stats"),
    }
}

/// Under systemd with WatchdogSec= (deploy/gcp/provision.sh), say "still alive" for as long as the server runs and its
/// database answers. When it stops, systemd restarts the server (CP-41).
fn spawn_watchdog(st: Arc<AppState>) {
    #[cfg(unix)]
    {
        let Some(every) = std::env::var("WATCHDOG_USEC").ok().and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0) else { return };
        let Some(sock) = std::env::var_os("NOTIFY_SOCKET") else { return };
        tokio::spawn(async move {
            loop {
                let (st, sock) = (st.clone(), sock.clone());
                // both through a request worker and a blocking one, so a stuck pool counts too
                let _ = tokio::task::spawn_blocking(move || match st.healthy() {
                    Ok(()) => {
                        let _ = std::os::unix::net::UnixDatagram::unbound().and_then(|s| s.send_to(b"WATCHDOG=1", &sock));
                    }
                    Err(e) => eprintln!("costorah-cloud: the database does not answer: {e}"),
                })
                .await;
                tokio::time::sleep(std::time::Duration::from_micros(every / 3)).await;
            }
        });
    }
    #[cfg(not(unix))]
    let _ = st;
}

#[tokio::main]
async fn main() {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        admin(&args, &env);
        return;
    }
    let signup = match env("COSTORAH_SIGNUP") {
        None => costorah_cloud::beta::Signup::Open,
        Some(v) => costorah_cloud::beta::Signup::parse(&v).unwrap_or_else(|| die("COSTORAH_SIGNUP must be open, invite or closed")),
    };
    let origin = env("COSTORAH_CLOUD_ORIGIN").unwrap_or_else(|| die("set COSTORAH_CLOUD_ORIGIN, e.g. https://app.example.com or http://localhost:8787"));
    let origin = url::Url::parse(&origin).unwrap_or_else(|e| die(&format!("COSTORAH_CLOUD_ORIGIN: {e}")));
    let host = origin.host_str().unwrap_or("localhost").to_string();
    let cfg = Config {
        origin,
        db_path: env("COSTORAH_CLOUD_DB").unwrap_or_else(|| "costorah-cloud.db".into()),
        key_path: Some(env("COSTORAH_CLOUD_KEY").unwrap_or_else(|| "costorah-cloud.key".into()).into()),
        mail_from: env("COSTORAH_MAIL_FROM").unwrap_or_else(|| format!("Costorah <no-reply@{host}>")),
        new_key: env("COSTORAH_CLOUD_NEW_KEY").as_deref() == Some("yes"),
    };
    // printing sign-up and recovery codes to the log is for a test of your own, never by accident
    match env("COSTORAH_MAIL").as_deref() {
        None if cfg.origin.scheme() == "https" => die("set COSTORAH_MAIL: command:/usr/sbin/sendmail -t (or another mail command), or stderr to write the codes to this log while you test"),
        Some("stderr") => eprintln!("costorah-cloud: WARNING: mail is not set up; sign-up and recovery codes are written to this log"),
        _ => {}
    }
    let mailer = mail::from_env(env("COSTORAH_MAIL").as_deref()).unwrap_or_else(|e| die(&e));
    let stripe = costorah_cloud::billing::Stripe::from_env(&env).unwrap_or_else(|e| die(&e));
    if let Some(s) = &stripe {
        eprintln!("costorah-cloud: billing on ({} mode)", if s.live { "LIVE" } else { "test" });
    }
    let st = Arc::new(
        AppState::new(cfg, mailer).unwrap_or_else(|e| die(&e)).with_pusher(costorah_cloud::push::Pusher::from_env(env("COSTORAH_PUSH_HOSTS").as_deref())).with_billing(stripe).with_signup(signup),
    );
    let listen = env("COSTORAH_CLOUD_LISTEN").unwrap_or_else(|| "127.0.0.1:8787".into());
    let l = tokio::net::TcpListener::bind(&listen).await.unwrap_or_else(|e| die(&format!("bind {listen}: {e}")));
    let fp = aineb_core::cloudproto::fingerprint(&st.server_pubkey());
    eprintln!("costorah-cloud listening on {listen} for {} (cloud key {fp}, sign-up {})", st.cfg.origin, st.signup.name());
    let sweeper = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let c = sweeper.db();
            costorah_cloud::db::sweep(&c, costorah_cloud::now());
        }
    });
    spawn_watchdog(st.clone());
    axum::serve(l, router(st)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await.unwrap_or_else(|e| die(&e.to_string()));
}
