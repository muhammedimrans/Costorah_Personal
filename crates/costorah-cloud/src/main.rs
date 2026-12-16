//! costorah-cloud: the hosted part of Costorah. One binary and one SQLite file; put any TLS-terminating proxy in
//! front of it (Caddy, nginx, a load balancer). Nothing here is specific to a hosting provider.
//!
//! Settings (environment):
//!   COSTORAH_CLOUD_ORIGIN   public origin of the web app, e.g. https://app.example.com (required; http only for localhost)
//!   COSTORAH_CLOUD_LISTEN   address to listen on (default 127.0.0.1:8787)
//!   COSTORAH_CLOUD_DB       SQLite file (default ./costorah-cloud.db)
//!   COSTORAH_PUSH_HOSTS     extra Web Push hosts to allow, comma-separated (browser push services are allowed already)
//!   COSTORAH_CLOUD_KEY      the cloud's Ed25519 signing key, created with mode 0600 if missing (default ./costorah-cloud.key)
//!   COSTORAH_MAIL           stderr (default) or command:/usr/sbin/sendmail -t
//!   COSTORAH_MAIL_FROM      From address of sign-up e-mails (default Costorah <no-reply@HOST>)
//!   COSTORAH_STRIPE_SECRET  Stripe secret key; without it billing is off and every account has every feature
//!   COSTORAH_STRIPE_WEBHOOK_SECRET, COSTORAH_STRIPE_PRICE_PRO, COSTORAH_STRIPE_PRICE_POWER
//!                           webhook signing secret (whsec_...) and the Stripe price ids of the two paid plans
//!   COSTORAH_STRIPE_LIVE    yes to accept a live key (test keys only otherwise)

use costorah_cloud::{mail, router, AppState, Config};
use std::sync::Arc;

fn die(m: &str) -> ! {
    eprintln!("costorah-cloud: {m}");
    std::process::exit(1)
}

#[tokio::main]
async fn main() {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let origin = env("COSTORAH_CLOUD_ORIGIN").unwrap_or_else(|| die("set COSTORAH_CLOUD_ORIGIN, e.g. https://app.example.com or http://localhost:8787"));
    let origin = url::Url::parse(&origin).unwrap_or_else(|e| die(&format!("COSTORAH_CLOUD_ORIGIN: {e}")));
    let host = origin.host_str().unwrap_or("localhost").to_string();
    let cfg = Config {
        origin,
        db_path: env("COSTORAH_CLOUD_DB").unwrap_or_else(|| "costorah-cloud.db".into()),
        key_path: Some(env("COSTORAH_CLOUD_KEY").unwrap_or_else(|| "costorah-cloud.key".into()).into()),
        mail_from: env("COSTORAH_MAIL_FROM").unwrap_or_else(|| format!("Costorah <no-reply@{host}>")),
    };
    let mailer = mail::from_env(env("COSTORAH_MAIL").as_deref()).unwrap_or_else(|e| die(&e));
    let stripe = costorah_cloud::billing::Stripe::from_env(&env).unwrap_or_else(|e| die(&e));
    if let Some(s) = &stripe {
        eprintln!("costorah-cloud: billing on ({} mode)", if s.live { "LIVE" } else { "test" });
    }
    let st = Arc::new(
        AppState::new(cfg, mailer).unwrap_or_else(|e| die(&e)).with_pusher(costorah_cloud::push::Pusher::from_env(env("COSTORAH_PUSH_HOSTS").as_deref())).with_billing(stripe),
    );
    let listen = env("COSTORAH_CLOUD_LISTEN").unwrap_or_else(|| "127.0.0.1:8787".into());
    let l = tokio::net::TcpListener::bind(&listen).await.unwrap_or_else(|e| die(&format!("bind {listen}: {e}")));
    let fp = aineb_core::cloudproto::fingerprint(&st.server_pubkey());
    eprintln!("costorah-cloud listening on {listen} for {} (cloud key {fp})", st.cfg.origin);
    let sweeper = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            let c = sweeper.db.lock().unwrap();
            costorah_cloud::db::sweep(&c, costorah_cloud::now());
        }
    });
    axum::serve(l, router(st)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await.unwrap_or_else(|e| die(&e.to_string()));
}
