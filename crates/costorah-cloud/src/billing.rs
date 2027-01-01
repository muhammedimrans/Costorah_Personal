//! Phase 5: plans and Stripe billing.
//!
//! Billing is optional. A cloud started without Stripe settings and without `COSTORAH_PLANS=on` (a local one for tests, and
//! most tests) puts every account on the `unlimited` plan. With them, accounts start with free days of Pro, then are on
//! Free (`plans.rs`), and move to Pro (`pro`, or `power` for more laptops) with a key from the operator or through Stripe Checkout; Stripe tells us about changes through a signed webhook. Card details never reach this server.
//!
//! Only Stripe *test* keys are accepted unless `COSTORAH_STRIPE_LIVE=yes` is set on purpose.
//!
//! What a plan changes here:
//!   devices         how many laptops can join the account (laptops already joined keep working after a downgrade)
//!   phone           phone approvals and push notifications: on every plan for now, Free included
//! The remote kill switch is never behind a plan: stopping your agents always works.

use super::*;
use hmac::{Hmac, KeyInit, Mac};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Plan {
    Free,
    Pro,
    Power,
    /// no plans on this server, or a key from the operator: everything on
    Unlimited,
}

impl Plan {
    pub fn name(self) -> &'static str {
        match self {
            Plan::Free => "free",
            Plan::Pro => "pro",
            Plan::Power => "power",
            Plan::Unlimited => "unlimited",
        }
    }
    pub fn parse(s: &str) -> Option<Plan> {
        match s {
            "free" => Some(Plan::Free),
            "pro" => Some(Plan::Pro),
            "power" => Some(Plan::Power),
            _ => None,
        }
    }
    /// How many laptops the account may have. None: no limit.
    pub fn devices(self) -> Option<i64> {
        match self {
            Plan::Free => Some(1),
            Plan::Pro => Some(3),
            Plan::Power => Some(10),
            Plan::Unlimited => None,
        }
    }
    /// Phone approvals, notifications and putting files back from the phone. Every plan has them for now; the switch stays, so
    /// that the server, the pages and the laptop all follow this one line.
    pub fn phone(self) -> bool {
        true
    }
    /// A plan that somebody pays for. People see one paid plan, Pro, in two sizes.
    pub fn paid(self) -> bool {
        matches!(self, Plan::Pro | Plan::Power)
    }
    /// The name people see.
    pub fn label(self) -> &'static str {
        match self {
            Plan::Free => "Free",
            Plan::Pro | Plan::Power => "Pro",
            Plan::Unlimited => "Unlimited",
        }
    }
}

/// Stripe settings.
#[derive(Clone)]
pub struct Stripe {
    pub secret: String,
    pub webhook_secret: String,
    pub price_pro: String,
    /// Pro for up to 10 laptops. Optional: without it only Pro for 3 is offered
    pub price_power: Option<String>,
    /// `https://api.stripe.com` (a local fake in tests)
    pub api: String,
    pub live: bool,
}

impl std::fmt::Debug for Stripe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stripe").field("price_pro", &self.price_pro).field("price_power", &self.price_power).field("api", &self.api).field("live", &self.live).finish()
    }
}

impl Stripe {
    /// Read `COSTORAH_STRIPE_SECRET`, `COSTORAH_STRIPE_WEBHOOK_SECRET`, `COSTORAH_STRIPE_PRICE_PRO`,
    /// `COSTORAH_STRIPE_PRICE_POWER` and `COSTORAH_STRIPE_LIVE`. None when no secret is set.
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>) -> Result<Option<Stripe>, String> {
        let Some(secret) = env("COSTORAH_STRIPE_SECRET") else { return Ok(None) };
        let need = |k: &str| env(k).ok_or_else(|| format!("{k} is needed when COSTORAH_STRIPE_SECRET is set"));
        let s = Stripe {
            secret,
            webhook_secret: need("COSTORAH_STRIPE_WEBHOOK_SECRET")?,
            price_pro: need("COSTORAH_STRIPE_PRICE_PRO")?,
            price_power: env("COSTORAH_STRIPE_PRICE_POWER"),
            api: env("COSTORAH_STRIPE_API").unwrap_or_else(|| "https://api.stripe.com".into()),
            live: env("COSTORAH_STRIPE_LIVE").as_deref() == Some("yes"),
        };
        s.check()?;
        Ok(Some(s))
    }

    pub fn check(&self) -> Result<(), String> {
        let test = self.secret.starts_with("sk_test_") || self.secret.starts_with("rk_test_");
        if !test && !self.live {
            return Err("COSTORAH_STRIPE_SECRET is not a test key; set COSTORAH_STRIPE_LIVE=yes only when you mean to take real payments".into());
        }
        if !self.webhook_secret.starts_with("whsec_") {
            return Err("COSTORAH_STRIPE_WEBHOOK_SECRET should start with whsec_".into());
        }
        Ok(())
    }

    fn price(&self, p: Plan) -> Option<&str> {
        match p {
            Plan::Pro => Some(&self.price_pro),
            Plan::Power => self.price_power.as_deref(),
            _ => None,
        }
    }

    /// The paid plans someone can buy here.
    pub fn offered(&self) -> Vec<&'static str> {
        [Plan::Pro, Plan::Power].into_iter().filter(|p| self.price(*p).is_some()).map(|p| p.name()).collect()
    }

    fn plan_for_price(&self, price: &str) -> Option<Plan> {
        if price == self.price_pro {
            Some(Plan::Pro)
        } else if Some(price) == self.price_power.as_deref() {
            Some(Plan::Power)
        } else {
            None
        }
    }

    fn request(&self, method: &str, path: &str) -> ureq::Request {
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(std::time::Duration::from_secs(20)).build();
        agent.request(method, &format!("{}{path}", self.api.trim_end_matches('/'))).set("Authorization", &format!("Bearer {}", self.secret)).set("Stripe-Version", "2024-06-20")
    }

    /// End a subscription now (blocking). Fine when it has ended already.
    pub fn cancel(&self, sub: &str) -> Result<(), String> {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err("odd subscription id".into());
        }
        match self.request("DELETE", &format!("/v1/subscriptions/{sub}")).call() {
            Ok(_) | Err(ureq::Error::Status(404, _)) => Ok(()),
            Err(ureq::Error::Status(code, _)) => Err(format!("stripe {code}")),
            Err(e) => Err(format!("stripe: {e}")),
        }
    }

    /// POST a form to the Stripe API (blocking).
    pub fn post(&self, path: &str, form: &[(&str, String)]) -> Result<Value, String> {
        let pairs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        match self.request("POST", path).send_form(&pairs) {
            Ok(r) => r.into_string().ok().and_then(|b| serde_json::from_str::<Value>(&b).ok()).ok_or_else(|| "stripe: unreadable answer".to_string()),
            Err(ureq::Error::Status(code, r)) => {
                let v: Value = r.into_string().ok().and_then(|b| serde_json::from_str(&b).ok()).unwrap_or(Value::Null);
                Err(format!("stripe {code}: {}", v["error"]["message"].as_str().unwrap_or("error")))
            }
            Err(e) => Err(format!("stripe: {e}")),
        }
    }
}

/// The plan an account is on now.
pub fn plan_of(st: &AppState, c: &Connection, account: &str) -> R<Plan> {
    plans::standing(st.plans, c, account, now()).map(|s| s.plan).map_err(internal)
}

fn payment_required(msg: String) -> ApiError {
    ApiError(StatusCode::PAYMENT_REQUIRED, msg)
}

/// Refuse a new laptop when the account is at its plan's limit.
pub fn check_device_room(st: &AppState, c: &Connection, account: &str) -> R<()> {
    let plan = plan_of(st, c, account)?;
    if let Some(max) = plan.devices() {
        let n: i64 = c.query_row("SELECT COUNT(*) FROM devices WHERE account_id=?1", [account], |r| r.get(0)).map_err(internal)?;
        if n >= max {
            return Err(payment_required(format!("Your {} plan allows {max} laptop{}. Remove one, or choose a larger plan, to add another.", plan.label(), if max == 1 { "" } else { "s" })));
        }
    }
    Ok(())
}

/// Refuse phone features on plans without them.
pub fn check_phone(st: &AppState, c: &Connection, account: &str) -> R<()> {
    let plan = plan_of(st, c, account)?;
    if !plan.phone() {
        return Err(payment_required(format!("Phone approvals are not part of your plan ({}).", plan.label())));
    }
    Ok(())
}

async fn billing_get(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = session_account(&st, &headers)?;
    let c = st.db();
    let now_on = plans::standing(st.plans, &c, &account, now()).map_err(internal)?;
    let plan = now_on.plan;
    let status: Option<String> = c.query_row("SELECT plan_status FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    let used: i64 = c.query_row("SELECT COUNT(*) FROM devices WHERE account_id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    let customer: Option<String> = c.query_row("SELECT stripe_customer FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?;
    Ok(Json(json!({
        "enabled": st.plans.is_some(),
        // paid, key, trial or free
        "why": now_on.why,
        "test_mode": st.billing.as_ref().map(|b| !b.live),
        "plan": plan.name(), "status": status, "until": now_on.until,
        "devices": { "used": used, "limit": plan.devices() },
        "phone": plan.phone(),
        "can_manage": customer.is_some(),
        "offered": st.billing.as_ref().map(|b| b.offered()).unwrap_or_default(),
    })))
}

#[derive(Deserialize)]
struct CheckoutReq {
    plan: String,
}

async fn checkout(State(st): St, headers: HeaderMap, Json(r): Json<CheckoutReq>) -> R<Json<Value>> {
    let account = passkey_session_write(&st, &headers, "buying a plan")?;
    let stripe = st.billing.clone().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "billing is not set up on this server".into()))?;
    let plan = Plan::parse(&r.plan).filter(|p| p.paid()).ok_or_else(|| bad("plan must be pro or power"))?;
    let price = stripe.price(plan).ok_or_else(|| bad("that plan is not offered here"))?.to_string();
    let (email, customer, sub): (String, Option<String>, Option<String>) = {
        let c = st.db();
        c.query_row("SELECT email, stripe_customer, stripe_sub FROM accounts WHERE id=?1", [&account], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(internal)?
    };
    // one subscription per account; changing plans happens in Stripe's billing page
    if sub.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, "you already have a subscription; use Manage billing to change it".into()));
    }
    let origin = st.origin_str();
    let mut form = vec![
        ("mode", "subscription".to_string()),
        ("line_items[0][price]", price),
        ("line_items[0][quantity]", "1".into()),
        ("client_reference_id", account.clone()),
        ("metadata[account]", account.clone()),
        ("metadata[plan]", plan.name().into()),
        ("subscription_data[metadata][account]", account.clone()),
        ("success_url", format!("{origin}/?billing=done")),
        ("cancel_url", format!("{origin}/?billing=cancelled")),
    ];
    match customer {
        Some(cu) => form.push(("customer", cu)),
        None => form.push(("customer_email", email)),
    }
    let v = tokio::task::spawn_blocking(move || stripe.post("/v1/checkout/sessions", &form)).await.map_err(internal)?.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let url = v["url"].as_str().filter(|u| u.starts_with("https://")).ok_or_else(|| ApiError(StatusCode::BAD_GATEWAY, "Stripe did not return a checkout page".into()))?;
    Ok(Json(json!({ "url": url })))
}

async fn portal(State(st): St, headers: HeaderMap) -> R<Json<Value>> {
    let account = passkey_session_write(&st, &headers, "changing your billing")?;
    let stripe = st.billing.clone().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "billing is not set up on this server".into()))?;
    let customer: Option<String> = {
        let c = st.db();
        c.query_row("SELECT stripe_customer FROM accounts WHERE id=?1", [&account], |r| r.get(0)).map_err(internal)?
    };
    let customer = customer.ok_or_else(|| bad("there is no subscription to manage yet"))?;
    let form = vec![("customer", customer), ("return_url", format!("{}/", st.origin_str()))];
    let v = tokio::task::spawn_blocking(move || stripe.post("/v1/billing_portal/sessions", &form)).await.map_err(internal)?.map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e))?;
    let url = v["url"].as_str().filter(|u| u.starts_with("https://")).ok_or_else(|| ApiError(StatusCode::BAD_GATEWAY, "Stripe did not return a page".into()))?;
    Ok(Json(json!({ "url": url })))
}

/// How old a webhook's timestamp may be (Stripe's own libraries use 5 minutes).
pub const WEBHOOK_TOLERANCE_SECS: i64 = 300;

/// Check a `Stripe-Signature` header (`t=…,v1=…[,v1=…]`): HMAC-SHA256 of `"{t}.{body}"` with the endpoint secret.
pub fn verify_webhook(secret: &str, header: &str, body: &[u8], now: i64) -> Result<(), String> {
    let mut t: Option<i64> = None;
    let mut sigs = vec![];
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => t = v.parse().ok(),
            Some(("v1", v)) => sigs.push(v.to_string()),
            _ => {}
        }
    }
    let t = t.ok_or("no timestamp")?;
    if (now - t).abs() > WEBHOOK_TOLERANCE_SECS {
        return Err("timestamp too far from now".into());
    }
    for s in sigs {
        let Some(want) = hex_decode(&s) else { continue };
        let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|e| e.to_string())?;
        m.update(t.to_string().as_bytes());
        m.update(b".");
        m.update(body);
        if m.verify_slice(&want).is_ok() {
            return Ok(());
        }
    }
    Err("no valid signature".into())
}

/// Make a `Stripe-Signature` header (tests and local tools).
pub fn sign_webhook(secret: &str, body: &[u8], t: i64) -> String {
    let mut m = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    m.update(t.to_string().as_bytes());
    m.update(b".");
    m.update(body);
    format!("t={t},v1={}", aineb_core::canary::hex(&m.finalize().into_bytes()))
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

async fn webhook(State(st): St, headers: HeaderMap, body: Bytes) -> R<Json<Value>> {
    let stripe = st.billing.clone().ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "billing is not set up".into()))?;
    let sig = headers.get("stripe-signature").and_then(|v| v.to_str().ok()).ok_or_else(|| bad("missing Stripe-Signature"))?;
    verify_webhook(&stripe.webhook_secret, sig, &body, now()).map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("bad signature: {e}")))?;
    let ev: Value = serde_json::from_slice(&body).map_err(|_| bad("body must be JSON"))?;
    // both ways round: a test payment must not open a paid account either
    if ev["livemode"].as_bool() != Some(stripe.live) {
        return Err(bad(if stripe.live { "test-mode event on a live-mode server" } else { "live-mode event on a test-mode server" }));
    }
    let id = ev["id"].as_str().ok_or_else(|| bad("event without id"))?;
    let made = ev["created"].as_i64().unwrap_or(0);
    // noted and applied in one step: when applying fails, Stripe's next try is not taken for a duplicate (CP-40)
    let mut c = st.db();
    let tx = c.transaction().map_err(internal)?;
    if tx.execute("INSERT OR IGNORE INTO stripe_events (id, received_at) VALUES (?1, ?2)", params![id, now()]).map_err(internal)? == 0 {
        return Ok(Json(json!({ "ok": true, "duplicate": true })));
    }
    let handled = apply_event(&tx, &stripe, ev["type"].as_str().unwrap_or(""), &ev["data"]["object"], made)?;
    tx.commit().map_err(internal)?;
    Ok(Json(json!({ "ok": true, "handled": handled })))
}

/// What the account remembers about its subscription.
struct Current {
    sub: Option<String>,
    ended: Option<String>,
    event_at: i64,
}

/// Apply one event, made at `made`. Stripe may send events late and in any order, and an account can have a second
/// subscription that was never paid: only news about the account's own subscription counts, and never older news.
fn apply_event(c: &Connection, stripe: &Stripe, kind: &str, o: &Value, made: i64) -> R<bool> {
    let current = |account: &str| -> R<Option<Current>> {
        c.query_row("SELECT stripe_sub, stripe_ended, stripe_event_at FROM accounts WHERE id=?1", [account], |r| Ok(Current { sub: r.get(0)?, ended: r.get(1)?, event_at: r.get(2)? }))
            .optional()
            .map_err(internal)
    };
    match kind {
        "checkout.session.completed" => {
            let account = o["client_reference_id"].as_str().or(o["metadata"]["account"].as_str()).unwrap_or("");
            // a checkout can complete before the money arrives (bank debits): only grant the plan once it is paid,
            // or when nothing is due yet (a trial). The subscription events below then keep it current.
            let paid = matches!(o["payment_status"].as_str(), Some("paid" | "no_payment_required"));
            let Some(plan) = o["metadata"]["plan"].as_str().and_then(Plan::parse).filter(|p| p.paid() && paid) else { return Ok(false) };
            let Some(cur) = current(account)? else { return Ok(false) };
            let sub = o["subscription"].as_str();
            if sub.is_some() && (sub == cur.ended.as_deref() || (sub == cur.sub.as_deref() && made < cur.event_at)) {
                return Ok(false);
            }
            let n = c
                .execute(
                    "UPDATE accounts SET plan=?1, plan_status='active', stripe_customer=?2, stripe_sub=?3, stripe_event_at=?4 WHERE id=?5",
                    params![plan.name(), o["customer"].as_str(), sub, made, account],
                )
                .map_err(internal)?;
            Ok(n > 0)
        }
        "customer.subscription.created" | "customer.subscription.updated" | "customer.subscription.deleted" => {
            let deleted = kind == "customer.subscription.deleted";
            let status = if deleted { "canceled" } else { o["status"].as_str().unwrap_or("") };
            let item = &o["items"]["data"][0];
            let price = item["price"]["id"].as_str().unwrap_or("");
            // a subscription that is paid up, in a trial, or retrying a failed payment keeps its plan
            let plan = match (status, stripe.plan_for_price(price)) {
                ("active" | "trialing" | "past_due", Some(p)) => p,
                _ => Plan::Free,
            };
            let until = o["current_period_end"].as_i64().or(item["current_period_end"].as_i64());
            let account = o["metadata"]["account"].as_str().map(str::to_string).or_else(|| {
                c.query_row("SELECT id FROM accounts WHERE stripe_customer=?1", [o["customer"].as_str().unwrap_or("-")], |r| r.get(0)).optional().ok().flatten()
            });
            let (Some(account), Some(sub)) = (account, o["id"].as_str()) else { return Ok(false) };
            let Some(cur) = current(&account)? else { return Ok(false) };
            let ours = match cur.sub.as_deref() {
                Some(s) => s == sub && made >= cur.event_at,
                // the first news of a new subscription: it counts from when it gives a plan
                None => plan != Plan::Free && cur.ended.as_deref() != Some(sub),
            };
            if !ours {
                return Ok(false);
            }
            let ended = deleted || status == "incomplete_expired";
            let n = c
                .execute(
                    "UPDATE accounts SET plan=?1, plan_status=?2, plan_until=?3, stripe_customer=COALESCE(stripe_customer, ?4), stripe_sub=?5, stripe_ended=COALESCE(?6, stripe_ended), stripe_event_at=?7 WHERE id=?8",
                    params![plan.name(), status, until, o["customer"].as_str(), if ended { None } else { Some(sub) }, if ended { Some(sub) } else { None }, made, account],
                )
                .map_err(internal)?;
            Ok(n > 0)
        }
        _ => Ok(false),
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/billing", get(billing_get))
        .route("/v1/billing/checkout", post(checkout))
        .route("/v1/billing/portal", post(portal))
        .route("/v1/stripe/webhook", post(webhook))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_signatures() {
        let body = br#"{"id":"evt_1"}"#;
        let h = sign_webhook("whsec_abc", body, 1000);
        assert!(verify_webhook("whsec_abc", &h, body, 1000).is_ok());
        assert!(verify_webhook("whsec_abc", &h, body, 1000 + WEBHOOK_TOLERANCE_SECS + 1).is_err(), "too old");
        assert!(verify_webhook("whsec_other", &h, body, 1000).is_err(), "other secret");
        assert!(verify_webhook("whsec_abc", &h, br#"{"id":"evt_2"}"#, 1000).is_err(), "other body");
        assert!(verify_webhook("whsec_abc", &format!("t=1000,v1=00,{}", &h[7..]), body, 1000).is_ok(), "one of several signatures");
        assert!(verify_webhook("whsec_abc", "v1=zz", body, 1000).is_err());
    }

    #[test]
    fn only_test_keys_unless_live() {
        let mut s = Stripe { secret: "sk_live_x".into(), webhook_secret: "whsec_x".into(), price_pro: "p1".into(), price_power: Some("p2".into()), api: String::new(), live: false };
        assert!(s.check().is_err());
        s.live = true;
        assert!(s.check().is_ok());
        s.secret = "sk_test_x".into();
        s.live = false;
        assert!(s.check().is_ok());
        assert!(!format!("{s:?}").contains("sk_test_x"), "the secret is never printed");
    }
}
