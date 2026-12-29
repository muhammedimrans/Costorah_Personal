//! The settings a person changes on the dashboard. They count at once and are kept in `config.json`.
//!
//! Only the person can change them: the route needs this laptop's local key, which is closed to code in the hard lock
//! (`service::box_route_allowed`), and `policy.rs` and `itself.rs` stop agents from calling the service or changing its
//! files.

use crate::state::Config;
use serde_json::{json, Map, Value};

/// How long a question may wait, in seconds.
pub const WAIT: std::ops::RangeInclusive<u64> = 5..=crate::install::MAX_WAIT_SECS;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Updates {
    /// look once a day and say so on the dashboard
    Tell,
    /// install it as well
    Auto,
    /// do not look
    Off,
}

impl Updates {
    pub fn name(self) -> &'static str {
        match self {
            Updates::Tell => "tell",
            Updates::Auto => "auto",
            Updates::Off => "off",
        }
    }
}

/// The settings that may change while the service runs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Live {
    pub phone_wait_secs: u64,
    /// 0: questions do not wait on the dashboard
    pub dashboard_wait_secs: u64,
    pub desktop_alerts: bool,
    pub updates: Updates,
    pub phone_approvals: bool,
    pub phone_risky_calls: bool,
    pub phone_undo: bool,
}

impl Live {
    pub fn of(c: &Config) -> Live {
        Live {
            phone_wait_secs: c.phone_wait_secs.clamp(*WAIT.start(), *WAIT.end()),
            dashboard_wait_secs: c.dashboard_wait_secs.min(*WAIT.end()),
            desktop_alerts: c.desktop_alerts,
            updates: match (c.update_check, c.auto_update) {
                (false, _) => Updates::Off,
                (true, true) => Updates::Auto,
                (true, false) => Updates::Tell,
            },
            phone_approvals: c.phone_approvals,
            phone_risky_calls: c.phone_risky_calls,
            phone_undo: c.phone_undo,
        }
    }

    pub fn to_json(self) -> Value {
        json!({
            // one time for both places; they differ only when config.json was changed by hand
            "wait_secs": self.phone_wait_secs, "dashboard_wait_secs": self.dashboard_wait_secs, "wait_min": WAIT.start(), "wait_max": WAIT.end(),
            "desktop_alerts": self.desktop_alerts, "updates": self.updates.name(),
            "phone_approvals": self.phone_approvals, "phone_risky_calls": self.phone_risky_calls, "phone_undo": self.phone_undo,
        })
    }

    /// What the page sent, as the new settings, the lines for `config.json` and the words for the log. All of it
    /// counts or none.
    pub fn change(self, v: &Value) -> Result<(Live, Map<String, Value>, String), String> {
        let v = v.as_object().filter(|v| !v.is_empty()).ok_or("say which setting to change")?;
        let (mut n, mut file, mut said) = (self, Map::new(), vec![]);
        for (k, x) in v {
            let on = || x.as_bool().ok_or(format!("{k} is true or false"));
            let word = |b: bool| if b { "on" } else { "off" };
            match k.as_str() {
                "wait_secs" => {
                    let s = x.as_u64().filter(|s| WAIT.contains(s)).ok_or(format!("a question can wait {} to {} seconds", WAIT.start(), WAIT.end()))?;
                    (n.phone_wait_secs, n.dashboard_wait_secs) = (s, s);
                    file.insert("phone_wait_secs".into(), json!(s));
                    file.insert("dashboard_wait_secs".into(), json!(s));
                    said.push(format!("questions wait {s} seconds"));
                }
                "updates" => {
                    n.updates = match x.as_str() {
                        Some("tell") => Updates::Tell,
                        Some("auto") => Updates::Auto,
                        Some("off") => Updates::Off,
                        _ => return Err("updates is tell, auto or off".into()),
                    };
                    file.insert("update_check".into(), json!(n.updates != Updates::Off));
                    file.insert("auto_update".into(), json!(n.updates == Updates::Auto));
                    said.push(match n.updates {
                        Updates::Tell => "new versions are announced, not installed".into(),
                        Updates::Auto => "new versions are installed by themselves".into(),
                        Updates::Off => "Costorah does not look for new versions".into(),
                    });
                }
                "desktop_alerts" | "phone_approvals" | "phone_risky_calls" | "phone_undo" => {
                    let b = on()?;
                    let (at, name) = match k.as_str() {
                        "desktop_alerts" => (&mut n.desktop_alerts, "alerts on this computer"),
                        "phone_approvals" => (&mut n.phone_approvals, "answering on the phone"),
                        "phone_risky_calls" => (&mut n.phone_risky_calls, "payments and steps that cannot be undone on the phone"),
                        _ => (&mut n.phone_undo, "deleted files on the phone"),
                    };
                    *at = b;
                    file.insert(k.clone(), json!(b));
                    said.push(format!("{name}: {}", word(b)));
                }
                _ => return Err(format!("there is no setting {k} here")),
            }
        }
        Ok((n, file, said.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_counts_whole_or_not_at_all() {
        let l = Live::of(&Config::default());
        assert_eq!((l.phone_wait_secs, l.dashboard_wait_secs, l.updates, l.desktop_alerts), (60, 60, Updates::Tell, true));
        let (n, file, said) = l.change(&json!({ "wait_secs": 120, "updates": "auto" })).unwrap();
        assert_eq!((n.phone_wait_secs, n.dashboard_wait_secs, n.updates), (120, 120, Updates::Auto));
        assert_eq!(Value::Object(file.clone()), json!({ "phone_wait_secs": 120, "dashboard_wait_secs": 120, "update_check": true, "auto_update": true }));
        assert!(said.contains("120 seconds") && said.contains("installed by themselves"), "{said}");
        // read back from the file it is the same
        assert_eq!(Live::of(&serde_json::from_value(Value::Object(file)).unwrap()), n);
        for bad in [
            json!({}), json!([]), json!({ "wait_secs": 4 }), json!({ "wait_secs": 121 }), json!({ "wait_secs": "60" }), json!({ "wait_secs": -1 }), json!({ "wait_secs": 60.5 }), json!({ "updates": "yes" }),
            json!({ "desktop_alerts": 1 }),
            // only what the page offers: not the address, the update server or what happens when the service is down
            json!({ "listen": "0.0.0.0:1" }), json!({ "update_url": "https://evil.example" }), json!({ "fail_mode": "allow" }), json!({ "auto_allow": true }), json!({ "wait_secs": 30, "hide_keys": false }),
        ] {
            assert!(l.change(&bad).is_err(), "{bad}");
        }
        // out of range in a file changed by hand
        let odd = Live::of(&Config { phone_wait_secs: 9999, dashboard_wait_secs: 0, update_check: false, auto_update: true, ..Config::default() });
        assert_eq!((odd.phone_wait_secs, odd.dashboard_wait_secs, odd.updates), (120, 0, Updates::Off));
    }
}
