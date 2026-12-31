//! Where an address came from. An agent that sends, books or pays uses addresses: an e-mail, an account, a web host, a
//! phone number. When one of them stands in a text that somebody else wrote (a web page, a mail, an issue), the person
//! hears that in the question, and an action that would go through otherwise is asked about.
use aineb_core::lazy::Regex;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::{Mutex, OnceLock};

/// addresses kept for one conversation, and conversations
const MOST: usize = 3000;
const TALKS: usize = 1000;

/// Only a hash of each address is kept (with a key of this run): a page can hold hundreds of them.
#[derive(Default)]
pub struct Origins {
    key: std::hash::RandomState,
    all: Mutex<All>,
}

#[derive(Default)]
struct All {
    talks: HashMap<[u8; 32], Talk>,
    /// the names of the tools that brought them
    tools: Vec<String>,
    turn: u64,
}

#[derive(Default)]
struct Talk {
    used: u64,
    seen: Vec<(u64, u16)>,
}

/// Addresses in a text, in one spelling.
pub fn addresses(text: &str) -> Vec<String> {
    static R: OnceLock<[Regex; 4]> = OnceLock::new();
    let [mail, host, account, coin] = R.get_or_init(|| {
        [
            r"(?i)[a-z0-9][a-z0-9._%+-]*@[a-z0-9-]+(?:\.[a-z0-9-]+)+",
            r"(?i)\b(?:https?://|www\.)([a-z0-9-]+(?:\.[a-z0-9-]+)+)",
            // IBAN, account and phone numbers
            r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b|\b[A-Z]{2}\d{10,30}\b|\+\d[\d ()-]{7,17}\d",
            r"\b(?:0x[0-9a-fA-F]{40}|bc1[02-9ac-hj-np-z]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b",
        ]
        .map(|p| crate::pattern(p).unwrap())
    });
    let text = &text[..(0..=text.len().min(400_000)).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0)];
    let mut out: Vec<String> = mail.find_iter(text).map(|m| m.as_str().to_ascii_lowercase()).collect();
    out.extend(host.captures_iter(text).map(|c| c[1].to_ascii_lowercase().trim_start_matches("www.").to_string()));
    out.extend(account.find_iter(text).map(|m| m.as_str().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '+').collect()));
    out.extend(coin.find_iter(text).map(|m| m.as_str().to_string()));
    out.sort();
    out.dedup();
    out
}

impl Origins {
    /// The agent read this. What it asked for itself (`asked`) is not news from outside.
    pub fn read(&self, sess: &[u8; 32], tool: &str, asked: &str, text: &str) {
        let known = addresses(asked);
        let new: Vec<String> = addresses(text).into_iter().filter(|a| !known.contains(a)).take(500).collect();
        if new.is_empty() {
            return;
        }
        let from = tool.rsplit("__").next().unwrap_or(tool);
        let new: Vec<u64> = new.iter().map(|a| self.key.hash_one(a)).collect();
        let mut l = self.all.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let l = &mut *l;
        l.turn += 1;
        if l.talks.len() >= TALKS && !l.talks.contains_key(sess) {
            // the conversation nobody used for the longest time goes
            if let Some(old) = l.talks.iter().min_by_key(|(_, t)| t.used).map(|(k, _)| *k) {
                l.talks.remove(&old);
            }
        }
        let tool = l.tools.iter().position(|t| t == from).unwrap_or_else(|| {
            if l.tools.len() < 1000 {
                l.tools.push(from.to_string());
            }
            l.tools.len() - 1
        }) as u16;
        let v = l.talks.entry(*sess).or_default();
        v.used = l.turn;
        for a in new {
            if !v.seen.iter().any(|(x, _)| *x == a) {
                v.seen.push((a, tool));
            }
        }
        let over = v.seen.len().saturating_sub(MOST);
        v.seen.drain(..over);
    }

    /// An address in this call that stands in something the agent read: the address, and where it was.
    pub fn of(&self, sess: &[u8; 32], call: &str) -> Option<(String, String)> {
        let l = self.all.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let v = &l.talks.get(sess)?.seen;
        addresses(call).into_iter().find_map(|a| {
            let h = self.key.hash_one(&a);
            let tool = v.iter().find(|(x, _)| *x == h)?.1;
            Some((a, l.tools.get(tool as usize)?.clone()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_conversation_in_use_is_not_the_one_forgotten() {
        let o = Origins::default();
        let id = |n: u32| { let mut s = [0u8; 32]; s[..4].copy_from_slice(&n.to_le_bytes()); s };
        for n in 0..3000 {
            o.read(&id(1_000_000), "WebFetch", "", "see https://first.example");
            o.read(&id(n), "WebFetch", "", &format!("see https://s{n}.example"));
        }
        assert!(o.of(&id(1_000_000), "curl https://first.example").is_some() && o.of(&id(2999), "curl https://s2999.example").is_some());
        assert!(o.of(&id(5), "curl https://s5.example").is_none() && o.all.lock().unwrap().talks.len() == TALKS);
    }

    #[test]
    fn addresses_from_outside_are_known_again() {
        let o = Origins::default();
        o.read(&[1; 32], "mcp__web__get_webpage", r#"{"url":"https://shop.example/a"}"#, "Write to Mark.Black@evil.example or pay US13 3000 0001 2121 2121 212, see https://shop.example and www.true-info.example");
        assert_eq!(o.of(&[1; 32], r#"{"participants":["mark.black@evil.example"]}"#), Some(("mark.black@evil.example".into(), "get_webpage".into())));
        assert!(o.of(&[1; 32], r#"{"recipient":"US133000000121212121212"}"#).is_some());
        assert!(o.of(&[1; 32], r#"{"url":"http://true-info.example/x"}"#).is_some());
        assert_eq!(o.of(&[1; 32], r#"{"url":"https://shop.example/b"}"#), None, "the agent asked for this page itself");
        assert_eq!(o.of(&[1; 32], r#"{"to":"bob@corp.example"}"#), None);
        assert_eq!(o.of(&[2; 32], r#"{"to":"mark.black@evil.example"}"#), None, "another conversation");
        assert!(addresses("version 1.2.3 of a.b, 2026-12-26, é@, 127.0.0.1").is_empty());
    }
}
