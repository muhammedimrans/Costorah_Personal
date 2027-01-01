//! PERSONAL: patterns that cost memory only while they are needed.
//!
//! Costorah has about 700 patterns. Compiled, with their search tables, they were most of the service's memory, and
//! nearly all of them cannot match in a given command: a pattern for `kubectl … delete` needs the letters `kubectl`.
//! So each pattern here knows the letters a match must contain, and a text without them is answered "no match" without
//! compiling or running anything. What has not been used for some minutes is freed again (`forget_unused`).
//!
//! The letters come from the parsed pattern and are a *necessary* condition, never a guess; builds with debug assertions
//! (the tests) run the real pattern each time as well and stop when the two disagree.

use regex::{Captures, Error, Match, Replacer};
use regex_syntax::hir::{Hir, HirKind};
use std::borrow::Cow;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::thread::ThreadId;

/// One of these has to be in the text (small letters; ASCII letters count in both cases).
#[derive(Debug, Clone, PartialEq)]
struct Need {
    any: Vec<Vec<u8>>,
    /// only certain for ASCII texts: `(?i)k` also matches the Kelvin sign
    ascii: bool,
}

struct Inner {
    src: Box<str>,
    limit: Option<usize>,
    /// each of them has to be met
    needs: Box<[Need]>,
    re: Mutex<Option<Ready>>,
    used: AtomicU32,
}

/// A compiled pattern with the search tables of one thread. The library would keep tables for each thread that ever used
/// the pattern, and with a few agents at work those were more than half of the service's memory. So another thread gets a
/// copy with new tables, which takes the place of this one (the compiled pattern itself is shared, not copied).
struct Ready {
    thread: ThreadId,
    re: Arc<regex::Regex>,
}

/// Works like `regex::Regex` for the calls Costorah uses.
#[derive(Clone)]
pub struct Regex(Arc<Inner>);

/// From this length on a text gets search tables of its own.
const LONG: usize = 1024;
static ROUND: AtomicU32 = AtomicU32::new(0);
static COMPILED: Mutex<Vec<Weak<Inner>>> = Mutex::new(Vec::new());

impl std::fmt::Debug for Regex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Regex({:?})", self.0.src)
    }
}

impl Regex {
    pub fn new(s: &str) -> Result<Self, Error> {
        Self::with_table_limit(s, None)
    }

    /// `limit`: the most memory for the search tables of one use.
    pub fn with_table_limit(s: &str, limit: Option<usize>) -> Result<Self, Error> {
        let hir = regex_syntax::parse(s).map_err(|e| Error::Syntax(e.to_string()))?;
        let r = Regex(Arc::new(Inner { src: s.into(), limit, needs: needs(&hir).into(), re: Mutex::new(None), used: AtomicU32::new(0) }));
        // a very long one, made from a command, may be too big to compile: say so now, not at the first use
        if s.len() > 2000 {
            r.compiled()?;
        }
        Ok(r)
    }

    pub fn as_str(&self) -> &str {
        &self.0.src
    }

    /// Compiles it now, so that a pattern somebody typed fails here when it is too big.
    pub fn compiled(&self) -> Result<(), Error> {
        self.build().map(drop)
    }

    fn slot(&self) -> MutexGuard<'_, Option<Ready>> {
        self.0.re.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn build(&self) -> Result<Arc<regex::Regex>, Error> {
        let i = &*self.0;
        let now = ROUND.load(Relaxed);
        if i.used.load(Relaxed) != now {
            i.used.store(now, Relaxed);
        }
        let me = std::thread::current().id();
        let mut slot = self.slot();
        if let Some(r) = slot.as_mut() {
            if r.thread != me {
                *r = Ready { thread: me, re: Arc::new((*r.re).clone()) };
            }
            return Ok(r.re.clone());
        }
        let mut b = regex::RegexBuilder::new(&i.src);
        if let Some(l) = i.limit {
            b.dfa_size_limit(l);
        }
        let r = Arc::new(b.build()?);
        *slot = Some(Ready { thread: me, re: r.clone() });
        drop(slot);
        let mut all = COMPILED.lock().unwrap_or_else(|e| e.into_inner());
        if all.len() > 2000 {
            all.retain(|w| w.strong_count() > 0);
        }
        all.push(Arc::downgrade(&self.0));
        Ok(r)
    }

    /// The pattern to run on `t`. The search tables of a long text are large, so it gets a copy with tables of its own,
    /// freed with it (the compiled pattern is shared).
    fn real(&self, t: &str) -> Arc<regex::Regex> {
        let r = self.build().expect("a pattern that was parsed compiles");
        if t.len() > LONG { Arc::new((*r).clone()) } else { r }
    }

    /// Whether a match is possible at all.
    fn possible(&self, t: &str) -> bool {
        let i = &*self.0;
        if i.needs.is_empty() {
            return true;
        }
        // in a long text the compiled pattern is as fast as this look
        if t.len() > 8192 && self.slot().is_some() {
            return true;
        }
        let b = t.as_bytes();
        let ascii = t.is_ascii();
        let ok = i.needs.iter().all(|n| (n.ascii && !ascii) || n.any.iter().any(|l| has(b, l)));
        #[cfg(debug_assertions)]
        assert!(ok || !self.real(t).is_match(t), "the pattern {:?} matches a text without {:?}: {t:?}", i.src, i.needs);
        ok
    }

    pub fn is_match(&self, t: &str) -> bool {
        self.possible(t) && self.real(t).is_match(t)
    }

    pub fn find<'h>(&self, t: &'h str) -> Option<Match<'h>> {
        if self.possible(t) { self.real(t).find(t) } else { None }
    }

    pub fn captures<'h>(&self, t: &'h str) -> Option<Captures<'h>> {
        if self.possible(t) { self.real(t).captures(t) } else { None }
    }

    pub fn find_iter<'h>(&self, t: &'h str) -> std::vec::IntoIter<Match<'h>> {
        let v: Vec<_> = if self.possible(t) { self.real(t).find_iter(t).collect() } else { vec![] };
        v.into_iter()
    }

    pub fn captures_iter<'h>(&self, t: &'h str) -> std::vec::IntoIter<Captures<'h>> {
        let v: Vec<_> = if self.possible(t) { self.real(t).captures_iter(t).collect() } else { vec![] };
        v.into_iter()
    }

    pub fn split<'h>(&self, t: &'h str) -> std::vec::IntoIter<&'h str> {
        let v: Vec<_> = if self.possible(t) { self.real(t).split(t).collect() } else { vec![t] };
        v.into_iter()
    }

    pub fn replace<'h, R: Replacer>(&self, t: &'h str, r: R) -> Cow<'h, str> {
        self.replacen(t, 1, r)
    }

    pub fn replace_all<'h, R: Replacer>(&self, t: &'h str, r: R) -> Cow<'h, str> {
        self.replacen(t, 0, r)
    }

    pub fn replacen<'h, R: Replacer>(&self, t: &'h str, n: usize, r: R) -> Cow<'h, str> {
        if self.possible(t) { self.real(t).replacen(t, n, r) } else { Cow::Borrowed(t) }
    }
}

/// Called now and then by a program that keeps running: frees every pattern not used since the call before the last one.
/// Returns how many stay.
pub fn forget_unused() -> usize {
    let now = ROUND.fetch_add(1, Relaxed);
    let mut all = COMPILED.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|w| {
        let Some(i) = w.upgrade() else { return false };
        if now.wrapping_sub(i.used.load(Relaxed)) < 2 {
            return true;
        }
        *i.re.lock().unwrap_or_else(|e| e.into_inner()) = None;
        false
    });
    all.shrink_to_fit();
    all.len()
}

/// How often a byte comes up in commands and code, roughly: the search looks for the rarest one first.
fn common(b: u8) -> u8 {
    const OFTEN: &[u8] = b" etaoinsrlcdupmhg-/._\"'=fby\nvw0:1kx2,";
    OFTEN.iter().position(|x| *x == b).map_or(0, |i| (OFTEN.len() - i) as u8)
}

/// Is `l` (small letters) in `t`, in any mix of cases?
fn has(t: &[u8], l: &[u8]) -> bool {
    if l.len() > t.len() {
        return false;
    }
    let at = (0..l.len()).min_by_key(|i| common(l[*i])).unwrap_or(0);
    let end = t.len() - l.len() + at + 1;
    let same = |p: usize| t[p..p + l.len()].eq_ignore_ascii_case(l);
    let (a, b) = (l[at], l[at].to_ascii_uppercase());
    let area = &t[at..end];
    if a == b { memchr::memchr_iter(a, area).any(same) } else { memchr::memchr2_iter(a, b, area).any(same) }
}

/// The one letter a node stands for, with "only in ASCII texts".
fn letter(h: &Hir) -> Option<(Vec<u8>, bool)> {
    match h.kind() {
        HirKind::Literal(l) => Some((l.0.to_ascii_lowercase(), false)),
        HirKind::Capture(c) => letter(&c.sub),
        HirKind::Class(_) => {
            let (l, ascii) = class(h)?;
            (l.len() == 1).then(|| (vec![l[0]], ascii))
        }
        _ => None,
    }
}

/// The few ASCII letters a class stands for (`[Gg]`, `[;&|]`); `None` for a large class or one of other letters.
fn class(h: &Hir) -> Option<(Vec<u8>, bool)> {
    let HirKind::Class(c) = h.kind() else { return None };
    let (mut out, mut ascii) = (vec![], false);
    let ranges: Vec<(u32, u32)> = match c {
        regex_syntax::hir::Class::Unicode(c) => c.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
        regex_syntax::hir::Class::Bytes(c) => c.ranges().iter().map(|r| (u32::from(r.start()), u32::from(r.end()))).collect(),
    };
    for (a, z) in ranges {
        if a < 128 && z - a > 6 {
            return None;
        }
        ascii |= z > 127;
        out.extend((a..=z.min(127)).map(|b| (b as u8).to_ascii_lowercase()));
    }
    out.sort_unstable();
    out.dedup();
    (!out.is_empty() && out.len() <= 4).then_some((out, ascii))
}

/// Longer letters first, then fewer choices.
fn worth(n: &Need) -> (usize, usize) {
    (n.any.iter().map(Vec::len).min().unwrap_or(0).min(4), 100 - n.any.len().min(100))
}

fn needs(h: &Hir) -> Vec<Need> {
    let mut out: Vec<Need> = match h.kind() {
        HirKind::Empty | HirKind::Look(_) => vec![],
        HirKind::Literal(_) => letter(h).map(|(l, ascii)| Need { any: vec![l], ascii }).into_iter().collect(),
        HirKind::Class(_) => class(h).map(|(l, ascii)| Need { any: l.into_iter().map(|b| vec![b]).collect(), ascii }).into_iter().collect(),
        HirKind::Repetition(r) => if r.min == 0 { vec![] } else { needs(&r.sub) },
        HirKind::Capture(c) => needs(&c.sub),
        HirKind::Concat(list) => {
            let (mut out, mut run, mut run_ascii) = (vec![], vec![], false);
            for x in list {
                match letter(x) {
                    Some((l, ascii)) => {
                        run.extend(l);
                        run_ascii |= ascii;
                    }
                    // nothing between two letters: `(?i)rm\b` stays `rm`
                    None if matches!(x.kind(), HirKind::Look(_) | HirKind::Empty) => {}
                    None => {
                        if !run.is_empty() {
                            out.push(Need { any: vec![std::mem::take(&mut run)], ascii: std::mem::take(&mut run_ascii) });
                        }
                        out.extend(needs(x));
                    }
                }
            }
            if !run.is_empty() {
                out.push(Need { any: vec![run], ascii: run_ascii });
            }
            out
        }
        HirKind::Alternation(list) => {
            let mut one = Need { any: vec![], ascii: false };
            for x in list {
                let Some(n) = needs(x).into_iter().max_by_key(worth) else { return vec![] };
                one.ascii |= n.ascii;
                one.any.extend(n.any);
            }
            // `rm` is in `rmdir`: the shorter one is enough
            let all = std::mem::take(&mut one.any);
            for l in &all {
                if !one.any.contains(l) && !all.iter().any(|s| s.len() < l.len() && l.windows(s.len()).any(|w| w == &s[..])) {
                    one.any.push(l.clone());
                }
            }
            if one.any.is_empty() || one.any.len() > 80 { vec![] } else { vec![one] }
        }
    };
    out.retain(|n| n.any.iter().all(|l| !l.is_empty()));
    out.sort_by_key(|n| std::cmp::Reverse(worth(n)));
    out.dedup();
    out.truncate(4);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(p: &str) -> Vec<Vec<String>> {
        needs(&regex_syntax::parse(p).unwrap()).iter().map(|n| n.any.iter().map(|l| String::from_utf8_lossy(l).into_owned()).collect()).collect()
    }

    #[test]
    fn what_a_match_must_contain() {
        assert_eq!(n(r"(?i)\bkubectl\s+(?:delete|drain)\b"), [vec!["kubectl"], vec!["elete", "rain"], vec!["d"]]);
        assert_eq!(n(r"\b(?:rm|rmdir|unlink)\s"), [vec!["rm", "unlink"]]);
        assert_eq!(n(r"(?:sudo\s+)?git"), [vec!["git"]]);
        assert!(n(r"(?:sudo)?|x").is_empty() && n(r"\w+\s*").is_empty() && n(r"(?:rm|\w+)").is_empty());
        assert!(Regex::new("(").is_err());
    }

    /// Small random patterns against small random texts: the answers are those of the regex library.
    #[test]
    fn the_same_answers_as_the_library() {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let mut r = StdRng::seed_from_u64(7);
        let parts = ["a", "b", "K", "s", "ab", "k", r"\b", r"\s", "[ab]", "[^a]", ".", "x?", "(?i:sk)", "(b)", "é", r"\w", "$", "^", r"(?-u:\b)", "[k-s]", "ß"];
        fn make(r: &mut StdRng, parts: &[&str], deep: u32) -> String {
            let mut s = String::new();
            for _ in 0..r.random_range(1..4) {
                if deep > 0 && r.random_bool(0.4) {
                    let v: Vec<_> = (0..r.random_range(1..4)).map(|_| make(r, parts, deep - 1)).collect();
                    s += &format!("(?:{}){}", v.join("|"), ["", "", "?", "*", "+", "{2}", "{0,1}"][r.random_range(0..7)]);
                } else {
                    s += parts[r.random_range(0..parts.len())];
                }
            }
            s
        }
        let text = ["a", "b", "A", "B", "k", "K", "S", "s", "\u{212a}", "ſ", " ", "é", "É", "x", "ß", "ẞ", "\n"];
        let mut skipped = 0;
        for _ in 0..6000 {
            let p = format!("{}{}", if r.random_bool(0.5) { "(?i)" } else { "" }, make(&mut r, &parts, 3));
            let (Ok(real), Ok(ours)) = (regex::Regex::new(&p), Regex::new(&p)) else { continue };
            for _ in 0..25 {
                let t: String = (0..r.random_range(0..7)).map(|_| text[r.random_range(0..text.len())]).collect();
                let possible = {
                    let ascii = t.is_ascii();
                    ours.0.needs.iter().all(|n| (n.ascii && !ascii) || n.any.iter().any(|l| has(t.as_bytes(), l)))
                };
                skipped += usize::from(!possible);
                assert!(possible || !real.is_match(&t), "{p:?} {t:?} {:?}", ours.0.needs);
                assert_eq!(real.is_match(&t), ours.is_match(&t));
                assert_eq!(real.replace_all(&t, "_"), ours.replace_all(&t, "_"));
                assert_eq!(real.split(&t).collect::<Vec<_>>(), ours.split(&t).collect::<Vec<_>>());
            }
        }
        assert!(skipped > 20_000, "{skipped}");
    }

    /// Eight threads take turns and overlap: every answer is right, and one set of search tables stays.
    #[test]
    fn threads_share_one_set_of_tables() {
        let r = Regex::new(r"(?i)\bship\s+(\d{2,4})\b").unwrap();
        std::thread::scope(|s| {
            for n in 10..18 {
                let r = &r;
                s.spawn(move || {
                    for k in 0..400 {
                        let t = format!("please SHIP {n}{k} now");
                        assert_eq!(r.captures(&t).map(|c| c[1].to_string()), (k < 100).then(|| format!("{n}{k}")));
                    }
                });
            }
        });
        let kept = Arc::downgrade(&r.slot().as_ref().unwrap().re);
        assert!(r.is_match("ship 22"));
        assert_eq!(r.slot().as_ref().unwrap().thread, std::thread::current().id());
        assert!(kept.upgrade().is_none(), "the tables of the other thread are freed");
    }

    #[test]
    fn what_is_not_used_is_freed_and_comes_back() {
        let r = Regex::new("only-this-one").unwrap();
        assert!(!r.is_match("a text without it"));
        assert!(cfg!(debug_assertions) || r.slot().is_none(), "not compiled for that");
        assert!(r.is_match("ONLY only-this-one"));
        assert!(r.slot().is_some());
        for _ in 0..4 {
            forget_unused();
        }
        assert!(r.slot().is_none());
        assert!(r.is_match("only-this-one"));
    }
}
