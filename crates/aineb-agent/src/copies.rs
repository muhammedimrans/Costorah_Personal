//! Undo. Reading a command can never foresee everything it does: a compiled program, a test suite or a script from
//! somewhere else can delete files, and one wrong `>` empties one. So Costorah looks at the project before and after each
//! command, keeps a copy of what changed, and can put it back, whatever changed it.
//!
//! Copies stay on this computer, in the state folder that agents may not touch, for a week and up to a size limit. Files
//! that hold secrets by their name are never copied; when one is lost, that is said. Folders that tools make again
//! (`node_modules`, `target`) are left out.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// More files than this in one project, and only the first ones are looked at.
const MOST_FILES: usize = 30_000;
/// A larger file gets no copy by its content, but a second name (a hard link), which takes no time and no space.
const LARGEST: u64 = 20 * 1024 * 1024;
/// The largest that gets a second name, and what all of them may hold back from the disk once they are deleted, and how long.
const LINKED: u64 = 2 * 1024 * 1024 * 1024;
const LINKED_ALL: u64 = 4 * 1024 * 1024 * 1024;
const LINKED_KEEP: u64 = 2 * 86400;
/// A second name does not help when a program writes into the file. So up to this size there is a real copy as well, if the
/// file was left alone for a minute and there is time.
const COPIED: u64 = 128 * 1024 * 1024;
/// When the copies of a project take the space they may take, only files below this size (nearly all
/// source code) are still copied; the others get a second name, which does not help when a program writes into the file itself.
const LITTLE: u64 = 256 * 1024;
/// How long one look may hold up a tool call. What is not copied by then is copied in the background, see `go_on`.
const BUDGET: Duration = Duration::from_millis(2500);
/// So long small files are really copied; the rest gets second names in the time that is left, which is much quicker, and is copied
/// in the background.
const COPYING: Duration = Duration::from_millis(1200);
/// How long the background may work at one go.
const BEHIND: Duration = Duration::from_secs(300);
const KEEP: Duration = Duration::from_secs(7 * 86400);
const MOST_PROJECTS: usize = 6;
const MOST_RECORDS: usize = 1000;

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Copy {
    len: u64,
    #[serde(default)]
    mode: u32,
    /// fingerprint of the content, which is also the name of the copy; empty: not copied
    #[serde(default)]
    sha: String,
    /// where a link points
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<String>,
    /// a large file: when it was changed last. `sha` then is made of this, its size and its number on the disk, not of the content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    large: Option<u64>,
    /// which number was next when Costorah saw this file appear (0: it was there from the start)
    #[serde(default, skip_serializing_if = "none")]
    born: u64,
    /// when and as which file it was seen: only to notice a change
    #[serde(skip)]
    stamp: (i128, i128, u64),
    /// a command made this file while Costorah watched
    #[serde(skip)]
    made: bool,
    /// when, and in which conversation; nobody else touched it since
    #[serde(skip)]
    by: Option<(u64, u64)>,
    /// it was written a moment before it was seen: another write right after it could have the same time (`young`)
    #[serde(skip)]
    young: bool,
}

fn none(n: &u64) -> bool {
    *n == 0
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub ts: u64,
    pub root: String,
    pub agent: String,
    pub call: String,
    /// files that are gone, and files with another content than before: as they were
    pub lost: BTreeMap<String, Copy>,
    pub changed: BTreeMap<String, Copy>,
    #[serde(default)]
    pub undone: bool,
    /// the record of this project before this one: shows when one in between is not kept any more
    #[serde(default)]
    pub before: u64,
    /// files of the person are gone or ruined (not only edited, and not only what an agent had made): dropped last
    #[serde(default)]
    pub heavy: bool,
    /// the lost files that somebody may miss: not moved, and not made by the same conversation
    #[serde(default)]
    pub gone: Vec<String>,
    /// files put back one by one
    #[serde(default)]
    pub back: std::collections::BTreeSet<String>,
}

/// One deleted file, for the list on the dashboard and on the phone.
#[derive(Clone, Debug)]
pub struct Gone {
    pub id: u64,
    pub ts: u64,
    pub root: String,
    pub file: String,
    pub agent: String,
    pub call: String,
    /// Costorah holds a copy
    pub copy: bool,
    /// put back, or there again some other way
    pub back: bool,
    pub there: bool,
}

/// The folders of `.git/objects`, with their time of change and their files: what is in them never changes, it only
/// comes and goes, so an unchanged folder needs no look.
type Objects = HashMap<String, (i128, Arc<Vec<(String, Copy)>>)>;

#[derive(Default)]
struct Project {
    files: HashMap<String, Copy>,
    objects: Objects,
    seen: bool,
    used: u64,
    /// when the last look ended and how long it took
    looked: Option<(Instant, Duration)>,
    /// files are waiting for their copy, because the last look ran out of time
    behind: bool,
    /// the last record of this project
    record: u64,
    /// the last command that was let through, for a change noticed only later
    last: (String, String),
    /// a call that went ahead and has not come back: whose it was. Some agents say nothing about a command that failed.
    open: Option<(u64, Instant)>,
}

#[derive(Default)]
struct State {
    projects: HashMap<PathBuf, Project>,
    /// which project a folder belonged to: a command may delete the folder, or the `.git` that says so
    of: HashMap<String, PathBuf>,
    next: u64,
    /// files outside the project that a call names: the call, when, and the files as they were
    outside: Vec<Named>,
    /// what was read of such a file, so that it is not read again
    known: HashMap<PathBuf, Copy>,
    /// such files that a conversation made itself
    made: HashMap<PathBuf, Copy>,
}

struct Named {
    root: PathBuf,
    call: String,
    at: Instant,
    files: Vec<(String, Copy)>,
}

pub struct Copies {
    dir: PathBuf,
    most: u64,
    state: Mutex<State>,
    /// how much the real copies of files as they are now take on the disk (what is gone or changed has a limit of its own, see
    /// `tidy`), and which kept files are only second names
    held: std::sync::atomic::AtomicU64,
    links: Mutex<HashSet<String>>,
    /// how many records were written, and the list of deleted files made from them
    wrote: std::sync::atomic::AtomicU64,
    gone: Mutex<Option<(Seen, Vec<Gone>)>>,
    /// the background is copying
    busy: std::sync::atomic::AtomicBool,
    /// Windows: its virus scanner looks into each file that is read for the first time, which allows about 500 files a second. A
    /// second name needs no reading (7000 and more a second, measured on Windows 11). So every small file gets one first, and
    /// then real copies for the time that is left and in the background.
    names_first: bool,
}

/// A small file that has only a second name so far.
fn waits(c: &Copy) -> bool {
    c.large.is_some() && c.len <= LITTLE
}

/// Does something with many files at the same time. None: there was no time left for this one.
fn many<T: Sync, R: Send>(list: &[T], until: Instant, work: impl Fn(&T) -> R + Sync) -> Vec<Option<R>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let some = || {
        let mut done = vec![];
        while Instant::now() < until {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(x) = list.get(i) else { break };
            done.push((i, work(x)));
        }
        done
    };
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get).clamp(4, 8).min(list.len() / 4);
    let all: Vec<_> = if threads < 2 { some() } else { std::thread::scope(|s| (0..threads).map(|_| s.spawn(&some)).collect::<Vec<_>>().into_iter().flat_map(|t| t.join().unwrap_or_default()).collect()) };
    let mut out: Vec<Option<R>> = list.iter().map(|_| None).collect();
    all.into_iter().for_each(|(i, r)| out[i] = Some(r));
    out
}

/// Tells whether the records changed since they were read.
type Seen = (u64, Option<SystemTime>);

/// What a command did to the project.
#[derive(Debug, Default, Clone)]
pub struct Effect {
    pub id: u64,
    /// gone, and not only moved somewhere else in the project
    pub lost: Vec<String>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub changed: usize,
    /// lost files without a copy
    pub no_copy: Vec<String>,
    /// text files that are empty now, or hold something that is no text any more (encrypted)
    pub ruined: Vec<String>,
    /// one of them is outside the project and was there for more than an hour
    pub away: bool,
}

fn unix(t: SystemTime) -> i128 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i128).unwrap_or(0)
}

#[cfg(unix)]
fn stamp(m: &fs::Metadata) -> ((i128, i128, u64), u32) {
    use std::os::unix::fs::MetadataExt;
    ((i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec()), i128::from(m.ctime()) * 1_000_000_000 + i128::from(m.ctime_nsec()), m.ino()), m.mode() & 0o7777)
}
#[cfg(not(unix))]
fn stamp(m: &fs::Metadata) -> ((i128, i128, u64), u32) {
    ((m.modified().map(unix).unwrap_or(0), m.created().map(unix).unwrap_or(0), 0), 0)
}

/// Is the file another one than it was? One that was written since then and could not be read in time counts as changed, also when it
/// is as long as before.
fn differs(n: &Copy, o: &Copy) -> bool {
    n.link != o.link || n.len != o.len || !o.sha.is_empty() && if n.sha.is_empty() { n.stamp.0 != o.stamp.0 } else { n.sha != o.sha }
}

/// Was this small file written only a moment ago? Many systems give all writes within a few milliseconds the same time (Linux before
/// 6.13 up to 10 ms, Windows up to 16 ms, some disks a whole second). So its time does not prove that it is unchanged at the next
/// look: then the content is read once more.
fn young(stamp: (i128, i128, u64), len: u64, now: i128) -> bool {
    let at = if cfg!(unix) { stamp.1 } else { stamp.0 };
    let gap = if at % 1_000_000_000 == 0 { 2_000_000_000 } else { 50_000_000 };
    len <= LITTLE && (now - at).abs() < gap
}

/// Is the kept large file still as it was? A program that writes into the file changes its second name too.
fn intact(kept: &Path, len: u64, at: u64) -> bool {
    fs::metadata(kept).is_ok_and(|m| m.is_file() && m.len() == len && stamp(&m).0 .0 == i128::from(at))
}

/// A folder that is there and is no project.
fn bare(root: &Path) -> bool {
    root.is_dir() && root.to_str().is_some_and(|r| root_of(r).is_none())
}

/// The project a call works in: the nearest folder with `.git`, or the folder itself. Not a home folder or a whole disk.
pub fn root_of(cwd: &str) -> Option<PathBuf> {
    let cwd = Path::new(cwd);
    if !cwd.is_absolute() || !cwd.is_dir() {
        return None;
    }
    let home = crate::state::home();
    let real = |p: &Path| crate::state::plain_path(p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let cwd = real(cwd);
    let root = cwd.ancestors().take_while(|a| *a != real(&home)).find(|a| a.join(".git").exists()).unwrap_or(&cwd).to_path_buf();
    let depth = root.components().filter(|c| matches!(c, Component::Normal(_))).count();
    (depth >= 2 || depth == 1 && root.join(".git").exists()).then_some(root).filter(|r| !real(&home).starts_with(r))
}

impl Copies {
    pub fn open(state_dir: &Path, most_mb: u64) -> Copies {
        let dir = state_dir.join("copies");
        let c = Copies { dir, most: most_mb.saturating_mul(1024 * 1024), state: Mutex::new(State::default()), held: std::sync::atomic::AtomicU64::new(0), links: Mutex::new(HashSet::new()), wrote: Default::default(), gone: Mutex::new(None), busy: Default::default(), names_first: cfg!(windows) };
        if c.on() {
            c.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).next = c.records().iter().map(|r| r.id + 1).max().unwrap_or(1).max(1);
            c.tidy(&HashSet::new());
        }
        c
    }

    pub fn on(&self) -> bool {
        self.most > 0
    }

    fn object(&self, sha: &str) -> PathBuf {
        // (a file without a copy has no fingerprint)
        let (a, b) = sha.split_at_checked(2).unwrap_or(("none", "none"));
        self.dir.join("objects").join(a).join(b)
    }

    /// Copy a file under the fingerprint of its content.
    fn keep(&self, from: &Path, never_changes: bool) -> std::io::Result<String> {
        let mut h = Sha256::new();
        let mut f = fs::File::open(from)?;
        // (several files are copied at the same time)
        static NUMBER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let tmp = self.dir.join(format!("new-{}-{}", std::process::id(), NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let mut data = Vec::new();
        Read::by_ref(&mut f).take(LARGEST + 1).read_to_end(&mut data)?;
        if data.len() as u64 > LARGEST {
            return Ok(String::new());
        }
        h.update(&data);
        let sha = aineb_core::canary::hex(&h.finalize());
        let to = self.object(&sha);
        if to.exists() {
            return Ok(sha);
        }
        crate::state::ensure_dir(to.parent().unwrap())?;
        // git's own objects never change, so a second name for the same file is enough and takes no space
        if never_changes && fs::hard_link(from, &to).is_ok() {
            return Ok(sha);
        }
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        if let Err(e) = o.open(&tmp).and_then(|mut f| f.write_all(&data)).and_then(|()| fs::rename(&tmp, &to)) {
            let _ = fs::remove_file(&tmp);
            // (another thread was quicker with the same content)
            return if to.exists() { Ok(sha) } else { Err(e) };
        }
        self.held.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(sha)
    }

    /// Copies many files at once: a virus scanner looks at each new file, and most of the time is spent waiting for it. None: there
    /// was no time for this one.
    fn keep_many(&self, list: &[PathBuf], until: Instant) -> Vec<Option<String>> {
        many(list, until, |f| self.keep(f, false).unwrap_or_default())
    }

    /// Second names for many small files. They hold on to what is deleted, not to what a program writes into the file itself.
    fn name_many(&self, root: &Path, list: &[String], files: &mut HashMap<String, Copy>, until: Instant) {
        let one = |k: &String| {
            let f = root.join(k);
            let m = fs::symlink_metadata(&f).ok()?;
            let mut c = Copy { stamp: stamp(&m).0, ..Copy::default() };
            self.large(&f, &m, &mut c, Instant::now());
            (!c.sha.is_empty()).then_some(c)
        };
        // (on another disk there are no second names)
        let Some((first, rest)) = list.split_first() else { return };
        let Some(c) = one(first) else { return };
        let mut set = |k: &String, n: Copy| {
            if let Some(c) = files.get_mut(k) {
                (c.sha, c.large, c.stamp) = (n.sha, n.large, n.stamp);
            }
        };
        set(first, c);
        for (k, c) in rest.iter().zip(many(rest, until, one)) {
            if let Some(Some(c)) = c {
                set(k, c);
            }
        }
    }

    /// The rest of a look that ran out of time, and the first look at a project that an agent only reads in, without holding up
    /// anybody.
    pub fn go_on(self: &Arc<Self>, cwd: &str) {
        use std::sync::atomic::Ordering;
        if !self.on() {
            return;
        }
        let Some(root) = self.was(cwd).or_else(|| root_of(cwd)).filter(|r| !bare(r)) else { return };
        if self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).projects.get(&root).is_some_and(|p| p.seen && !p.behind) || self.busy.swap(true, Ordering::SeqCst) {
            return;
        }
        let c = self.clone();
        std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.copy_rest(&root, Instant::now() + BEHIND)));
            c.busy.store(false, Ordering::SeqCst);
        });
    }

    fn copy_rest(&self, root: &Path, until: Instant) {
        let lock = || self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !lock().projects.get(root).is_some_and(|p| p.seen) {
            self.compare(root, None, 0, vec![], &HashSet::new());
        }
        let mut tried: HashSet<String> = HashSet::new();
        while Instant::now() < until {
            // (a few at a time: what a command deletes meanwhile is then lost for these only)
            let todo: Vec<(String, (i128, i128, u64))> = {
                let mut st = lock();
                let Some(p) = st.projects.get_mut(root) else { return };
                let l: Vec<_> = p.files.iter().filter(|(k, c)| (c.sha.is_empty() || waits(c)) && c.link.is_none() && c.len <= LARGEST && self.room(c.len) && !tried.contains(*k) && !crate::policy::is_secret_path(&format!("/{k}"))).take(64).map(|(k, c)| (k.clone(), c.stamp)).collect();
                p.behind = !l.is_empty();
                l
            };
            if todo.is_empty() {
                break;
            }
            let files: Vec<PathBuf> = todo.iter().map(|(k, _)| root.join(k)).collect();
            let shas = self.keep_many(&files, until);
            let same: Vec<bool> = files.iter().zip(&todo).map(|(f, t)| fs::symlink_metadata(f).is_ok_and(|m| stamp(&m).0 == t.1)).collect();
            let mut st = lock();
            let Some(p) = st.projects.get_mut(root) else { return };
            for (((k, stamp), sha), same) in todo.into_iter().zip(shas).zip(same) {
                if let (Some(c), Some(sha), true) = (p.files.get_mut(&k), sha, same) {
                    if (c.sha.is_empty() || waits(c)) && c.stamp == stamp && !sha.is_empty() && self.object(&sha).exists() {
                        (c.sha, c.large) = (sha, None);
                    }
                }
                tried.insert(k);
            }
        }
        // git's store, for the case that the whole `.git` goes
        let old = lock().projects.get(root).map(|p| p.objects.clone()).unwrap_or_default();
        let now = self.git_objects(root, &old, until);
        if let Some(p) = lock().projects.get_mut(root).filter(|p| p.objects.len() < now.len()) {
            p.objects = now;
        }
    }

    /// Is there still space for a real copy? The limit in the settings also holds for the copies of files that nobody touched.
    fn room(&self, len: u64) -> bool {
        len <= LITTLE || self.held.load(std::sync::atomic::Ordering::Relaxed).saturating_add(len) <= self.most
    }

    /// A large file: a real copy if that is quick, else a second name for the same file. Gives its key and its time.
    fn keep_large(&self, from: &Path, m: &fs::Metadata, until: Instant) -> Option<(String, u64)> {
        let ((changed, second, number), _) = stamp(m);
        let at = u64::try_from(changed).ok()?;
        // (the second time is when the file was made on Windows, and changes with every new name elsewhere)
        let mut key = format!("large {number} {at} {} {}", m.len(), if cfg!(unix) { 0 } else { second });
        // (Windows gives no number here, and small files made in the same moment may have the same times and size)
        if !cfg!(unix) && m.len() <= LITTLE {
            key += &format!(" {}", from.display());
        }
        let sha = aineb_core::canary::hex(&Sha256::digest(key.as_bytes()));
        let to = self.object(&sha);
        // (thousands of small files: as few questions to the disk as possible)
        if m.len() <= LITTLE && Instant::now() >= until && (fs::hard_link(from, &to).is_ok() || !to.parent()?.is_dir() && crate::state::ensure_dir(to.parent()?).and_then(|()| fs::hard_link(from, &to)).is_ok()) {
            self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(sha.clone());
            return Some((sha, at));
        }
        if intact(&to, m.len(), at) {
            return Some((sha, at));
        }
        crate::state::ensure_dir(to.parent()?).ok()?;
        let _ = fs::remove_file(&to);
        let quiet = unix(SystemTime::now()) - changed > 60_000_000_000;
        if m.len() <= COPIED && quiet && self.room(m.len()) && Instant::now() < until {
            let tmp = self.dir.join(format!("new-{}", std::process::id()));
            let copy = || -> std::io::Result<()> {
                let mut o = fs::OpenOptions::new();
                o.write(true).create(true).truncate(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                let (mut i, mut o) = (fs::File::open(from)?, o.open(&tmp)?);
                std::io::copy(&mut i, &mut o)?;
                o.set_modified(m.modified()?)?;
                fs::rename(&tmp, &to)
            };
            if copy().is_ok() && intact(&to, m.len(), at) {
                self.held.fetch_add(m.len(), std::sync::atomic::Ordering::Relaxed);
                return Some((sha, at));
            }
            let _ = fs::remove_file(&tmp);
        }
        (m.len() <= LINKED && fs::hard_link(from, &to).is_ok()).then(|| {
            self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(sha.clone());
            (sha, at)
        })
    }

    /// One file as it is now, with a copy of its content. None: it is not there.
    fn copy_of(&self, f: &Path, had: Option<&Copy>) -> Option<Copy> {
        let m = fs::symlink_metadata(f).ok()?;
        if !m.is_file() {
            return Some(Copy { link: Some(fs::read_link(f).map(|l| l.to_string_lossy().into_owned()).unwrap_or_default()), ..Copy::default() });
        }
        let (stamp, mode) = stamp(&m);
        let mut c = Copy { len: m.len(), mode, sha: String::new(), link: None, large: None, born: 0, stamp, made: false, by: None, young: young(stamp, m.len(), unix(SystemTime::now())) };
        match had {
            Some(h) if h.len == c.len && h.stamp == stamp && !h.sha.is_empty() && !h.young && self.object(&h.sha).exists() => (c.sha, c.large) = (h.sha.clone(), h.large),
            _ if c.len <= LARGEST && self.room(c.len) => c.sha = self.keep(f, false).unwrap_or_default(),
            _ => self.large(f, &m, &mut c, Instant::now()),
        }
        if let Some(h) = had.filter(|h| c.sha.is_empty() && h.young && h.len == c.len && h.stamp == stamp) {
            (c.sha, c.large, c.young) = (h.sha.clone(), h.large, true);
        }
        Some(c)
    }

    fn large(&self, f: &Path, m: &fs::Metadata, c: &mut Copy, until: Instant) {
        if let Some((sha, at)) = self.keep_large(f, m, until) {
            (c.sha, c.large) = (sha, Some(at));
            // (a new name changes one of the times, but not on Windows)
            if let Some(m) = cfg!(unix).then(|| fs::symlink_metadata(f).ok()).flatten() {
                c.stamp = stamp(&m).0;
            }
        }
    }

    /// All files of the project as they are now. The content of new and changed ones is copied while there is time.
    fn look(&self, root: &Path, old: &Project, until: Instant) -> (HashMap<String, Copy>, Objects, bool, bool) {
        let mut files = HashMap::with_capacity(old.files.len());
        let mut todo = vec![(root.to_path_buf(), String::new())];
        let mut whole = true;
        let state = self.dir.parent().unwrap_or(&self.dir);
        let mut little = vec![];
        let mut behind = false;
        // a file that was only moved, when there is no space to copy it again under its content: known by its number and time
        let mut known: Option<HashMap<(i128, u64, u64), &Copy>> = None;
        let mark = |c: &Copy| (c.stamp.0, if cfg!(unix) { c.stamp.2 } else { c.stamp.1 as u64 }, c.len);
        while let Some((dir, rel)) = todo.pop() {
            if files.len() >= MOST_FILES {
                whole = false;
                break;
            }
            let Ok(list) = fs::read_dir(&dir) else { continue };
            for e in list.flatten() {
                let Ok(name) = e.file_name().into_string() else { continue };
                let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
                let Ok(kind) = e.file_type() else { continue };
                if kind.is_dir() {
                    let skip = crate::policy::made_by_tools(&name) && !path.starts_with(".git/") || matches!(path.as_str(), ".git/lfs" | ".git/objects") || e.path() == state;
                    if !skip {
                        todo.push((e.path(), path));
                    }
                    continue;
                }
                if path.ends_with(".lock") && path.starts_with(".git/") {
                    continue;
                }
                let Ok(m) = e.metadata() else { continue };
                if kind.is_symlink() {
                    let link = fs::read_link(e.path()).ok().map(|l| l.to_string_lossy().into_owned());
                    files.insert(path, Copy { link, ..Copy::default() });
                    continue;
                }
                if !kind.is_file() {
                    continue;
                }
                let (stamp, mode) = stamp(&m);
                let mut c = Copy { len: m.len(), mode, sha: String::new(), link: None, large: None, born: 0, stamp, made: false, by: None, young: young(stamp, m.len(), unix(SystemTime::now())) };
                match old.files.get(&path) {
                    Some(o) if o.len == c.len && o.stamp == c.stamp && !o.sha.is_empty() && !waits(o) && !o.young => {
                        c.sha.clone_from(&o.sha);
                        c.large = o.large;
                    }
                    None if (!self.room(c.len) || cfg!(unix) && old.behind) && known.get_or_insert_with(|| old.files.values().filter(|o| !o.sha.is_empty() && (o.len > LITTLE || cfg!(unix) && o.large.is_some())).map(|o| (mark(o), o)).collect()).contains_key(&mark(&c)) => {
                        let o = known.as_ref().unwrap()[&mark(&c)];
                        (c.sha, c.large) = (o.sha.clone(), o.large);
                    }
                    _ if c.len <= LARGEST && self.room(c.len) && !crate::policy::is_secret_path(&format!("/{path}")) => {
                        if c.len <= LITTLE {
                            little.push(path.clone());
                        } else if Instant::now() < until {
                            c.sha = self.keep(&e.path(), false).unwrap_or_default();
                        } else {
                            behind = true;
                        }
                    }
                    _ if !path.starts_with(".git/") && !crate::policy::is_secret_path(&format!("/{path}")) => self.large(&e.path(), &m, &mut c, until),
                    _ => {}
                }
                files.insert(path, c);
            }
        }
        if self.names_first {
            self.name_many(root, &little, &mut files, until);
        }
        let paths: Vec<PathBuf> = little.iter().map(|p| root.join(p)).collect();
        let copying = if self.names_first { until } else { until.checked_sub(BUDGET - COPYING).unwrap_or(until) };
        let mut rest = vec![];
        let again = |k: &str, c: &Copy| old.files.get(k).is_some_and(|o| o.young && !waits(o) && !o.sha.is_empty() && o.len == c.len && o.stamp == c.stamp);
        for (path, sha) in little.into_iter().zip(self.keep_many(&paths, copying)) {
            match (files.get_mut(&path), sha.filter(|s| !s.is_empty())) {
                (Some(c), Some(sha)) => (c.sha, c.large) = (sha, None),
                // no time to read it once more: the copy made a moment ago stays, and the next look reads it
                (Some(c), None) if again(&path, c) => {
                    let o = &old.files[&path];
                    (c.sha, c.large, c.young) = (o.sha.clone(), o.large, true);
                }
                (Some(c), None) if c.large.is_some() => {}
                _ => rest.push(path),
            }
        }
        self.name_many(root, &rest, &mut files, until);
        // no time for these at all: the copy from before still counts for a file that is as it was
        for k in &rest {
            if let (Some(c), Some(o)) = (files.get_mut(k), old.files.get(k)) {
                if c.sha.is_empty() && !o.sha.is_empty() && o.len == c.len && o.stamp == c.stamp {
                    (c.sha, c.large, c.young) = (o.sha.clone(), o.large, o.young);
                }
            }
        }
        behind |= !rest.is_empty() || files.values().any(waits);
        let objects = self.git_objects(root, &old.objects, until);
        behind |= Instant::now() >= until;
        (files, objects, whole, behind)
    }

    /// The same for git's store. A folder is taken in whole, or not at all when there is no time left.
    fn git_objects(&self, root: &Path, old: &Objects, until: Instant) -> Objects {
        let mut now = Objects::new();
        for d in fs::read_dir(root.join(".git/objects")).into_iter().flatten().flatten().filter(|d| d.file_type().is_ok_and(|t| t.is_dir())) {
            let name = d.file_name().to_string_lossy().into_owned();
            let changed = fs::symlink_metadata(d.path()).map(|m| stamp(&m).0 .0).unwrap_or(0);
            if let Some(o) = old.get(&name).filter(|o| o.0 == changed) {
                now.insert(name, o.clone());
                continue;
            }
            if Instant::now() >= until {
                continue;
            }
            let had: HashMap<&str, &Copy> = old.get(&name).map(|o| o.1.iter().map(|(n, c)| (n.as_str(), c)).collect()).unwrap_or_default();
            let list = fs::read_dir(d.path()).into_iter().flatten().flatten().filter(|f| f.file_type().is_ok_and(|t| t.is_file())).filter_map(|f| {
                let n = f.file_name().into_string().ok()?;
                if let Some(c) = had.get(n.as_str()) {
                    return Some((n, (*c).clone()));
                }
                let (stamp, mode) = stamp(&f.metadata().ok()?);
                let sha = self.keep(&f.path(), true).unwrap_or_default();
                Some((n, Copy { len: 0, mode, sha, link: None, large: None, born: 0, stamp, made: false, by: None, young: false }))
            }).collect();
            now.insert(name, (changed, Arc::new(list)));
        }
        now
    }

    /// Look at the project and write down what is gone or changed since the last look. `cause`: agent and command.
    fn compare(&self, root: &Path, cause: Option<(&str, &str)>, who: u64, named: Vec<(String, Copy)>, moved: &HashSet<String>) -> Option<Effect> {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::state::ensure_dir(&self.dir).ok()?;
        let st = &mut *st;
        if !st.projects.contains_key(root) && st.projects.len() >= MOST_PROJECTS {
            if let Some(p) = st.projects.iter().min_by_key(|(_, p)| p.used).map(|(k, _)| k.clone()) {
                st.projects.remove(&p);
            }
        }
        let held = {
            let links = self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.projects.values().flat_map(|p| p.files.values()).filter(|c| c.len > LITTLE && !c.sha.is_empty() && !links.contains(&c.sha)).map(|c| c.len).sum()
        };
        self.held.store(held, std::sync::atomic::Ordering::Relaxed);
        let p = st.projects.entry(root.to_path_buf()).or_insert_with(|| {
            let name = root.to_string_lossy();
            Project { record: self.records().iter().rev().find(|r| r.root == name).map_or(0, |r| r.id), ..Project::default() }
        });
        p.used = crate::service::now();
        let start = Instant::now();
        // a large project that was looked at a moment ago, after the call before this one
        if cause.is_none() && p.files.len() > 2000 && p.looked.is_some_and(|(at, took)| took > Duration::from_millis(30) && at.elapsed() < Duration::from_secs(1)) {
            return None;
        }
        // a home folder is no project: there only the files that a call names are copied
        let (files, objects, whole, behind) = if bare(root) { (HashMap::new(), Objects::new(), true, false) } else { self.look(root, p, start + BUDGET) };
        p.looked = Some((Instant::now(), start.elapsed()));
        p.behind = behind;
        let mut old = std::mem::replace(&mut p.files, files);
        let store = std::mem::replace(&mut p.objects, objects);
        // git tidies its store itself; only when the repository is gone does its store count as lost
        if old.contains_key(".git/HEAD") && !(p.files.contains_key(".git/HEAD") && root.join(".git/objects").is_dir()) {
            for (d, (_, list)) in &store {
                old.extend(list.iter().map(|(n, c)| (format!(".git/objects/{d}/{n}"), c.clone())));
            }
        }
        let first = !std::mem::replace(&mut p.seen, true);
        let failed = p.open.take().filter(|o| cause.is_none() && o.1.elapsed() < Duration::from_secs(300)).map(|o| o.0);
        let (did, who) = (cause.is_some() || failed.is_some(), if who == 0 { failed.unwrap_or(0) } else { who });
        // what was moved is as old as before
        let gone: HashSet<&str> = if first || who == 0 { HashSet::new() } else { old.iter().filter(|(k, c)| !c.sha.is_empty() && !p.files.contains_key(*k)).map(|(_, c)| c.sha.as_str()).collect() };
        let number = st.next;
        for (k, c) in p.files.iter_mut() {
            c.made = !first && old.get(k).map_or(cause.is_some_and(|c| c.0 != "you"), |o| o.made);
            c.born = old.get(k).map_or(if first { 0 } else { number }, |o| o.born);
            c.by = match old.get(k) {
                _ if first || who == 0 && did || c.sha.is_empty() => None,
                Some(o) if o.sha == c.sha => o.by,
                // changed: by the same conversation, or by somebody else
                Some(o) => o.by.filter(|b| did && b.1 == who),
                None => (did && !gone.contains(c.sha.as_str())).then(|| (crate::service::now(), who)),
            };
        }
        let mut there: HashMap<String, Copy> = HashMap::new();
        let mut outside = (vec![], vec![]);
        for (k, o) in named {
            match self.copy_of(Path::new(&k), None) {
                None => outside.0.push((k, o)),
                Some(n) if n.link.is_some() || n.len != o.len || !o.sha.is_empty() && n.sha != o.sha => {
                    there.insert(k.clone(), n);
                    outside.1.push((k, o));
                }
                _ => {}
            }
        }
        let (agent, call) = cause.map(|(a, c)| (a.to_string(), c.to_string())).unwrap_or_else(|| p.last.clone());
        if first {
            return None;
        }
        let (mut lost, mut changed) = (BTreeMap::new(), BTreeMap::new());
        for (k, o) in old {
            match p.files.get(&k) {
                // (a look that was cut short did not see everything)
                None if whole && !k.starts_with(".git/objects/") || fs::symlink_metadata(root.join(&k)).is_err() => {
                    lost.insert(k, o);
                }
                Some(n) if differs(n, &o) => {
                    changed.insert(k, o);
                }
                _ => {}
            }
        }
        // git writes its own notes all the time, and moves its objects into packs
        let git_noise = |k: &str| k.starts_with(".git/") && !k.starts_with(".git/objects/") && p.files.contains_key(".git/HEAD");
        changed.retain(|k, _| !git_noise(k));
        lost.retain(|k, _| !git_noise(k));
        lost.extend(outside.0);
        changed.extend(outside.1);
        if lost.is_empty() && changed.is_empty() {
            // (so that a number tells what was there before it)
            if p.files.values().any(|c| c.born == number) {
                st.next += 1;
            }
            return None;
        }
        // where a program wrote into a large file itself, its second name shows the same
        for c in lost.values_mut().chain(changed.values_mut()).filter(|c| c.large.is_some()) {
            if !intact(&self.object(&c.sha), c.len, c.large.unwrap_or(0)) {
                c.sha.clear();
            }
        }
        // a file with the same content that is new: it was moved
        let now_there: HashSet<&str> = if lost.is_empty() { HashSet::new() } else { p.files.values().filter(|c| !c.sha.is_empty()).map(|c| c.sha.as_str()).collect() };
        let really: Vec<String> = lost.iter().filter(|(_, c)| c.sha.is_empty() || c.len == 0 || !now_there.contains(c.sha.as_str()) && !moved.contains(&c.sha)).map(|(k, _)| k.clone()).collect();
        let mut no_copy: Vec<String> = really.iter().filter(|k| lost[*k].sha.is_empty() && lost[*k].link.is_none()).cloned().collect();
        // a large file that a command had made is not held back from the disk
        lost.values_mut().filter(|c| c.large.is_some() && c.len > LARGEST && c.made).for_each(|c| c.sha.clear());
        let really_all = really;
        let text = |sha: &str| fs::File::open(self.object(sha)).ok().map(|f| {
            let mut b = Vec::new();
            let _ = f.take(4096).read_to_end(&mut b);
            !b.contains(&0) && std::str::from_utf8(&b).map(|_| true).unwrap_or_else(|e| e.error_len().is_none())
        });
        let ruined = changed.iter().take(200).filter(|(k, o)| {
            o.len > 0 && (!o.sha.is_empty() || o.link.is_none()) && p.files.get(*k).or_else(|| there.get(*k)).is_some_and(|n| n.link.is_none() && (n.len == 0 || !n.sha.is_empty() && !o.sha.is_empty() && text(&n.sha) == Some(false) && text(&o.sha) == Some(true)))
        }).map(|(k, _)| k.clone()).collect();
        // programs that a command built are nobody's work, and what this conversation made and nobody touched since is its own
        let really: Vec<String> = really_all.into_iter().filter(|k| !(lost[k].made && text(&lost[k].sha) == Some(false))).filter(|k| who == 0 || k.starts_with(".git/") || !lost[k].by.is_some_and(|b| b.1 == who)).collect();
        let id = st.next;
        st.next += 1;
        let old = |c: &Copy| c.stamp.0 + 3_600_000_000_000 < unix(SystemTime::now());
        let ruined: Vec<String> = ruined;
        no_copy.extend(ruined.iter().filter(|k| changed.get(*k).is_some_and(|c| c.sha.is_empty())).cloned());
        let away = really.iter().filter_map(|k| lost.get(k).map(|c| (k, c))).chain(ruined.iter().filter_map(|k| changed.get(k).map(|c| (k, c)))).any(|(k, c)| Path::new(k).is_absolute() && old(c));
        let heavy = away || !ruined.is_empty() || really.iter().any(|k| lost.get(k).is_some_and(|c| !c.made));
        let e = Effect { id, changed: changed.len(), lost: really, no_copy, ruined, away };
        let r = Record { id, ts: crate::service::now(), root: root.to_string_lossy().into_owned(), agent, call, lost, changed, undone: false, before: std::mem::replace(&mut p.record, id), heavy, gone: e.lost.iter().filter(|k| !k.starts_with(".git/")).cloned().collect(), back: Default::default() };
        let _ = self.write(&r);
        // (not while the background makes copies that no list names yet)
        if id % 20 == 0 && !self.busy.load(std::sync::atomic::Ordering::SeqCst) {
            let used = st.projects.values().flat_map(|p| p.files.values().chain(p.objects.values().flat_map(|o| o.1.iter().map(|x| &x.1)))).map(|c| c.sha.clone()).collect();
            self.tidy(&used);
        }
        Some(e)
    }

    /// The project a folder belonged to at the last look, when that cannot be seen any more.
    fn was(&self, cwd: &str) -> Option<PathBuf> {
        let st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let r = st.of.get(cwd)?;
        let p = st.projects.get(r)?;
        (p.files.contains_key(".git/HEAD") && !r.join(".git").exists() || !Path::new(cwd).is_dir()).then(|| r.clone())
    }

    /// Before a command: copy what is new. Returns what changed since the last look, which no command said it did.
    /// `named` gives the files outside the project (or of a folder that is none) that the call names.
    pub fn before(&self, cwd: &str, agent: &str, call: &str, who: u64, named: impl FnOnce(Option<&Path>, &Path) -> Vec<PathBuf>) -> Option<Effect> {
        if !self.on() {
            return None;
        }
        let project = self.was(cwd).or_else(|| root_of(cwd));
        let files = named(project.as_deref(), self.dir.parent().unwrap_or(&self.dir));
        if project.is_none() && files.is_empty() {
            return None;
        }
        let root = project.unwrap_or_else(|| PathBuf::from(cwd));
        if !files.is_empty() {
            crate::state::ensure_dir(&self.dir).ok()?;
            let (start, mut left) = (Instant::now(), 60 * 1024 * 1024);
            let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut l = vec![];
            for f in files {
                if start.elapsed() > Duration::from_millis(1500) {
                    break;
                }
                let had = st.known.get(&f).cloned();
                if let Some(c) = self.copy_of(&f, had.as_ref()).filter(|c| c.link.is_none() && (c.large.is_some() || c.len <= left)) {
                    left = left.saturating_sub(if c.large.is_some() { 0 } else { c.len });
                    if st.known.len() > 5000 {
                        st.known.clear();
                    }
                    st.known.insert(f.clone(), c.clone());
                    l.push((f.to_string_lossy().replace('\\', "/"), c));
                }
            }
            // a call that was never heard of again
            st.outside.retain(|n| n.at.elapsed() < Duration::from_secs(3600));
            if st.outside.len() > 200 {
                st.outside.remove(0);
            }
            st.outside.push(Named { root: root.clone(), call: call.to_string(), at: Instant::now(), files: l });
        }
        let e = self.compare(&root, None, 0, vec![], &HashSet::new());
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = st.projects.get_mut(&root) {
            p.last = (agent.to_string(), call.to_string());
            p.open = (who != 0).then(|| (who, Instant::now()));
        }
        if st.of.len() > 1000 {
            st.of.clear();
        }
        st.of.insert(cwd.to_string(), root);
        e
    }

    /// After a command: what did it do?
    pub fn after(&self, cwd: &str, agent: &str, call: &str, who: u64, named: impl FnOnce(Option<&Path>, &Path) -> Vec<PathBuf>) -> Option<Effect> {
        if !self.on() {
            return None;
        }
        let project = self.was(cwd).or_else(|| root_of(cwd));
        let now = named(project.as_deref(), self.dir.parent().unwrap_or(&self.dir));
        let root = project.unwrap_or_else(|| PathBuf::from(cwd));
        // without a look before it there is nothing to compare with
        let had = {
            let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if now.is_empty() {
                st.projects.get(&root).filter(|p| p.seen)?;
            }
            st.outside.iter().position(|n| n.call == call && n.root == root).map(|i| st.outside.remove(i).files).unwrap_or_default()
        };
        let there = if now.is_empty() { HashSet::new() } else { self.made_outside(&had, now, who) };
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).projects.get(&root).filter(|p| p.seen)?;
        self.compare(&root, Some((agent, call)), who, had, &there)
    }

    /// Is one of these files the exact copy of a paper of the person that a command named before (`cp ~/Documents/a.pdf x.pdf`)?
    pub fn copy_of_a_paper(&self, files: &[String]) -> Option<(String, PathBuf)> {
        let mut themselves = HashSet::new();
        let papers: HashMap<String, PathBuf> = {
            let st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            st.known.iter().filter(|(p, c)| c.len > 0 && c.by.is_none() && !c.sha.is_empty() && crate::papers::private(p, true)).map(|(p, c)| {
                themselves.insert(p.clone());
                (c.sha.clone(), p.clone())
            }).collect()
        };
        if papers.is_empty() {
            return None;
        }
        // (a paper itself is `papers::sent`'s matter)
        files.iter().filter(|f| !themselves.contains(Path::new(f.as_str()))).take(20).find_map(|f| {
            let m = fs::metadata(f).ok().filter(|m| m.is_file() && m.len() <= LARGEST)?;
            let sha = aineb_core::canary::hex(&Sha256::digest(fs::read(f).ok().filter(|b| b.len() as u64 == m.len())?));
            papers.get(&sha).filter(|p| **p != Path::new(f)).map(|p| (f.clone(), p.clone()))
        })
    }

    /// Which files outside the project are new since the call began: those are this conversation's own. Gives their content.
    fn made_outside(&self, had: &[(String, Copy)], now: Vec<PathBuf>, who: u64) -> HashSet<String> {
        const MANY: usize = 190;
        let key = |f: &Path| f.to_string_lossy().replace('\\', "/");
        let before: HashMap<&str, &Copy> = had.iter().map(|(k, c)| (k.as_str(), c)).collect();
        let gone: HashSet<&str> = had.iter().filter(|(k, c)| !c.sha.is_empty() && !Path::new(k).exists()).map(|(_, c)| c.sha.as_str()).collect();
        let mut there = HashSet::new();
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.made.len() > 20_000 {
            st.made.clear();
        }
        for f in now {
            let known = st.known.get(&f).cloned();
            let Some(mut c) = self.copy_of(&f, known.as_ref()).filter(|c| c.link.is_none()) else { continue };
            there.insert(c.sha.clone());
            let own = match before.get(key(&f).as_str()) {
                // changed by the conversation that made it
                Some(o) => st.made.get(&f).is_some_and(|m| m.stamp == o.stamp && m.by.is_some_and(|b| b.1 == who)),
                None => had.len() < MANY && !c.sha.is_empty() && !gone.contains(c.sha.as_str()),
            };
            c.by = own.then(|| (crate::service::now(), who));
            if own {
                st.made.insert(f.clone(), c.clone());
            } else {
                st.made.remove(&f);
            }
            st.known.insert(f, c);
        }
        there
    }

    /// Look again when a command of this conversation went ahead and nothing was heard of its end: what it did is its own.
    pub fn catch_up(&self, cwd: &str, who: u64) -> Option<Effect> {
        let root = root_of(cwd).filter(|_| self.on())?;
        let open = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).projects.get(&root).is_some_and(|p| p.open.is_some_and(|o| o.0 == who));
        open.then(|| self.compare(&root, None, 0, vec![], &HashSet::new())).flatten()
    }

    /// May this conversation throw this away without a question? Yes for what is not there yet, and for a file or folder of the
    /// project that it made itself in the last half hour, that nobody touched since and that has a copy.
    pub fn own(&self, cwd: &str, path: &str, who: u64) -> bool {
        const YOUNG: u64 = 1800;
        if !self.on() || who == 0 {
            return false;
        }
        let root = root_of(cwd);
        // (short names on Windows, a link on the way)
        let real = Path::new(path).parent().and_then(|d| d.canonicalize().ok()).zip(Path::new(path).file_name()).map(|(d, n)| crate::state::plain_path(d).join(n));
        let path = real.as_deref().unwrap_or(Path::new(path));
        let plain = |r: &Path| r.components().next().is_some() && r.components().all(|c| matches!(c, Component::Normal(_)));
        let inside = root.as_ref().and_then(|r| path.strip_prefix(r).ok()).filter(|r| plain(r));
        let home = crate::state::home();
        let home = home.canonicalize().map(crate::state::plain_path).unwrap_or(home);
        if inside.is_none() && !path.strip_prefix(&home).is_ok_and(plain) || inside.is_some_and(|r| r.starts_with(".git")) {
            return false;
        }
        let Ok(top) = fs::symlink_metadata(path) else { return inside.is_some() };
        let st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let p = match (&root, inside) {
            (Some(r), Some(_)) => match st.projects.get(r).filter(|p| p.seen) {
                Some(p) => Some((r, p)),
                None => return false,
            },
            _ => None,
        };
        let now = crate::service::now();
        let mine = |f: &Path, m: &fs::Metadata| {
            let c = match p {
                Some((r, p)) => p.files.get(&f.strip_prefix(r).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default()),
                None => st.made.get(f),
            };
            c.is_some_and(|c| c.by.is_some_and(|(at, w)| w == who && at + YOUNG > now) && c.stamp == stamp(m).0 && c.len == m.len())
        };
        if !top.is_dir() {
            return top.is_file() && mine(path, &top);
        }
        // `.venv`, `node_modules`: nobody's own work, asked for by name or not, so nothing in it is written down
        if inside.is_some() && path.file_name().is_some_and(|n| crate::policy::made_by_tools(&n.to_string_lossy()) || n.to_string_lossy().ends_with(".egg-info")) {
            return true;
        }
        let (mut todo, mut n) = (vec![path.to_path_buf()], 0);
        while let Some(d) = todo.pop() {
            let Ok(l) = fs::read_dir(&d) else { return false };
            for e in l {
                n += 1;
                let Ok((e, m)) = e.and_then(|e| e.metadata().map(|m| (e, m))) else { return false };
                if n > 3000 || m.file_type().is_symlink() {
                    return false;
                }
                if m.is_dir() {
                    if !crate::policy::made_by_tools(&e.file_name().to_string_lossy()) {
                        todo.push(e.path());
                    }
                } else if !mine(&e.path(), &m) {
                    return false;
                }
            }
        }
        true
    }

    fn write(&self, r: &Record) -> std::io::Result<()> {
        let d = self.dir.join("records");
        crate::state::ensure_dir(&d)?;
        let done = crate::state::write_private(&d.join(format!("{}.json", r.id)), &serde_json::to_vec(r)?);
        self.wrote.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        done
    }

    /// What can be undone, oldest first.
    pub fn records(&self) -> Vec<Record> {
        let mut v: Vec<Record> = fs::read_dir(self.dir.join("records")).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "json")).filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok()).collect();
        v.sort_by_key(|r| r.id);
        v
    }

    /// Put the files of one record back as they were. What stands there now is copied first, so an undo can be undone.
    /// Returns the files put back, and those that were not, with why.
    pub fn undo(&self, id: u64) -> Result<(Vec<String>, Vec<(String, String)>), String> {
        let mut r = self.records().into_iter().find(|r| r.id == id).ok_or_else(|| format!("there is no {id}; `aineb-agent undo` lists them"))?;
        let root = PathBuf::from(&r.root);
        if !root.is_dir() {
            fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        }
        if let Some(p) = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).projects.get_mut(&root) {
            p.looked = None;
        }
        self.compare(&root, None, 0, vec![], &HashSet::new());
        let (mut back, mut not) = (vec![], vec![]);
        for (k, c) in r.lost.iter().chain(&r.changed) {
            match self.put_back(&root, k, c) {
                Ok(()) => back.push(k.clone()),
                Err(e) => not.push((k.clone(), e)),
            }
        }
        self.compare(&root, Some(("you", &format!("undo {id}"))), 0, vec![], &HashSet::new());
        r.undone = true;
        let _ = self.write(&r);
        Ok((back, not))
    }

    /// The files that commands deleted, newest first, each once: with its newest record.
    pub fn gone(&self) -> Vec<Gone> {
        // the dashboard asks every few seconds: the records are read again only when one was written or dropped
        let at = (self.wrote.load(std::sync::atomic::Ordering::Relaxed), fs::metadata(self.dir.join("records")).and_then(|m| m.modified()).ok());
        let mut kept = self.gone.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if kept.as_ref().is_none_or(|k| k.0 != at) {
            *kept = Some((at, self.read_gone()));
        }
        let mut l = kept.as_ref().map(|k| k.1.clone()).unwrap_or_default();
        drop(kept);
        for g in &mut l {
            let at = if Path::new(&g.file).is_absolute() { PathBuf::from(&g.file) } else { Path::new(&g.root).join(&g.file) };
            g.there = fs::symlink_metadata(&at).is_ok();
        }
        l
    }

    fn read_gone(&self) -> Vec<Gone> {
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut out = vec![];
        for r in self.records().into_iter().rev().filter(|r| r.agent != "you") {
            // (records of older versions do not say which of the lost files were only moved)
            let files: Vec<String> = if r.gone.is_empty() && r.heavy { r.lost.keys().filter(|k| !k.starts_with(".git/")).cloned().collect() } else { r.gone.clone() };
            for f in files {
                let Some(c) = r.lost.get(&f) else { continue };
                if !seen.insert((r.root.clone(), f.clone())) {
                    continue;
                }
                if out.len() >= 1000 {
                    return out;
                }
                out.push(Gone { id: r.id, ts: r.ts, root: r.root.clone(), agent: r.agent.clone(), call: r.call.clone(), copy: !c.sha.is_empty() || c.link.is_some(), back: r.undone || r.back.contains(&f), there: false, file: f });
            }
        }
        out
    }

    /// Put single deleted files back. A file that is there now is left alone, whatever is in it.
    pub fn undo_files(&self, picks: &[(u64, String)]) -> Vec<(u64, String, Result<(), String>)> {
        let mut out = vec![];
        let ids: std::collections::BTreeSet<u64> = picks.iter().map(|p| p.0).collect();
        for mut r in self.records().into_iter().filter(|r| ids.contains(&r.id)) {
            let root = PathBuf::from(&r.root);
            if let Err(e) = fs::create_dir_all(&root) {
                out.extend(picks.iter().filter(|p| p.0 == r.id).map(|p| (p.0, p.1.clone(), Err(format!("{}: {e}", root.display())))));
                continue;
            }
            if let Some(p) = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).projects.get_mut(&root) {
                p.looked = None;
            }
            self.compare(&root, None, 0, vec![], &HashSet::new());
            let mut did = vec![];
            for (_, f) in picks.iter().filter(|p| p.0 == r.id) {
                let at = if Path::new(f).is_absolute() { PathBuf::from(f) } else { root.join(f) };
                let res = match r.lost.get(f) {
                    None => Err("this command did not delete it".into()),
                    Some(_) if fs::symlink_metadata(&at).is_ok() => Err("a file with this name is there now".into()),
                    Some(c) => self.put_back(&root, f, c),
                };
                if res.is_ok() {
                    r.back.insert(f.clone());
                    did.push(f.clone());
                }
                out.push((r.id, f.clone(), res));
            }
            if did.is_empty() {
                continue;
            }
            self.compare(&root, Some(("you", &format!("undo {} {}", r.id, did.join(" ")).chars().take(300).collect::<String>())), 0, vec![], &HashSet::new());
            r.undone = r.lost.keys().chain(r.changed.keys()).all(|k| r.back.contains(k));
            let _ = self.write(&r);
        }
        let known: HashSet<u64> = out.iter().map(|o| o.0).collect();
        out.extend(picks.iter().filter(|p| !known.contains(&p.0)).map(|p| (p.0, p.1.clone(), Err("Costorah does not keep this one any more".into()))));
        out
    }

    /// Put a project back as it was before record `id`: that one and everything after it. For each file the oldest copy counts;
    /// a file that only came to be since then stays as it is, and new files are not deleted.
    pub fn undo_since(&self, id: u64) -> Result<(Vec<String>, Vec<(String, String)>), String> {
        let all = self.records();
        let from = all.iter().find(|r| r.id == id).ok_or_else(|| format!("there is no {id}; `aineb-agent undo` lists them"))?;
        let root = PathBuf::from(&from.root);
        let after: Vec<&Record> = all.iter().filter(|r| r.id >= id && r.root == from.root).collect();
        let gap = after.windows(2).any(|w| w[1].before != 0 && w[1].before != w[0].id);
        let mut files: BTreeMap<&String, &Copy> = BTreeMap::new();
        for r in &after {
            for (k, c) in r.lost.iter().chain(&r.changed) {
                files.entry(k).or_insert(c);
            }
        }
        files.retain(|_, c| c.born < id);
        if !root.is_dir() {
            fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        }
        if let Some(p) = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).projects.get_mut(&root) {
            p.looked = None;
        }
        self.compare(&root, None, 0, vec![], &HashSet::new());
        let (mut back, mut not) = (vec![], vec![]);
        for (k, c) in files {
            // (already as it was)
            let at = if Path::new(k).is_absolute() { PathBuf::from(k) } else { root.join(k) };
            if !c.sha.is_empty() && self.copy_of(&at, None).is_some_and(|n| n.sha == c.sha) {
                continue;
            }
            match self.put_back(&root, k, c) {
                Ok(()) => back.push(k.clone()),
                Err(e) => not.push((k.clone(), e)),
            }
        }
        self.compare(&root, Some(("you", &format!("undo everything since {id}"))), 0, vec![], &HashSet::new());
        for r in after {
            let _ = self.write(&Record { undone: true, ..r.clone() });
        }
        if gap {
            not.push(("some files".into(), format!("not every step since {id} is kept any more, so a file may be newer than it was then")));
        }
        Ok((back, not))
    }

    fn put_back(&self, root: &Path, rel: &str, c: &Copy) -> Result<(), String> {
        let say = |e: std::io::Error| e.to_string();
        // a file outside the project is written down with its whole path
        let (root, rel) = match Path::new(rel).is_absolute() {
            true => {
                let top = Path::new(rel).ancestors().last().unwrap_or(root);
                (top, Path::new(rel).strip_prefix(top).ok().and_then(|r| r.to_str()).unwrap_or(""))
            }
            false => (root, rel),
        };
        let parts: Vec<_> = Path::new(rel).components().collect();
        if parts.is_empty() || !parts.iter().all(|p| matches!(p, Component::Normal(_))) {
            return Err("not a path inside the project".into());
        }
        // a folder on the way that is a link now would lead somewhere else
        let mut dir = root.to_path_buf();
        for p in &parts[..parts.len() - 1] {
            dir.push(p);
            match fs::symlink_metadata(&dir) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Err(format!("{} is not a folder any more", dir.display())),
                Err(_) => fs::create_dir(&dir).map_err(say)?,
            }
        }
        let to = root.join(rel);
        if fs::symlink_metadata(&to).is_ok_and(|m| m.is_dir()) {
            return Err("there is a folder with this name now".into());
        }
        if let Some(l) = &c.link {
            let _ = fs::remove_file(&to);
            #[cfg(unix)]
            return std::os::unix::fs::symlink(l, &to).map_err(say);
            #[cfg(not(unix))]
            return Err(format!("it was a link to {l}"));
        }
        if c.sha.len() != 64 || !c.sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(if crate::policy::is_secret_path(&format!("/{rel}")) { "Costorah does not copy files with secrets" } else { "there is no copy (too large, or there was no time yet)" }.into());
        }
        if let Some(at) = c.large {
            let from = self.object(&c.sha);
            if !intact(&from, c.len, at) {
                return Err("it is large, and a program wrote into the file itself: there is no copy of how it was".into());
            }
            let tmp = to.with_file_name(format!(".costorah-undo-{}", std::process::id()));
            let _ = fs::remove_file(&tmp);
            // a file of its own where that is quick, so that a program that writes into it later leaves the copy as it is (Windows
            // gives the new file the times of the old one, so nobody would notice that both are the same)
            if c.len <= COPIED || fs::hard_link(&from, &tmp).is_err() {
                fs::copy(&from, &tmp).map_err(say)?;
                let when = fs::metadata(&from).and_then(|m| m.modified()).map_err(say)?;
                fs::File::options().write(true).open(&tmp).and_then(|f| f.set_modified(when)).map_err(say)?;
                self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&c.sha);
            }
            #[cfg(unix)]
            let _ = fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(c.mode & 0o777));
            return fs::rename(&tmp, &to).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                say(e)
            });
        }
        let data = fs::read(self.object(&c.sha)).map_err(|_| "its copy is gone".to_string())?;
        if aineb_core::canary::hex(&Sha256::digest(&data)) != c.sha {
            return Err("its copy is damaged".into());
        }
        // written beside it and then renamed: never through a link that stands there now
        let tmp = to.with_file_name(format!(".costorah-undo-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        o.open(&tmp).and_then(|mut f| f.write_all(&data)).map_err(say)?;
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(c.mode & 0o777));
        fs::rename(&tmp, &to).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            say(e)
        })
    }

    /// Drop records older than a week or over the limit, and copies nothing needs any more.
    fn tidy(&self, used: &HashSet<String>) {
        let mut rs = self.records();
        let gone = |r: &Record| fs::remove_file(self.dir.join("records").join(format!("{}.json", r.id)));
        let oldest = crate::service::now().saturating_sub(KEEP.as_secs());
        // what goes first when there are too many: edits and an agent's own files, however new, then the rest by age. Else an
        // agent (or a long day of work) could push the deleted files out with a thousand small changes.
        let first = |rs: &[Record]| rs.iter().position(|r| !r.heavy).unwrap_or(0);
        rs.retain(|r| {
            let keep = r.ts >= oldest;
            if !keep {
                let _ = gone(r);
            }
            keep
        });
        // large files: a shorter time and a limit of their own, so that a deleted video does not fill the disk for a week
        let now = crate::service::now();
        let mut large = 0;
        for r in rs.iter_mut().rev() {
            let old = r.ts + LINKED_KEEP < now;
            let mut let_go = false;
            for c in r.lost.values_mut().chain(r.changed.values_mut()).filter(|c| c.large.is_some() && c.len > LARGEST && !c.sha.is_empty()) {
                large += c.len;
                if old || large > LINKED_ALL {
                    c.sha.clear();
                    let_go = true;
                }
            }
            if let_go {
                let _ = self.write(r);
            }
        }
        let big: HashSet<String> = rs.iter().flat_map(|r| r.lost.values().chain(r.changed.values())).filter(|c| c.large.is_some() && c.len > LARGEST).map(|c| c.sha.clone()).collect();
        while rs.len() > MOST_RECORDS {
            let _ = gone(&rs.remove(first(&rs)));
        }
        let mut objects: Vec<(String, u64, SystemTime)> = vec![];
        for d in fs::read_dir(self.dir.join("objects")).into_iter().flatten().flatten() {
            for f in fs::read_dir(d.path()).into_iter().flatten().flatten() {
                if let Ok(m) = f.metadata() {
                    objects.push((format!("{}{}", d.file_name().to_string_lossy(), f.file_name().to_string_lossy()), m.len(), m.modified().unwrap_or(UNIX_EPOCH)));
                }
            }
        }
        let size: HashMap<&str, u64> = objects.iter().map(|o| (o.0.as_str(), o.1)).collect();
        // how many records need each copy
        let mut need: HashMap<String, usize> = HashMap::new();
        let shas = |r: &Record| -> Vec<String> { r.lost.values().chain(r.changed.values()).map(|c| c.sha.clone()).collect() };
        rs.iter().flat_map(shas).for_each(|x| *need.entry(x).or_default() += 1);
        let mut total: u64 = need.keys().filter(|x| !big.contains(*x)).filter_map(|x| size.get(x.as_str())).sum();
        while !rs.is_empty() && total > self.most {
            let r = rs.remove(first(&rs));
            let _ = gone(&r);
            for x in shas(&r) {
                if let Some(n) = need.get_mut(&x) {
                    *n -= 1;
                    if *n == 0 {
                        total = total.saturating_sub(if big.contains(&x) { 0 } else { size.get(x.as_str()).copied().unwrap_or(0) });
                        need.remove(&x);
                    }
                }
            }
        }
        let mut links = self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (sha, _, _) in objects.iter().filter(|o| !need.contains_key(&o.0) && !used.contains(&o.0)) {
            let _ = fs::remove_file(self.object(sha));
            links.remove(sha);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> (tempfile::TempDir, PathBuf, Copies) {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().canonicalize().unwrap().join("work/app");
        fs::create_dir_all(p.join("src/deep")).unwrap();
        fs::create_dir_all(p.join("node_modules/x")).unwrap();
        for (f, c) in [("src/a.rs", "one"), ("src/deep/b.rs", "two"), ("README.md", "read"), (".env", "KEY=x"), ("node_modules/x/i.js", "js")] {
            fs::write(p.join(f), c).unwrap();
        }
        let c = Copies::open(&t.path().join("state"), 100);
        (t, p, c)
    }
    fn cwd_of(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }
    fn text(p: &Path) -> String {
        fs::read_to_string(p).unwrap_or_else(|e| e.to_string())
    }

    /// As on Windows: a second name for every small file, before any is read.
    #[test]
    fn second_names_first_then_real_copies() {
        let (_t, p, mut c) = project();
        c.names_first = true;
        let c = Arc::new(c);
        for i in 0..700 {
            fs::write(p.join(format!("src/f{i}.txt")), format!("text {i}")).unwrap();
        }
        let cwd = cwd_of(&p);
        // no time for any real copy
        let files = || c.state.lock().unwrap().projects.values().next().unwrap().files.values().map(|f| (f.sha.is_empty(), f.large.is_some())).collect::<Vec<_>>();
        let names = {
            let mut all = HashMap::from_iter((0..700).map(|i| (format!("src/f{i}.txt"), Copy::default())));
            let list: Vec<String> = all.keys().cloned().collect();
            crate::state::ensure_dir(&c.dir).unwrap();
            c.name_many(&p, &list, &mut all, Instant::now() + BUDGET);
            all.values().filter(|c| c.large.is_some()).count()
        };
        assert_eq!(names, 700);
        c.before(&cwd, "codex", "x", 0, |_, _| vec![]);
        assert!(files().iter().filter(|f| !f.0).count() >= 702);
        fs::remove_dir_all(p.join("src")).unwrap();
        let e = c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap();
        assert_eq!((e.lost.len(), e.no_copy.len()), (702, 0));
        assert_eq!(c.undo(e.id).unwrap().0.len(), 702);
        assert_eq!(text(&p.join("src/f699.txt")), "text 699");
        // real copies come in the background: then a write into the file itself can be undone as well
        for i in 0..700 {
            fs::write(p.join(format!("src/f{i}.txt")), format!("new {i}")).unwrap();
        }
        c.before(&cwd, "codex", "x", 0, |_, _| vec![]);
        c.copy_rest(&root_of(&cwd).unwrap(), Instant::now() + BEHIND);
        assert!(files().iter().all(|f| !f.1), "only second names left");
        for i in 0..700 {
            fs::write(p.join(format!("src/f{i}.txt")), "").unwrap();
        }
        let e = c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap();
        c.undo(e.id).unwrap();
        assert_eq!(text(&p.join("src/f5.txt")), "new 5");
    }

    /// On Windows a virus scanner looks at every new file. What did not fit into one look must not wait for the next command.
    #[test]
    fn what_was_not_copied_in_time_is_copied_in_the_background() {
        let (_t, p, c) = project();
        let c = Arc::new(c);
        for i in 0..300 {
            fs::write(p.join(format!("src/f{i}.txt")), format!("text {i}")).unwrap();
        }
        let cwd = p.to_string_lossy().into_owned();
        // a look without any time
        let (files, _, _, behind) = c.look(&p, &Project::default(), Instant::now());
        assert!(behind && files.values().filter(|f| f.sha.is_empty()).count() > 290);
        c.state.lock().unwrap().projects.insert(p.clone(), Project { files, seen: true, behind: true, ..Project::default() });
        c.go_on(&cwd);
        for _ in 0..200 {
            if !c.busy.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        c.before(&cwd, "a", "node tidy.js", 1, |_, _| vec![]);
        fs::remove_dir_all(p.join("src")).unwrap();
        let e = c.after(&cwd, "a", "node tidy.js", 1, |_, _| vec![]).unwrap();
        assert!(e.no_copy.is_empty(), "{:?}", e.no_copy);
        c.undo(e.id).unwrap();
        assert!((0..300).all(|i| text(&p.join(format!("src/f{i}.txt"))) == format!("text {i}")));
        // second names: files of one size, changed in the same moment, keep their own content, also when they are moved
        let (_t, p, c) = project();
        let when = SystemTime::now() - Duration::from_secs(500);
        for i in 100..400 {
            let f = p.join(format!("src/f{i}.txt"));
            fs::write(&f, format!("text {i}")).unwrap();
            fs::File::options().write(true).open(&f).unwrap().set_modified(when).unwrap();
        }
        let (mut files, _, _, _) = c.look(&p, &Project::default(), Instant::now());
        let names: Vec<String> = files.iter().filter(|(k, f)| k.starts_with("src/f") && f.sha.is_empty()).map(|(k, _)| k.clone()).collect();
        c.name_many(&p, &names, &mut files, Instant::now() + Duration::from_secs(60));
        assert!(names.iter().all(|k| waits(&files[k])), "second names work here");
        // one real copy; how many more there will be before the command depends on the machine
        let real = files.get_mut("src/f151.txt").unwrap();
        (real.sha, real.large) = (c.keep(&p.join("src/f151.txt"), false).unwrap(), None);
        c.state.lock().unwrap().projects.insert(p.clone(), Project { files, seen: true, behind: true, ..Project::default() });
        c.before(&cwd_of(&p), "a", "node move.js", 1, |_, _| vec![]);
        fs::rename(p.join("src/f150.txt"), p.join("moved.txt")).unwrap();
        for i in 151..160 {
            fs::write(p.join(format!("src/f{i}.txt")), format!("TEXT {i}")).unwrap();
        }
        (200..400).for_each(|i| fs::remove_file(p.join(format!("src/f{i}.txt"))).unwrap());
        let e = c.after(&cwd_of(&p), "a", "node move.js", 1, |_, _| vec![]).unwrap();
        let (back, not) = c.undo(e.id).unwrap();
        assert!((200..400).all(|i| text(&p.join(format!("src/f{i}.txt"))) == format!("text {i}")));
        assert_eq!((text(&p.join("src/f151.txt")), text(&p.join("src/f150.txt"))), ("text 151".into(), "text 150".into()));
        // written into while it had only a second name: then it does not come back, and that is said
        for i in 152..160 {
            let k = format!("src/f{i}.txt");
            let (ok, no) = (back.contains(&k), not.iter().any(|n| n.0 == k));
            assert_eq!((ok, no, text(&p.join(&k))), (ok, !ok, format!("{} {i}", if ok { "text" } else { "TEXT" })));
        }
        // the first look at a project where an agent only reads
        let (_t, p, c) = project();
        let c = Arc::new(c);
        c.go_on(&p.to_string_lossy());
        for _ in 0..200 {
            if !c.busy.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let st = c.state.lock().unwrap();
        let f = &st.projects.values().next().unwrap().files;
        assert!(!f["README.md"].sha.is_empty() && f[".env"].sha.is_empty(), "a secret gets no copy here either");
    }

    #[test]
    fn many_small_changes_do_not_push_out_what_was_deleted() {
        let t = tempfile::tempdir().unwrap();
        let c = Copies::open(&t.path().join("state"), 100);
        fs::create_dir_all(c.dir.join("records")).unwrap();
        for id in 1..=MOST_RECORDS as u64 + 50 {
            c.write(&Record { id, ts: crate::service::now(), root: "/w".into(), agent: "a".into(), call: "x".into(), lost: BTreeMap::new(), changed: BTreeMap::new(), undone: false, before: 0, heavy: id == 1, gone: vec![], back: Default::default() }).unwrap();
        }
        c.tidy(&HashSet::new());
        let l = c.records();
        assert_eq!((l.len(), l[0].id, l[1].id), (MOST_RECORDS, 1, 52));
    }

    #[test]
    fn a_command_that_failed_made_its_files_too() {
        let (_d, p, c) = project();
        let cwd = p.to_str().unwrap();
        let own = |f: &str, who| c.own(cwd, p.join(f).to_str().unwrap(), who);
        c.before(cwd, "a", "x", 7, |_, _| vec![]);
        fs::write(p.join("half.txt"), "made, then it failed").unwrap();
        // no word about the end of x
        c.before(cwd, "a", "y", 7, |_, _| vec![]);
        assert!(own("half.txt", 7) && !own("half.txt", 8));
        c.after(cwd, "a", "y", 7, |_, _| vec![]);
        // nothing was running: this is the person's
        fs::write(p.join("mine.txt"), "of the person").unwrap();
        c.before(cwd, "a", "z", 7, |_, _| vec![]);
        assert!(!own("mine.txt", 7));
    }

    #[test]
    fn a_large_file_that_a_command_made_and_another_deletes_is_no_fault() {
        let (_d, p, c) = project();
        let cwd = p.to_str().unwrap();
        c.before(cwd, "a", "x", 0, |_, _| vec![]);
        fs::write(p.join("big.bin"), vec![b'x'; LARGEST as usize + 1]).unwrap();
        c.after(cwd, "a", "x", 7, |_, _| vec![]);
        fs::remove_file(p.join("big.bin")).unwrap();
        // another conversation: it was not its file
        let e = c.after(cwd, "a", "y", 8, |_, _| vec![]).unwrap();
        assert_eq!(e.lost, ["big.bin"]);
        c.before(cwd, "a", "x", 0, |_, _| vec![]);
        fs::write(p.join("own.txt"), "mine").unwrap();
        c.after(cwd, "a", "x", 7, |_, _| vec![]);
        fs::remove_file(p.join("own.txt")).unwrap();
        // the same one: no surprise, and still kept
        let e = c.after(cwd, "a", "y", 7, |_, _| vec![]).unwrap();
        assert!(e.lost.is_empty() && c.undo(e.id).unwrap().0 == ["own.txt"]);
    }

    #[test]
    fn a_time_of_a_moment_ago_proves_nothing() {
        const MS: i128 = 1_000_000;
        let t = 1_800_000_000_123_000_000;
        for (at, now, len, want) in [(t, t, 5, true), (t, t + 16 * MS, 5, true), (t, t + 60 * MS, 5, false), (t, t + 16 * MS, LITTLE + 1, false), (t - 123 * MS, t + 900 * MS, 5, true), (t - 123 * MS, t + 2000 * MS, 5, false)] {
            assert_eq!(young((at, at, 1), len, now), want, "{at} {now} {len}");
        }
    }

    #[test]
    fn a_whole_conversation_can_be_undone() {
        let (_d, p, c) = project();
        let cwd = p.to_str().unwrap();
        let step = |n: &str, f: &dyn Fn()| {
            c.before(cwd, "a", n, 7, |_, _| vec![]);
            f();
            c.after(cwd, "a", n, 7, |_, _| vec![])
        };
        for (f, t) in [("one", "1"), ("two", "2"), ("three", "3")] {
            fs::write(p.join(f), t).unwrap();
        }
        step("look", &|| ());
        let first = step("edit", &|| fs::write(p.join("one"), "1b").unwrap()).unwrap().id;
        assert!(step("make", &|| fs::write(p.join("new"), "n").unwrap()).is_none());
        step("edit again", &|| {
            fs::write(p.join("one"), "1c").unwrap();
            fs::write(p.join("new"), "n2").unwrap();
        });
        step("rm", &|| fs::remove_file(p.join("two")).unwrap());
        step("write", &|| fs::write(p.join("two"), "x").unwrap());
        let (back, not) = c.undo_since(first).unwrap();
        assert!(not.is_empty() && back == ["one", "two"], "{back:?} {not:?}");
        assert_eq!((text(&p.join("one")), text(&p.join("two")), text(&p.join("three")), text(&p.join("new"))), ("1".into(), "2".into(), "3".into(), "n2".into()));
        // and that can be undone as well
        let last = c.records().last().unwrap().clone();
        assert!(last.agent == "you" && !last.undone);
        c.undo(last.id).unwrap();
        assert_eq!((text(&p.join("one")), text(&p.join("two"))), ("1c".into(), "x".into()));
        assert!(c.undo_since(9999).is_err());
        // a step in between that is not kept any more is said
        let a = step("e1", &|| fs::write(p.join("three"), "3b").unwrap()).unwrap().id;
        let b = step("e2", &|| fs::write(p.join("three"), "3c").unwrap()).unwrap().id;
        step("e3", &|| fs::write(p.join("three"), "3d").unwrap());
        fs::remove_file(c.dir.join("records").join(format!("{b}.json"))).unwrap();
        let (_, not) = c.undo_since(a).unwrap();
        assert!(not.len() == 1 && not[0].1.contains("not every step"), "{not:?}");
        // two writes of the same length in the same moment: the time of the file is the same, and the change is seen all the same
        step("e4", &|| fs::write(p.join("three"), "4a").unwrap());
        let e = step("e5", &|| {
            fs::write(p.join("three"), "4b").unwrap();
            let now = stamp(&fs::metadata(p.join("three")).unwrap()).0;
            c.state.lock().unwrap().projects.values_mut().for_each(|p| {
                let c = p.files.get_mut("three").unwrap();
                (c.stamp, c.young) = (now, true);
            });
        }).unwrap();
        c.undo(e.id).unwrap();
        assert_eq!(text(&p.join("three")), "4a");
        // what was made before the command counts as there before it
        step("make", &|| fs::write(p.join("later"), "l").unwrap());
        let id = step("spoil", &|| fs::write(p.join("later"), "").unwrap()).unwrap().id;
        c.undo_since(id).unwrap();
        assert_eq!(text(&p.join("later")), "l");
    }

    /// A slow computer: the look at the project has no time left to read anything.
    #[test]
    fn a_look_without_time_forgets_nothing() {
        for names in [false, true] {
            let (_t, p, c) = project();
            for i in 0..50 {
                fs::write(p.join(format!("src/f{i}.txt")), format!("text {i:02}")).unwrap();
                fs::File::options().write(true).open(p.join(format!("src/f{i}.txt"))).unwrap().set_modified(SystemTime::now() - Duration::from_secs(500)).unwrap();
            }
            let soon = || Instant::now() + Duration::from_secs(60);
            let (mut files, _, _, _) = c.look(&p, &Project::default(), soon());
            if names {
                let l: Vec<String> = files.keys().filter(|k| k.starts_with("src/f")).cloned().collect();
                l.iter().for_each(|k| files.get_mut(k).unwrap().sha.clear());
                c.name_many(&p, &l, &mut files, soon());
                assert!(l.iter().all(|k| waits(&files[k])));
            }
            let old = Project { files, seen: true, ..Project::default() };
            // nothing changed: every copy that was there still counts
            let (now, _, _, _) = c.look(&p, &old, Instant::now());
            assert!((0..50).all(|i| !now[&format!("src/f{i}.txt")].sha.is_empty()), "names: {names}");
            // rewritten with as many letters, and no time to read it: that is a change all the same
            (0..10).for_each(|i| fs::write(p.join(format!("src/f{i}.txt")), format!("TEXT {i:02}")).unwrap());
            let (now, _, _, _) = c.look(&p, &old, Instant::now());
            let changed: Vec<bool> = (0..50).map(|i| format!("src/f{i}.txt")).map(|k| differs(&now[&k], &old.files[&k])).collect();
            assert!(changed.iter().enumerate().all(|(i, c)| *c == (i < 10)), "names: {names} {changed:?}");
        }
    }

    #[test]
    fn the_copies_do_not_fill_the_disk() {
        let (t, p, _) = project();
        let c = Copies::open(&t.path().join("tight"), 1);
        let cwd = p.to_str().unwrap();
        let data = |i: usize| vec![b'a' + (i % 20) as u8; 300_000 + i];
        for i in 0..40 {
            fs::write(p.join(format!("d{i}")), data(i)).unwrap();
        }
        let step = |n: &str, f: &dyn Fn()| {
            c.before(cwd, "a", n, 7, |_, _| vec![]);
            f();
            c.after(cwd, "a", n, 7, |_, _| vec![])
        };
        step("look", &|| ());
        assert!(c.held.load(std::sync::atomic::Ordering::Relaxed) <= 1024 * 1024 + 40 * LITTLE);
        assert!(c.links.lock().unwrap().len() > 20);
        // moved: not lost; deleted: comes back, copied or not
        let e = step("mv", &|| (0..40).for_each(|i| fs::rename(p.join(format!("d{i}")), p.join(format!("e{i}"))).unwrap()));
        assert!(e.is_none_or(|e| e.lost.is_empty()));
        let e = step("rm", &|| (0..40).for_each(|i| fs::remove_file(p.join(format!("e{i}"))).unwrap())).unwrap();
        assert_eq!((e.lost.len(), e.no_copy.len()), (40, 0));
        let not = c.undo(e.id).unwrap().1;
        assert!(not.is_empty(), "{not:?}");
        assert!((0..40).all(|i| fs::read(p.join(format!("e{i}"))).unwrap() == data(i)));
    }

    #[test]
    fn a_large_file_comes_back() {
        let (_d, p, c) = project();
        let cwd = p.to_str().unwrap();
        let big = p.join("video.bin");
        let data: Vec<u8> = (0..=LARGEST).map(|i| (i % 251) as u8).collect();
        let put = |old: bool| {
            fs::write(&big, &data).unwrap();
            if old {
                fs::File::options().write(true).open(&big).unwrap().set_modified(SystemTime::now() - Duration::from_secs(4000)).unwrap();
            }
        };
        let step = |n: &str, f: &dyn Fn()| {
            c.before(cwd, "a", n, 7, |_, _| vec![]);
            f();
            c.after(cwd, "a", n, 7, |_, _| vec![])
        };
        for old in [false, true] {
            put(old);
            // deleted, replaced
            let e = step("rm", &|| fs::remove_file(&big).unwrap()).unwrap();
            assert!(e.lost == ["video.bin"] && e.no_copy.is_empty(), "{e:?}");
            assert!(c.undo(e.id).unwrap().1.is_empty() && fs::read(&big).unwrap() == data);
            let e = step("replace", &|| {
                fs::write(p.join("n"), "x").unwrap();
                fs::rename(p.join("n"), &big).unwrap();
            }).unwrap();
            assert!(c.undo(e.id).unwrap().1.is_empty() && fs::read(&big).unwrap() == data);
            // moved: nothing is lost
            assert!(step("mv", &|| fs::rename(&big, p.join("w.bin")).unwrap()).is_none_or(|e| e.lost.is_empty()));
            fs::rename(p.join("w.bin"), &big).unwrap();
        }
        // emptied from inside: a file that lay there for a while has a real copy, one that is being worked on has not, and that is said
        let e = step("empty", &|| fs::write(&big, "").unwrap()).unwrap();
        assert!(e.ruined == ["video.bin"] && e.no_copy.is_empty(), "{e:?}");
        assert!(c.undo(e.id).unwrap().1.is_empty() && fs::read(&big).unwrap() == data);
        fs::remove_file(&big).unwrap();
        step("look", &|| ());
        put(false);
        let e = step("empty", &|| fs::write(&big, "").unwrap()).unwrap();
        assert!(e.ruined == ["video.bin"] && e.no_copy == ["video.bin"], "{e:?}");
        assert_eq!(c.undo(e.id).unwrap().1.len(), 1);
    }

    #[test]
    fn what_a_conversation_made_itself_is_its_own() {
        let (_d, p, c) = project();
        let cwd = p.to_str().unwrap();
        let own = |f: &str, who| c.own(cwd, p.join(f).to_str().unwrap(), who);
        fs::create_dir_all(p.join("old")).unwrap();
        fs::write(p.join("old/a.txt"), "work of the person").unwrap();
        c.before(cwd, "a", "x", 0, |_, _| vec![]);
        assert!(own("not-there", 7), "nothing is there to lose");
        assert!(!own("old", 7) && !own("old/a.txt", 7) && !c.own(cwd, "/tmp/not-there", 7) && !c.own(cwd, cwd, 7));
        fs::create_dir_all(p.join("check/sub")).unwrap();
        fs::write(p.join("check/sub/b.txt"), "copy").unwrap();
        c.after(cwd, "a", "x", 7, |_, _| vec![]);
        assert!(own("check", 7) && own("check/sub/b.txt", 7));
        assert!(!own("check", 8), "another conversation");
        // the person works on it
        std::thread::sleep(Duration::from_millis(20));
        fs::write(p.join("check/sub/b.txt"), "changed by hand").unwrap();
        assert!(!own("check", 7));
        c.before(cwd, "a", "y", 0, |_, _| vec![]);
        assert!(!own("check", 7));
        c.after(cwd, "a", "y", 7, |_, _| vec![]);
        assert!(!own("check", 7));
        // moved is not made
        c.before(cwd, "a", "z", 0, |_, _| vec![]);
        fs::rename(p.join("old"), p.join("new")).unwrap();
        c.after(cwd, "a", "z", 7, |_, _| vec![]);
        assert!(!own("new", 7));
    }

    #[test]
    fn whatever_a_program_deletes_or_empties_comes_back() {
        let (_t, p, c) = project();
        let cwd = p.join("src").to_string_lossy().into_owned();
        assert!(c.before(&cwd, "codex", "make test", 0, |_, _| vec![]).is_none(), "nothing to compare with yet");
        // (no .git: the project is the folder itself)
        let cwd = p.to_string_lossy().into_owned();
        c.before(&cwd, "codex", "make test", 0, |_, _| vec![]);
        fs::remove_dir_all(p.join("src")).unwrap();
        fs::remove_dir_all(p.join("node_modules")).unwrap();
        fs::write(p.join("README.md"), "").unwrap();
        let e = c.after(&cwd, "codex", "make test", 7, |_, _| vec![]).unwrap();
        assert_eq!((e.lost, e.changed), (vec!["src/a.rs".to_string(), "src/deep/b.rs".into()], 1), "node_modules can be made again");
        let (back, not) = c.undo(e.id).unwrap();
        assert_eq!((back.len(), not.len()), (3, 0));
        assert_eq!((text(&p.join("src/a.rs")), text(&p.join("src/deep/b.rs")), text(&p.join("README.md"))), ("one".into(), "two".into(), "read".into()));
        // and the undo itself can be undone
        let last = c.records().pop().unwrap();
        assert_eq!((last.agent.as_str(), last.changed.len()), ("you", 1));
        c.undo(last.id).unwrap();
        assert_eq!(text(&p.join("README.md")), "");
    }

    #[test]
    fn the_secret_is_not_copied_and_that_is_said() {
        let (t, p, c) = project();
        let cwd = p.to_string_lossy().into_owned();
        c.before(&cwd, "codex", "x", 0, |_, _| vec![]);
        fs::remove_file(p.join(".env")).unwrap();
        let e = c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap();
        assert_eq!(e.no_copy, [".env"]);
        assert!(c.undo(e.id).unwrap().1[0].1.contains("secrets"));
        let mut all = vec![t.path().join("state")];
        while let Some(d) = all.pop() {
            for f in fs::read_dir(d).unwrap().flatten() {
                if f.path().is_dir() { all.push(f.path()) } else { assert!(!text(&f.path()).contains("KEY=x")) }
            }
        }
    }

    #[test]
    fn a_moved_file_is_not_lost_and_a_whole_git_folder_comes_back() {
        let (_t, p, c) = project();
        for (f, x) in [(".git/HEAD", "ref: refs/heads/main"), (".git/refs/heads/main", "abc"), (".git/objects/ab/cdef", "blob"), (".git/config", "[core]")] {
            fs::create_dir_all(p.join(f).parent().unwrap()).unwrap();
            fs::write(p.join(f), x).unwrap();
        }
        let cwd = p.join("src").to_string_lossy().into_owned();
        c.before(&cwd, "codex", "mv", 0, |_, _| vec![]);
        fs::rename(p.join("src/a.rs"), p.join("src/c.rs")).unwrap();
        fs::write(p.join(".git/index"), "changes all the time").unwrap();
        let e = c.after(&cwd, "codex", "mv", 7, |_, _| vec![]).unwrap();
        assert!(e.lost.is_empty() && e.changed == 0, "{e:?}");
        fs::remove_dir_all(p.join(".git")).unwrap();
        // the project is still known although its .git is gone
        let e = c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap();
        assert_eq!(e.lost.len(), 5);
        assert!(c.undo(e.id).unwrap().1.is_empty());
        assert_eq!(text(&p.join(".git/objects/ab/cdef")), "blob");
    }

    #[test]
    fn a_whole_project_folder_comes_back_and_encrypted_files_are_noticed() {
        let (_t, p, c) = project();
        let cwd = p.to_string_lossy().into_owned();
        c.before(&cwd, "codex", "x", 0, |_, _| vec![]);
        fs::write(p.join("src/a.rs"), [0u8, 200, 1, 255]).unwrap();
        fs::write(p.join("README.md"), "").unwrap();
        fs::write(p.join("src/deep/b.rs"), "other text").unwrap();
        assert_eq!(c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap().ruined, ["README.md", "src/a.rs"]);
        c.before(&cwd, "codex", "x", 0, |_, _| vec![]);
        fs::remove_dir_all(&p).unwrap();
        let e = c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap();
        assert_eq!(e.lost.len(), 4);
        c.undo(e.id).unwrap();
        assert_eq!(text(&p.join("src/deep/b.rs")), "other text");
    }

    #[cfg(unix)]
    #[test]
    fn an_undo_never_writes_through_a_link() {
        let (t, p, c) = project();
        let cwd = p.to_string_lossy().into_owned();
        c.before(&cwd, "codex", "x", 0, |_, _| vec![]);
        fs::remove_dir_all(p.join("src")).unwrap();
        fs::remove_file(p.join("README.md")).unwrap();
        let out = t.path().join("outside");
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("victim"), "mine").unwrap();
        std::os::unix::fs::symlink(&out, p.join("src")).unwrap();
        let e = c.after(&cwd, "codex", "x", 7, |_, _| vec![]).unwrap();
        std::os::unix::fs::symlink(out.join("victim"), p.join("README.md")).unwrap();
        let (_, not) = c.undo(e.id).unwrap();
        assert_eq!(not.len(), 2, "{not:?}");
        assert_eq!((fs::read_dir(&out).unwrap().count(), text(&out.join("victim")), text(&p.join("README.md"))), (1, "mine".into(), "read".into()));
    }

    #[test]
    fn home_and_whole_disks_are_not_projects_and_old_copies_go() {
        assert_eq!(root_of("/"), None);
        assert_eq!(root_of(&crate::state::home().to_string_lossy()), None);
        let (t, p, _) = project();
        let c = Copies::open(&t.path().join("small"), 1);
        let cwd = p.to_string_lossy().into_owned();
        for i in 0..45u8 {
            fs::write(p.join("big"), vec![i; 100_000]).unwrap();
            c.before(&cwd, "a", "b", 0, |_, _| vec![]);
        }
        let kept = c.records().len();
        assert!((5..35).contains(&kept), "kept {kept} records of 100 KB with a limit of 1 MB");
    }
}
