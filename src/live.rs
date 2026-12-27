//! Looks files up on disk when they are asked for, for sites that change while
//! running. Text is kept in memory in compressed form; the rest is streamed.

use std::{
    collections::HashMap,
    fs::{self, Metadata},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use hyper::HeaderMap;
use tokio::{
    sync::{OnceCell, Semaphore},
    task::spawn_blocking,
};

use crate::{
    config::SiteOptions,
    site::{Asset, Entry, Found, build, compressible, extension, redirect},
};

/// How long a file in memory is served without looking at the disk.
const RECHECK: Duration = Duration::from_secs(1);

pub struct Live {
    root: PathBuf,
    settings: Arc<Settings>,
    /// Only files worth compressing, by URL.
    known: Mutex<HashMap<Box<str>, Arc<LiveFile>>>,
    started: Instant,
    compressing: Semaphore,
}

struct Settings {
    opts: SiteOptions,
    headers: HeaderMap,
}

/// One version of a file.
pub struct LiveFile {
    found: Found,
    asset: OnceCell<Arc<Asset>>,
    /// Both in milliseconds since Live::started.
    checked: AtomicU64,
    used: AtomicU64,
}

impl Live {
    pub fn new(root: PathBuf, opts: SiteOptions, headers: HeaderMap) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Live {
            root,
            settings: Arc::new(Settings { opts, headers }),
            known: Mutex::default(),
            started: Instant::now(),
            compressing: Semaphore::new(cores),
        }
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn get(&self, url: &str) -> Option<Entry> {
        if !is_plain(url) {
            return None;
        }
        let known = self.known.lock().unwrap().get(url).cloned();
        if let Some(file) = &known
            && self.now().saturating_sub(file.checked.load(Ordering::Relaxed)) < RECHECK.as_millis() as u64
        {
            return Some(Entry::Live(file.clone()));
        }
        let entry = self.find(url);
        if known.is_some() && !matches!(entry, Some(Entry::Live(_))) {
            self.known.lock().unwrap().remove(url);
        }
        entry
    }

    fn find(&self, url: &str) -> Option<Entry> {
        let (name, slash) = match url.strip_suffix('/') {
            Some(dir) => (dir, true),
            None => (url, false),
        };
        let (path, meta) = self.stat(name)?;
        if meta.is_file() {
            return (!slash).then(|| self.entry(url, path, &meta));
        }
        // An index.html goes before an index.php.
        let extensions = std::iter::once("html").chain(self.settings.opts.scripts.iter().map(String::as_str));
        let index = extensions.into_iter().find_map(|ext| {
            let url = format!("{name}/index.{ext}");
            let (path, meta) = self.stat(&url).filter(|(_, meta)| meta.is_file())?;
            Some(self.entry(&url, path, &meta))
        })?;
        Some(if slash { index } else { Entry::Redirect(redirect(&format!("{name}/"))) })
    }

    /// Symlinks are followed as long as they stay inside the root.
    fn stat(&self, url: &str) -> Option<(PathBuf, Metadata)> {
        let path = self.root.join(url.trim_start_matches('/')).canonicalize().ok()?;
        let meta = path.starts_with(&self.root).then(|| fs::metadata(&path))?.ok()?;
        (meta.is_file() || meta.is_dir()).then_some((path, meta))
    }

    fn entry(&self, url: &str, path: PathBuf, meta: &Metadata) -> Entry {
        let opts = &self.settings.opts;
        let ext = extension(url);
        if let Some(n) = opts.scripts.iter().position(|s| *s == ext) {
            return Entry::Script { extension: n, url: url.into() };
        }
        let len = meta.len();
        let in_memory = compressible(&ext, opts)
            && len >= opts.compress.min_size as u64
            && len <= opts.max_file.min(opts.max_total);
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let found = Found { url: url.to_owned(), path, len, modified, in_memory };
        let now = self.now();
        let file = |found| Arc::new(LiveFile { found, asset: OnceCell::new(), checked: now.into(), used: now.into() });
        if !in_memory {
            return Entry::Live(file(found));
        }
        let mut known = self.known.lock().unwrap();
        if let Some(old) = known.get(url).filter(|f| f.found == found) {
            old.checked.store(now, Ordering::Relaxed);
            return Entry::Live(old.clone());
        }
        let file = file(found);
        known.insert(url.into(), file.clone());
        Entry::Live(file)
    }

    /// The file ready to serve. Whoever asks first has it compressed; others wait.
    pub async fn asset(&self, file: &LiveFile) -> io::Result<Arc<Asset>> {
        if !file.found.in_memory {
            return build(&file.found, &self.settings.headers, &self.settings.opts).map(Arc::new);
        }
        file.used.store(self.now(), Ordering::Relaxed);
        if let Some(asset) = file.asset.get() {
            return Ok(asset.clone());
        }
        let compress = || async {
            let _permit = self.compressing.acquire().await.expect("never closed");
            let (found, settings) = (file.found.clone(), self.settings.clone());
            spawn_blocking(move || build(&found, &settings.headers, &settings.opts)).await?.map(Arc::new)
        };
        let asset = file.asset.get_or_try_init(compress).await?.clone();
        self.trim();
        Ok(asset)
    }

    /// Forgets the files that were unused for longest once the budget is spent.
    fn trim(&self) {
        let size = |f: &LiveFile| f.asset.get().map_or(0, |a| a.memory() as u64);
        let mut known = self.known.lock().unwrap();
        let mut total: u64 = known.values().map(|f| size(f)).sum();
        if total <= self.settings.opts.max_total {
            return;
        }
        let mut files: Vec<_> =
            known.iter().map(|(url, f)| (f.used.load(Ordering::Relaxed), size(f), url.clone())).collect();
        files.sort_unstable();
        for (_, size, url) in files.into_iter().filter(|(_, size, _)| *size > 0) {
            if total <= self.settings.opts.max_total {
                break;
            }
            known.remove(&url);
            total -= size;
        }
    }

    /// Bytes held in memory.
    #[cfg(test)]
    pub fn memory(&self) -> u64 {
        self.known.lock().unwrap().values().filter_map(|f| f.asset.get()).map(|a| a.memory() as u64).sum()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Only paths that mean the same to everyone: no empty, "." or ".." parts, and
/// nothing hidden. This is what keeps requests inside the root.
fn is_plain(url: &str) -> bool {
    let Some(path) = url.strip_prefix('/') else { return false };
    if path.contains('\0') {
        return false;
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    url == "/" || path.split('/').all(|part| !part.is_empty() && (!part.starts_with('.') || part == ".well-known"))
}
