use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const REPLAY_DIR: &str = "sd:/ultimate/smush_info/replays";

lazy_static::lazy_static! {
    static ref DIR_LOCK: Mutex<()> = Mutex::new(());
}

fn dir_guard() -> std::sync::MutexGuard<'static, ()> {
    DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline(never)]
pub(crate) fn timestamp_stem() -> Option<String> {
    unsafe {
        if !nnsdk::time::IsInitialized() {
            return None;
        }
        let mut posix = nnsdk::time::PosixTime { time: 0 };
        let rc = nnsdk::time::StandardUserSystemClock::GetCurrentTime(&mut posix);
        if rc != 0 {
            println!("[smush_info] GetCurrentTime failed (result {})", rc);
            return None;
        }
        let mut calendar = nnsdk::time::CalendarTime {
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
        };
        let mut extra = nnsdk::time::CalendarAdditionalInfo {
            dayOfTheWeek: 0,
            dayofYear: 0,
            timeZone: nnsdk::time::TimeZone::default(),
        };
        nnsdk::time::ToCalendarTime(&mut calendar, &mut extra, &posix);
        Some(format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            calendar.year,
            calendar.month,
            calendar.day,
            calendar.hour,
            calendar.minute,
            calendar.second
        ))
    }
}

fn ensure_dir(path: &str) -> bool {
    let dir = Path::new(path);
    if dir.is_dir() {
        return true;
    }
    if let Err(e) = fs::create_dir_all(dir) {
        println!("[smush_info] failed to create {}: {}", path, e);
        return false;
    }
    true
}

pub(crate) fn native_filename(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let base = normalized.rsplit('/').next()?.trim();
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    if base.bytes().any(|b| matches!(b, 0 | b'/' | b'\\')) {
        return None;
    }
    Some(base.to_string())
}

fn match_dir(stem: &str) -> PathBuf {
    Path::new(REPLAY_DIR).join(stem)
}

fn log_path(stem: &str) -> PathBuf {
    match_dir(stem).join(format!("{}.log", stem))
}

#[inline(never)]
pub fn write_snapshot(json: &[u8]) -> Option<String> {
    let _g = dir_guard();
    if !ensure_dir(REPLAY_DIR) {
        return None;
    }
    let stem = timestamp_stem()?;
    let dir = match_dir(&stem);
    if let Err(e) = fs::create_dir_all(&dir) {
        println!("[smush_info] failed to create {:?}: {}", dir, e);
        return None;
    }
    let path = log_path(&stem);
    if let Err(e) = fs::write(&path, json) {
        println!("[smush_info] failed to write results log {:?}: {}", path, e);
        return None;
    }
    Some(stem)
}

#[inline(never)]
pub fn write_replay(stem: &str, vault_path: &str, data: &[u8]) -> bool {
    if !crate::overrides::replay_save() {
        return false;
    }
    let _g = dir_guard();
    if !ensure_dir(REPLAY_DIR) {
        return false;
    }
    let name = native_filename(vault_path).unwrap_or_else(|| "replay.bin".to_string());
    let dir = match_dir(stem);
    if let Err(e) = fs::create_dir_all(&dir) {
        println!("[smush_info] failed to create {:?}: {}", dir, e);
        return false;
    }
    let path = dir.join(&name);
    if let Err(e) = fs::write(&path, data) {
        println!("[smush_info] failed to write replay {:?}: {}", path, e);
        return false;
    }
    true
}
