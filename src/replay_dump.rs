use crate::results_log;
use smush_info_shared::{
    abandon_save_for_menu, is_vault_replay_name, pause_deadline, save_wait_result, should_arm_save,
    vault_names_to_delete, vault_replay_basename, vault_replay_dir, SaveWait, VAULT_REPLAY_CAP,
    VAULT_REPLAY_DIR, VAULT_REPLAY_PRE_ARM_CAP,
};
use skyline::hooks::A64HookFunction;
use skyline::libc::{c_char, c_void};
use skyline::nn::hid::{NpadGcState, NpadHandheldState};
use smash::app::{self, lua_bind::FighterManager};
use std::collections::HashMap;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const CAP_BYTES: usize = 8 * 1024 * 1024;
const REPLAY_UTF16: &[u8] = &[b'R', 0, b'e', 0, b'p', 0, b'l', 0, b'a', 0, b'y', 0];
const WRITE_BIT: i32 = nnsdk::fs::OpenMode_OpenMode_Write as i32;

struct Capture {
    path: String,
    buf: Vec<u8>,
    truncated: bool,
}

enum Pair {
    Idle,
    Pending {
        stem: String,
        wrote_bin: bool,
        best_magic: u8,
        best_len: usize,
    },
    Orphan {
        files: Vec<Capture>,
    },
}

// Save is the results-menu task pump (every ~16ms). HID only latches results
// and times that pump. Results-screen skip (injected A) was removed.
//
// Pending (first poll arms; player keeps the pad; HOME and focus push the deadline)
//   save on + results + not armed -> DumpWait immediately (direct pump)
//   otherwise -> Done
// DumpWait (player keeps the pad; pump runs from pad polls)
//   SD file -> Done
//   vault write / unpaired / pump still running -> stay
//   deadline, nothing open, no file -> Done
#[derive(Clone, Copy, PartialEq, Eq)]
enum HidPhase {
    /// First-poll arm. Same role as the old Anim phase.
    Pending,
    DumpWait,
    Done,
}

struct DumpState {
    captures: HashMap<u64, Capture>,
    pair: Pair,
    path_confirmed: bool,
    results: bool,
    hid_began: Option<Instant>,
    last_hid_poll: Option<Instant>,
    hid_released: bool,
    hid_session: bool,
    hid_phase: HidPhase,
    phase_began: Option<Instant>,
    /// This results session already armed the direct submit. Cleared on a new match.
    save_armed: bool,
    logged_live_drop: bool,
    logged_wait_write: bool,
    /// The SD copy of this match's replay is written.
    bin_landed: bool,
}

impl DumpState {
    fn new() -> Self {
        Self {
            captures: HashMap::new(),
            pair: Pair::Idle,
            path_confirmed: false,
            results: false,
            hid_began: None,
            last_hid_poll: None,
            hid_released: false,
            hid_session: false,
            hid_phase: HidPhase::Pending,
            phase_began: None,
            save_armed: false,
            logged_live_drop: false,
            logged_wait_write: false,
            bin_landed: false,
        }
    }

    fn dump_ok(&self) -> bool {
        self.bin_landed
            || matches!(
                self.pair,
                Pair::Pending {
                    wrote_bin: true,
                    ..
                }
            )
    }

    /// Vault bytes are in hand but not copied to the SD card yet. Keep the
    /// dump wait open until that copy finishes (or the deadline gives up).
    fn has_unpaired_replay(&self) -> bool {
        match &self.pair {
            Pair::Orphan { files } => files.iter().any(|f| !f.buf.is_empty()),
            Pair::Pending {
                wrote_bin, best_len, ..
            } => !wrote_bin && *best_len > 0,
            Pair::Idle => false,
        }
    }

    fn probe_window(&self) -> bool {
        self.results
            || matches!(self.pair, Pair::Pending { .. } | Pair::Orphan { .. })
    }

    fn wants_hid_session(&self) -> bool {
        self.hid_session && !self.hid_released
    }

    fn reset_hid(&mut self) {
        self.hid_began = None;
        self.last_hid_poll = None;
        self.hid_released = false;
        self.hid_session = false;
        self.hid_phase = HidPhase::Pending;
        self.phase_began = None;
        self.save_armed = false;
        self.logged_live_drop = false;
        self.logged_wait_write = false;
        self.bin_landed = false;
    }

    fn finish_dump_wait(&mut self, phase: HidPhase, now: Instant) {
        if self.hid_phase == HidPhase::DumpWait {
            unsafe { crate::end_replay_pump() };
        }
        if phase == HidPhase::Done {
            self.hid_released = true;
        }
        self.set_phase(phase, now);
    }

    /// Player left results (fighters gone). Stop the dump pump session.
    fn end_session_off_results(&mut self, now: Instant) {
        if self.hid_phase == HidPhase::DumpWait {
            unsafe { crate::end_replay_pump() };
        }
        self.save_armed = false;
        self.hid_released = true;
        self.hid_session = false;
        self.set_phase(HidPhase::Done, now);
        self.last_hid_poll = None;
        hid_store_elapsed(0);
    }

    fn begin_hid_session(&mut self) -> bool {
        // One session per match. `hid_released` only clears on
        // `on_match_rising`. A one-poll `is_result_mode` dip must not start a
        // second session and re-delay the direct pump. The 60s cap is per
        // session, so that loop never ends.
        if self.hid_session || self.hid_released {
            return false;
        }
        self.reset_hid();
        self.hid_session = true;
        let now = Instant::now();
        self.hid_began = Some(now);
        self.last_hid_poll = Some(now);
        self.phase_began = Some(now);
        self.hid_phase = HidPhase::Pending;
        true
    }

    fn set_phase(&mut self, phase: HidPhase, now: Instant) {
        if phase != HidPhase::DumpWait {
            self.logged_wait_write = false;
        }
        self.hid_phase = phase;
        self.phase_began = Some(now);
    }

    fn pause_phase_clock(&mut self, gap: std::time::Duration) {
        let Some(phase_t) = self.phase_began else {
            return;
        };
        self.phase_began = Some(phase_t.checked_add(gap).unwrap_or(phase_t));
    }

    fn absorb_suspend_gap(&mut self, now: Instant) -> Option<u128> {
        let Some(last) = self.last_hid_poll else {
            return None;
        };
        let gap = now.saturating_duration_since(last);
        let gap_ms = gap.as_millis();
        // HOME or a suspend pauses pad polls. Hold the mute clock so the
        // submit does not run early. A hitch under a second does not.
        if pause_deadline(0, gap_ms) == 0 {
            return None;
        }
        self.pause_phase_clock(gap);
        Some(gap_ms)
    }
}

lazy_static::lazy_static! {
    static ref STATE: Mutex<DumpState> = Mutex::new(DumpState::new());
}

fn lock_state() -> std::sync::MutexGuard<'static, DumpState> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn path_from_ptr(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { skyline::from_c_str(p as *const c_char) }
}

fn has_utf16_replay(buf: &[u8]) -> bool {
    if buf.len() >= 0x0C + REPLAY_UTF16.len() && &buf[0x0C..0x0C + REPLAY_UTF16.len()] == REPLAY_UTF16
    {
        return true;
    }
    buf.windows(REPLAY_UTF16.len()).any(|w| w == REPLAY_UTF16)
}

fn has_fram(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"FRAM")
}

fn magic_score(buf: &[u8]) -> u8 {
    has_utf16_replay(buf) as u8 + has_fram(buf) as u8
}

fn is_better(magic: u8, len: usize, best_magic: u8, best_len: usize) -> bool {
    magic > best_magic || (magic == best_magic && len > best_len)
}

fn eligible_path(path: &str, confirmed: bool) -> bool {
    if path.contains("smush_info") {
        return false;
    }
    if confirmed {
        return path.contains("save_data/replay");
    }
    path.contains("replay")
}

fn maybe_probe(st: &mut DumpState, path: &str, mode: i32) {
    if st.path_confirmed || !st.probe_window() {
        return;
    }
    if (mode & WRITE_BIT) == 0 {
        return;
    }
    if !(path.starts_with("save:") || path.contains("save:/") || path.contains("save:")) {
        return;
    }
    if path.contains("save_data/replay") {
        st.path_confirmed = true;
    }
}

fn apply_write(cap: &mut Capture, position: i64, data: &[u8]) {
    if position < 0 {
        return;
    }
    let start = position as usize;
    if start >= CAP_BYTES {
        cap.truncated = true;
        return;
    }
    let max_copy = CAP_BYTES.saturating_sub(start);
    let copy_len = data.len().min(max_copy);
    if copy_len < data.len() {
        cap.truncated = true;
    }
    let end = start + copy_len;
    if cap.buf.len() < end {
        cap.buf.resize(end, 0);
    }
    cap.buf[start..end].copy_from_slice(&data[..copy_len]);
}

fn apply_set_size(cap: &mut Capture, new_size: i64) {
    if new_size < 0 {
        return;
    }
    let n = new_size as usize;
    if n > CAP_BYTES {
        cap.truncated = true;
        cap.buf.resize(CAP_BYTES, 0);
    } else {
        cap.buf.resize(n, 0);
    }
}

fn emit_bin(stem: &str, cap: &Capture) -> bool {
    let magic = magic_score(&cap.buf);
    let ok = !cap.truncated && magic >= 2 && results_log::write_replay(stem, &cap.path, &cap.buf);
    if ok {
        prune_vault_after_export(&cap.path);
    }
    ok
}

fn vault_path_ok(path: &str) -> bool {
    !path.is_empty()
        && !path.contains("smush_info")
        && path.contains("save_data/replay")
}

fn c_path(path: &str) -> Option<Vec<u8>> {
    if path.is_empty() || path.bytes().any(|b| b == 0) {
        return None;
    }
    let mut bytes = path.as_bytes().to_vec();
    bytes.push(0);
    Some(bytes)
}

fn join_vault(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn dirent_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let bytes = &raw[..end];
    if bytes.is_empty() {
        return None;
    }
    std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

fn list_vault_replays(dir: &str) -> Option<Vec<String>> {
    let dir_z = c_path(dir)?;
    let mut handle = nnsdk::fs::DirectoryHandle { handle: 0 };
    let rc = unsafe {
        nnsdk::fs::OpenDirectory(
            &mut handle,
            dir_z.as_ptr(),
            nnsdk::fs::OpenDirectoryMode_OpenDirectoryMode_File as i32,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut names = Vec::new();
    let listed = loop {
        let mut entries: [nnsdk::fs::DirectoryEntry; 16] = unsafe { std::mem::zeroed() };
        let mut count: i64 = 0;
        let rc = unsafe {
            nnsdk::fs::ReadDirectory(
                &mut count,
                entries.as_mut_ptr(),
                handle,
                entries.len() as i64,
            )
        };
        if rc != 0 {
            break false;
        }
        if count <= 0 {
            break true;
        }
        for entry in entries.iter().take(count as usize) {
            let Some(name) = dirent_name(&entry.name) else {
                continue;
            };
            if is_vault_replay_name(&name) {
                names.push(name);
            }
        }
        if (count as usize) < entries.len() {
            break true;
        }
    };
    unsafe { nnsdk::fs::CloseDirectory(handle) };
    listed.then_some(names)
}

fn delete_vault_file(path: &str) {
    let Some(path_z) = c_path(path) else {
        return;
    };
    unsafe {
        nnsdk::fs::DeleteFile(path_z.as_ptr());
    }
}

fn prune_vault_replays(dir: &str, keep: Option<&str>, max: usize) {
    if !crate::overrides::replay_save() || !vault_path_ok(dir) {
        return;
    }
    let Some(names) = list_vault_replays(dir) else {
        return;
    };
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let to_delete = vault_names_to_delete(&refs, keep, max);
    for name in &to_delete {
        delete_vault_file(&join_vault(dir, name));
    }
    if !to_delete.is_empty() {
        println!(
            "[smush_info] vault: pruned {} old replay{}",
            to_delete.len(),
            if to_delete.len() == 1 { "" } else { "s" }
        );
    }
}

fn prune_vault_before_save() {
    prune_vault_replays(VAULT_REPLAY_DIR, None, VAULT_REPLAY_PRE_ARM_CAP);
}

fn prune_vault_after_export(path: &str) {
    if !vault_path_ok(path) {
        return;
    }
    let Some(dir) = vault_replay_dir(path) else {
        return;
    };
    prune_vault_replays(dir, vault_replay_basename(path), VAULT_REPLAY_CAP);
}

fn pick_best(files: &[Capture]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for (i, f) in files.iter().enumerate() {
        match best {
            None => best = Some(i),
            Some(b) => {
                let bm = magic_score(&files[b].buf);
                let im = magic_score(&f.buf);
                if is_better(im, f.buf.len(), bm, files[b].buf.len()) {
                    best = Some(i);
                }
            }
        }
    }
    best
}

#[inline(never)]
pub fn on_json_written(stem: String) {
    let mut to_write: Option<(String, Capture)> = None;
    {
        let mut st = lock_state();
        match &mut st.pair {
            Pair::Idle => {
                st.pair = Pair::Pending {
                    stem,
                    wrote_bin: false,
                    best_magic: 0,
                    best_len: 0,
                };
            }
            Pair::Pending { .. } => {}
            Pair::Orphan { files } => {
                let mut files = std::mem::take(files);
                if let Some(i) = pick_best(&files) {
                    let cap = files.swap_remove(i);
                    let magic = magic_score(&cap.buf);
                    let len = cap.buf.len();
                    to_write = Some((stem.clone(), cap));
                    st.pair = Pair::Pending {
                        stem,
                        wrote_bin: false,
                        best_magic: magic,
                        best_len: len,
                    };
                } else {
                    st.pair = Pair::Pending {
                        stem,
                        wrote_bin: false,
                        best_magic: 0,
                        best_len: 0,
                    };
                }
            }
        }
    }
    if let Some((stem, cap)) = to_write {
        let ok = emit_bin(&stem, &cap);
        if ok {
            let mut st = lock_state();
            let mut landed = false;
            if let Pair::Pending {
                stem: s, wrote_bin, ..
            } = &mut st.pair
            {
                if s == &stem {
                    *wrote_bin = true;
                    landed = true;
                }
            }
            if landed {
                st.bin_landed = true;
            }
        }
    }
}

#[inline(never)]
pub fn on_match_rising() {
    {
        let mut st = lock_state();
        st.pair = Pair::Idle;
        st.results = false;
        st.reset_hid();
    }
}

/// True while the direct save is in its dump wait. The game thread pumps
/// the replay task about once a frame for this window.
pub fn direct_wait_active() -> bool {
    let st = lock_state();
    st.save_armed && st.hid_phase == HidPhase::DumpWait
}

#[inline(never)]
pub fn set_results(is_results: bool) {
    let mut st = lock_state();
    if is_results {
        if crate::overrides::hid_enabled() && !st.results {
            st.begin_hid_session();
        }
        st.results = true;
    } else if !st.wants_hid_session() {
        // A one-frame `is_result_mode` dip must not drop the latch while the
        // direct save is still running.
        st.results = false;
    }
    if st.hid_session {
        if let Some(t) = st.hid_began {
            hid_store_elapsed(Instant::now().saturating_duration_since(t).as_millis());
        }
    } else {
        hid_store_elapsed(0);
    }
}

fn finish_close(cap: Capture) {
    let mut emit: Option<(String, Capture)> = None;
    {
        let mut st = lock_state();
        match &mut st.pair {
            Pair::Idle => {
                st.pair = Pair::Orphan { files: vec![cap] };
            }
            Pair::Orphan { files } => {
                files.push(cap);
            }
            Pair::Pending {
                stem,
                wrote_bin,
                best_magic,
                best_len,
            } => {
                let magic = magic_score(&cap.buf);
                let len = cap.buf.len();
                let better = is_better(magic, len, *best_magic, *best_len);
                if !(*wrote_bin && !better) {
                    *best_magic = magic;
                    *best_len = len;
                    emit = Some((stem.clone(), cap));
                }
            }
        }
    }
    if let Some((stem, cap)) = emit {
        let ok = emit_bin(&stem, &cap);
        if ok {
            let mut st = lock_state();
            let mut landed = false;
            if let Pair::Pending {
                stem: s,
                wrote_bin,
                ..
            } = &mut st.pair
            {
                if s == &stem {
                    *wrote_bin = true;
                    landed = true;
                }
            }
            if landed {
                st.bin_landed = true;
            }
        }
    }
}

const OE_FOCUS_OUT: i32 = 2;
const OE_FOCUS_BG: i32 = 3;
const HID_DUMP_WAIT_MS: u128 = 6000;
/// No tick for this long means the pad polls take over the save pump.
const TICK_STALL_MS: u64 = 1000;
const HID_SESSION_MAX_MS: u128 = 60_000;

fn hid_phase_name(phase: HidPhase) -> &'static str {
    match phase {
        HidPhase::Pending => "pending",
        HidPhase::DumpWait => "dump_wait",
        HidPhase::Done => "done",
    }
}

fn hid_info() -> &'static smush_info_shared::Info {
    &crate::GAME_INFO
}

fn hid_store_elapsed(ms: u128) {
    hid_info()
        .hid_elapsed_ms
        .store(ms.min(u128::from(u32::MAX)) as u32, Ordering::Relaxed);
}

fn note_npad_hit() {
    hid_info().hid_npad_hits.fetch_add(1, Ordering::Relaxed);
}

fn pump_save_from_pad() {
    // `after_frame_tick` pumps the save, on the results screen too. Pad polls
    // only stand in when that hook is missing or has stopped, so the task is
    // never stepped, or built twice, from two places.
    if crate::after_frame_tick_is_live(TICK_STALL_MS) {
        return;
    }
    unsafe {
        if crate::vault_playback() || !direct_wait_active() {
            return;
        }
        crate::pump_replay_save();
    }
}

/// Session bookkeeping + pad-side pump. Controllers stay live (no mask/inject).
fn after_npad_poll() {
    on_npad_poll();
    pump_save_from_pad();
}

static ORIG_STATE: [AtomicPtr<()>; 6] = [
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
];
static ORIG_STATES: [AtomicPtr<()>; 6] = [
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
    AtomicPtr::new(std::ptr::null_mut()),
];

unsafe fn call_orig_state(idx: usize, state: *mut NpadHandheldState, id: *const u32) {
    let p = ORIG_STATE[idx].load(Ordering::Relaxed);
    if p.is_null() {
        return;
    }
    let f: unsafe extern "C" fn(*mut NpadHandheldState, *const u32) = std::mem::transmute(p);
    f(state, id);
}

unsafe fn call_orig_states(idx: usize, state: *mut NpadHandheldState, count: i32, id: *const u32) {
    let p = ORIG_STATES[idx].load(Ordering::Relaxed);
    if p.is_null() {
        return;
    }
    let f: unsafe extern "C" fn(*mut NpadHandheldState, i32, *const u32) = std::mem::transmute(p);
    f(state, count, id);
}

macro_rules! npad_state_hook {
    ($name:ident, $idx:expr) => {
        unsafe extern "C" fn $name(state: *mut NpadHandheldState, id: *const u32) {
            note_npad_hit();
            call_orig_state($idx, state, id);
            after_npad_poll();
        }
    };
}

macro_rules! npad_states_hook {
    ($name:ident, $idx:expr) => {
        unsafe extern "C" fn $name(state: *mut NpadHandheldState, count: i32, id: *const u32) {
            note_npad_hit();
            call_orig_states($idx, state, count, id);
            after_npad_poll();
        }
    };
}

npad_state_hook!(hook_state_hh, 0);
npad_state_hook!(hook_state_fk, 1);
npad_state_hook!(hook_state_jd, 3);
npad_state_hook!(hook_state_jl, 4);
npad_state_hook!(hook_state_jr, 5);

npad_states_hook!(hook_states_hh, 0);
npad_states_hook!(hook_states_fk, 1);
npad_states_hook!(hook_states_jd, 3);
npad_states_hook!(hook_states_jl, 4);
npad_states_hook!(hook_states_jr, 5);

unsafe extern "C" fn hook_state_gc(state: *mut NpadGcState, id: *const u32) {
    note_npad_hit();
    let p = ORIG_STATE[2].load(Ordering::Relaxed);
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut NpadGcState, *const u32) = std::mem::transmute(p);
        f(state, id);
    }
    after_npad_poll();
}

unsafe extern "C" fn hook_states_gc(state: *mut NpadGcState, count: i32, id: *const u32) {
    note_npad_hit();
    let p = ORIG_STATES[2].load(Ordering::Relaxed);
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut NpadGcState, i32, *const u32) = std::mem::transmute(p);
        f(state, count, id);
    }
    after_npad_poll();
}

fn hook_abs(sym: &[u8], replace: *const c_void, orig: &AtomicPtr<()>) -> bool {
    unsafe {
        let mut addr: usize = 0;
        skyline::nn::ro::LookupSymbol(&mut addr, sym.as_ptr());
        if addr == 0 {
            return false;
        }
        let mut temp: *mut c_void = std::ptr::null_mut();
        A64HookFunction(addr as *const c_void, replace, &mut temp);
        orig.store(temp as *mut (), Ordering::SeqCst);
        true
    }
}

fn install_npad_abs_hooks() {
    let mut n = 0u32;
    let state: [(&[u8], *const (), usize); 6] = [
        (b"_ZN2nn3hid12GetNpadStateEPNS0_17NpadHandheldStateERKj\0", hook_state_hh as *const (), 0),
        (b"_ZN2nn3hid12GetNpadStateEPNS0_16NpadFullKeyStateERKj\0", hook_state_fk as *const (), 1),
        (b"_ZN2nn3hid12GetNpadStateEPNS0_11NpadGcStateERKj\0", hook_state_gc as *const (), 2),
        (b"_ZN2nn3hid12GetNpadStateEPNS0_16NpadJoyDualStateERKj\0", hook_state_jd as *const (), 3),
        (b"_ZN2nn3hid12GetNpadStateEPNS0_16NpadJoyLeftStateERKj\0", hook_state_jl as *const (), 4),
        (b"_ZN2nn3hid12GetNpadStateEPNS0_17NpadJoyRightStateERKj\0", hook_state_jr as *const (), 5),
    ];
    let states: [(&[u8], *const (), usize); 6] = [
        (b"_ZN2nn3hid13GetNpadStatesEPNS0_17NpadHandheldStateEiRKj\0", hook_states_hh as *const (), 0),
        (b"_ZN2nn3hid13GetNpadStatesEPNS0_16NpadFullKeyStateEiRKj\0", hook_states_fk as *const (), 1),
        (b"_ZN2nn3hid13GetNpadStatesEPNS0_11NpadGcStateEiRKj\0", hook_states_gc as *const (), 2),
        (b"_ZN2nn3hid13GetNpadStatesEPNS0_16NpadJoyDualStateEiRKj\0", hook_states_jd as *const (), 3),
        (b"_ZN2nn3hid13GetNpadStatesEPNS0_16NpadJoyLeftStateEiRKj\0", hook_states_jl as *const (), 4),
        (b"_ZN2nn3hid13GetNpadStatesEPNS0_17NpadJoyRightStateEiRKj\0", hook_states_jr as *const (), 5),
    ];
    for (sym, hk, idx) in state {
        if hook_abs(sym, hk as *const c_void, &ORIG_STATE[idx]) {
            n += 1;
        }
    }
    for (sym, hk, idx) in states {
        if hook_abs(sym, hk as *const c_void, &ORIG_STATES[idx]) {
            n += 1;
        }
    }
    hid_info().hid_hooks.store(n, Ordering::SeqCst);
    println!("[smush_info] hid: {}/12 npad hooks installed", n);
}

unsafe fn fighter_manager() -> *mut app::FighterManager {
    if crate::FIGHTER_MANAGER_ADDR == 0 {
        return std::ptr::null_mut();
    }
    let mgr = *(crate::FIGHTER_MANAGER_ADDR as *mut *mut app::FighterManager);
    if mgr.is_null() {
        std::ptr::null_mut()
    } else {
        mgr
    }
}

unsafe fn live_is_results() -> bool {
    // The pad hook starts the save on its own. Vault must miss it on console
    // too, or the dump wait still pumps the replay task.
    if crate::vault_playback() {
        return false;
    }
    // Eden: after quiesce, do not ask FighterManager (Aegis unload soft-fault).
    // The after-frame tick already latched results into GAME_INFO.
    if crate::emulator_quiesced_freeze() {
        return crate::GAME_INFO.is_results_screen.load(Ordering::SeqCst);
    }
    let mgr = fighter_manager();
    if mgr.is_null() {
        return false;
    }
    FighterManager::entry_count(mgr) > 0 && FighterManager::is_result_mode(mgr)
}

unsafe fn results_entries_gone() -> bool {
    if crate::emulator_quiesced_freeze() {
        // Frozen feed still says results until Entry. Do not probe Manager;
        // dump wait ends via dump_ok / timeout instead.
        return false;
    }
    let mgr = fighter_manager();
    mgr.is_null() || FighterManager::entry_count(mgr) == 0
}

fn game_unfocused() -> bool {
    let s = unsafe { nnsdk::oe::GetCurrentFocusState() };
    s == OE_FOCUS_OUT || s == OE_FOCUS_BG
}

fn on_npad_poll() {
    if !crate::overrides::hid_enabled() {
        return;
    }
    let save_menu = unsafe { !crate::vault_playback() };
    let live = unsafe { live_is_results() };
    let mut st = lock_state();
    // Playback keeps result mode. Leaving the session armed pumps the task
    // against an archive that is not loaded (01793156795).
    if abandon_save_for_menu(st.wants_hid_session(), save_menu) {
        let now = Instant::now();
        st.save_armed = false;
        st.hid_released = true;
        st.set_phase(HidPhase::Done, now);
        st.hid_session = false;
        st.last_hid_poll = None;
        hid_store_elapsed(0);
        return;
    }
    let now = Instant::now();
    let dump_ok = st.dump_ok();
    if live {
        // Pad polls arm the direct pump. The after-frame tick steps it.
        st.results = true;
        st.logged_live_drop = false;
        st.begin_hid_session();
    } else if st.wants_hid_session() {
        // Fighters gone => left results. A brief is_result_mode dip with
        // entries still in keeps the dump pump.
        let entries_gone = unsafe { results_entries_gone() };
        if entries_gone {
            st.end_session_off_results(now);
            return;
        }
        if !st.logged_live_drop {
            st.logged_live_drop = true;
            println!(
                "[smush_info] hid: is_result_mode false during {}, keep seq",
                hid_phase_name(st.hid_phase)
            );
        }
    } else {
        st.hid_session = false;
        st.last_hid_poll = None;
        hid_store_elapsed(0);
        return;
    }
    if game_unfocused() {
        if let (Some(last), Some(phase_t)) = (st.last_hid_poll, st.phase_began) {
            let gap = now.saturating_duration_since(last);
            st.phase_began = Some(phase_t.checked_add(gap).unwrap_or(phase_t));
        }
        st.last_hid_poll = Some(now);
        return;
    }
    let _ = st.absorb_suspend_gap(now);
    st.last_hid_poll = Some(now);
    let elapsed = st
        .hid_began
        .map(|t| now.saturating_duration_since(t).as_millis())
        .unwrap_or(0);
    hid_store_elapsed(elapsed);
    if !st.wants_hid_session() {
        return;
    }
    if elapsed >= HID_SESSION_MAX_MS && st.hid_phase != HidPhase::Done {
        println!(
            "[smush_info] hid: {}ms in {}, giving pads back",
            elapsed,
            hid_phase_name(st.hid_phase)
        );
        st.set_phase(HidPhase::Done, now);
        st.hid_released = true;
        return;
    }
    let phase_ms = st
        .phase_began
        .map(|t| now.saturating_duration_since(t).as_millis())
        .unwrap_or(0);
    if st.hid_phase == HidPhase::Pending {
        let armed_before = st.save_armed;
        let results = st.results;
        let save_on = crate::overrides::replay_save();
        // Direct task pump: arm as soon as results is latched.
        let outcome = if should_arm_save(results, save_on, armed_before) {
            st.save_armed = true;
            prune_vault_before_save();
            println!("[smush_info] hid: replay task armed");
            st.set_phase(HidPhase::DumpWait, now);
            "dump_wait"
        } else {
            st.set_phase(HidPhase::Done, now);
            st.hid_released = true;
            "done"
        };
        println!("[smush_info] hid: pending done -> {outcome}");
    }
    if st.hid_phase == HidPhase::DumpWait {
        let write_open = !st.captures.is_empty();
        let wait_elapsed = phase_ms >= HID_DUMP_WAIT_MS;
        if wait_elapsed && write_open && !st.logged_wait_write {
            st.logged_wait_write = true;
            println!(
                "[smush_info] hid: dump wait, vault write still open ({})",
                st.captures.len()
            );
        }
        let save_still_running = write_open
            || st.has_unpaired_replay()
            || crate::replay_pump_blocking_giveup(HID_DUMP_WAIT_MS as u64);
        let decision = save_wait_result(dump_ok, save_still_running, wait_elapsed);
        match decision {
            SaveWait::KeepWaiting => {}
            SaveWait::Done => {
                if dump_ok {
                    println!("[smush_info] hid: replay saved to sd");
                }
                st.finish_dump_wait(HidPhase::Done, now);
            }
            SaveWait::GiveUp => {
                println!("[smush_info] hid: no dump after submit, pads live");
                st.finish_dump_wait(HidPhase::Done, now);
            }
        }
    }

    if st.hid_phase == HidPhase::Done {
        st.hid_released = true;
    }
}

pub fn install() {
    if crate::overrides::replay_save() {
        skyline::install_hooks!(
            open_file_hook,
            write_file_hook,
            set_file_size_hook,
            close_file_hook
        );
    }
    if crate::overrides::hid_enabled() {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(3));
            install_npad_abs_hooks();
        });
    }
}

#[skyline::hook(replace = nnsdk::fs::OpenFile)]
#[inline(never)]
pub fn open_file_hook(
    handle: *mut nnsdk::fs::FileHandle,
    path: *const u8,
    mode: i32,
) -> u32 {
    let rc = call_original!(handle, path, mode);
    let path_s = path_from_ptr(path);
    let h = if handle.is_null() {
        0
    } else {
        unsafe { (*handle).handle }
    };
    {
        let mut st = lock_state();
        maybe_probe(&mut st, &path_s, mode);
        if rc == 0
            && h != 0
            && (mode & WRITE_BIT) != 0
            && eligible_path(&path_s, st.path_confirmed)
        {
            st.captures.insert(
                h,
                Capture {
                    path: path_s,
                    buf: Vec::new(),
                    truncated: false,
                },
            );
        }
    }
    rc
}

#[skyline::hook(replace = nnsdk::fs::WriteFile)]
#[inline(never)]
pub fn write_file_hook(
    handle: nnsdk::fs::FileHandle,
    file_offset: i64,
    buff: *const u8,
    size: u64,
    option: *const nnsdk::fs::WriteOption,
) -> u32 {
    let rc = call_original!(handle, file_offset, buff, size, option);
    if !buff.is_null() && size > 0 {
        let data = unsafe { std::slice::from_raw_parts(buff, size as usize) };
        let mut st = lock_state();
        if let Some(cap) = st.captures.get_mut(&handle.handle) {
            apply_write(cap, file_offset, data);
        }
    }
    rc
}

#[skyline::hook(replace = nnsdk::fs::SetFileSize)]
#[inline(never)]
pub fn set_file_size_hook(handle: nnsdk::fs::FileHandle, filesize: i64) -> u32 {
    let rc = call_original!(handle, filesize);
    let mut st = lock_state();
    if let Some(cap) = st.captures.get_mut(&handle.handle) {
        apply_set_size(cap, filesize);
    }
    rc
}

#[skyline::hook(replace = nnsdk::fs::CloseFile)]
#[inline(never)]
pub fn close_file_hook(handle: nnsdk::fs::FileHandle) {
    call_original!(handle);
    let cap = {
        let mut st = lock_state();
        st.captures.remove(&handle.handle)
    };
    if let Some(cap) = cap {
        finish_close(cap);
    }
}
