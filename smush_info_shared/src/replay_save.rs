//! When the results screen arms one direct replay save, and when that wait ends.
//!
//! Save is the results-menu task pump, not a button path through the Yes
//! dialog. Results-screen skip (injected A) was removed: it never reliably
//! reached the menu input path.

/// A pad poll this long, or longer, is a HOME press or a suspend. Shorter
/// hitches leave the deadline where it is.
pub const PAUSE_GAP_MS: u128 = 1000;

/// Vault `save:/save_data/replay` holds this many `replay*.bin` files at most.
pub const VAULT_REPLAY_CAP: usize = 50;
/// Room for the next save: prune to this before the game writes a new file.
pub const VAULT_REPLAY_PRE_ARM_CAP: usize = VAULT_REPLAY_CAP - 1;
pub const VAULT_REPLAY_DIR: &str = "save:/save_data/replay";

/// Basename of a captured Vault path (`replay2026111513233.bin`).
pub fn vault_replay_basename(path: &str) -> Option<&str> {
    let path = path.trim();
    let base = path.rsplit(['/', '\\']).next()?.trim();
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    if base.bytes().any(|b| matches!(b, 0 | b'/' | b'\\')) {
        return None;
    }
    Some(base)
}

/// Parent of a captured Vault file. `save:/save_data/replay/foo.bin` → dir.
pub fn vault_replay_dir(path: &str) -> Option<&str> {
    let path = path.trim();
    let slash = path.rfind('/')?;
    let dir = &path[..slash];
    if dir.is_empty() {
        None
    } else {
        Some(dir)
    }
}

pub fn is_vault_replay_name(name: &str) -> bool {
    let name = vault_replay_basename(name).unwrap_or(name);
    name.starts_with("replay") && name.ends_with(".bin")
}

/// Oldest `replay*.bin` names to delete so `names` fits in `max`, never the keep file.
pub fn vault_names_to_delete(names: &[&str], keep: Option<&str>, max: usize) -> Vec<String> {
    let keep = keep.and_then(vault_replay_basename);
    let mut names: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| is_vault_replay_name(n))
        .map(|n| vault_replay_basename(n).unwrap_or(n))
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut out = Vec::new();
    while names.len() > max {
        let Some(i) = names.iter().position(|n| Some(*n) != keep) else {
            break;
        };
        out.push(names.remove(i).to_string());
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SaveWait {
    KeepWaiting,
    Done,
    GiveUp,
}

/// Arm once, from menu-gated results, whether or not a save pad is connected.
/// A missing pad is not an input: docked with nothing paired still arms.
pub fn should_arm_save(results: bool, replay_save: bool, already_armed: bool) -> bool {
    results && replay_save && !already_armed
}

/// What the post-submit wait does on this poll.
///
/// A landed SD file ends the wait. An open vault write keeps the wait alive
/// past the deadline. When the deadline passes with nothing open and no file,
/// give up.
pub fn save_wait_result(file_landed: bool, write_open: bool, wait_elapsed: bool) -> SaveWait {
    if file_landed {
        return SaveWait::Done;
    }
    if write_open || !wait_elapsed {
        return SaveWait::KeepWaiting;
    }
    SaveWait::GiveUp
}

/// Push `deadline_ms` forward by `gap_ms` when the gap is a pause.
pub fn pause_deadline(deadline_ms: u128, gap_ms: u128) -> u128 {
    if gap_ms >= PAUSE_GAP_MS {
        deadline_ms.saturating_add(gap_ms)
    } else {
        deadline_ms
    }
}

/// A zero offset is a missing entry. That does not call.
pub fn should_submit(offset: usize, pending: bool) -> bool {
    offset != 0 && pending
}

/// The dump wait only calls the replay task on a menu that just played a match.
/// Vault playback keeps the results flag and the task then faults: the playback
/// archive is not loaded (crash 01793156795, `ldp` at text `0x175a0f4`).
pub fn should_pump_replay(offset: usize, pending: bool, save_menu: bool) -> bool {
    should_submit(offset, pending) && save_menu
}

/// Drop an armed save session when leaving versus for Vault (or any non-save
/// menu). Vault must not keep pumping the results task.
pub fn abandon_save_for_menu(session_active: bool, save_menu: bool) -> bool {
    session_active && !save_menu
}

/// End the results session only when both match and results are clear.
/// A brief `is_result_mode` dip must not look like a brand-new match.
pub fn clear_results_session(is_match: bool, is_results: bool) -> bool {
    !is_match && !is_results
}

/// A rising match resets the in-flight save only when this results session
/// has actually ended (`saw_match` clear).
pub fn new_match_resets_save(is_match: bool, prev_is_match: bool, saw_match: bool) -> bool {
    is_match && !prev_is_match && !saw_match
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arms_when_results_save_enabled_and_not_yet_armed() {
        assert!(should_arm_save(true, true, false));
    }

    #[test]
    fn does_not_arm_when_results_is_false() {
        assert!(!should_arm_save(false, true, false));
    }

    #[test]
    fn does_not_arm_when_save_is_disabled() {
        assert!(!should_arm_save(true, false, false));
    }

    #[test]
    fn does_not_arm_twice() {
        assert!(!should_arm_save(true, true, true));
    }

    #[test]
    fn arms_when_there_is_no_save_pad() {
        assert!(should_arm_save(true, true, false));
    }

    #[test]
    fn file_landed_is_done() {
        assert_eq!(save_wait_result(true, false, false), SaveWait::Done);
        assert_eq!(save_wait_result(true, true, true), SaveWait::Done);
    }

    #[test]
    fn write_handle_open_keeps_waiting() {
        assert_eq!(
            save_wait_result(false, true, true),
            SaveWait::KeepWaiting
        );
    }

    #[test]
    fn wait_elapsed_with_nothing_gives_up() {
        assert_eq!(
            save_wait_result(false, false, false),
            SaveWait::KeepWaiting
        );
        assert_eq!(save_wait_result(false, false, true), SaveWait::GiveUp);
    }

    #[test]
    fn poll_gap_of_one_second_pushes_the_deadline() {
        assert_eq!(pause_deadline(10_000, 999), 10_000);
        assert_eq!(pause_deadline(10_000, PAUSE_GAP_MS), 11_000);
        assert_eq!(pause_deadline(10_000, 2_500), 12_500);
    }

    #[test]
    fn one_poll_results_drop_does_not_clear_the_session_or_rearm() {
        let is_match = true;
        let is_results = false;
        let saw_match = true;
        let prev_is_match = false;
        assert!(!clear_results_session(is_match, is_results));
        assert!(!new_match_resets_save(
            is_match,
            prev_is_match,
            saw_match
        ));
        assert!(!should_arm_save(is_results, true, true));
        assert!(clear_results_session(false, false));
        assert!(new_match_resets_save(true, false, false));
    }

    #[test]
    fn offset_zero_does_not_submit_and_a_cleared_flag_does_not_call_again() {
        assert!(!should_submit(0, true));
        assert!(should_submit(0x143d5d0, true));
        assert!(!should_submit(0x143d5d0, false));
    }

    #[test]
    fn vault_menu_does_not_pump_an_armed_wait() {
        // Crash 01793156795: dump wait was still active on menu 0x5010100.
        assert!(!should_pump_replay(0x143ea40, true, false));
        assert!(should_pump_replay(0x143ea40, true, true));
        assert!(!should_pump_replay(0, true, true));
        assert!(!should_pump_replay(0x143ea40, false, true));
    }

    #[test]
    fn vault_menu_abandons_an_armed_pad_session() {
        assert!(abandon_save_for_menu(true, false));
        assert!(!abandon_save_for_menu(true, true));
        assert!(!abandon_save_for_menu(false, false));
    }

    fn replay_name(n: u32) -> String {
        format!("replay{n:013}.bin")
    }

    #[test]
    fn vault_replay_name_is_replay_star_bin() {
        assert!(is_vault_replay_name("replay2026111513233.bin"));
        assert!(is_vault_replay_name("save:/save_data/replay/replay2026111513233.bin"));
        assert!(!is_vault_replay_name("foo.bin"));
        assert!(!is_vault_replay_name("replay.txt"));
        assert!(!is_vault_replay_name("smush_info.log"));
    }

    #[test]
    fn vault_dir_is_parent_of_captured_file() {
        assert_eq!(
            vault_replay_dir("save:/save_data/replay/replay2026111513233.bin"),
            Some("save:/save_data/replay")
        );
        assert_eq!(vault_replay_dir("replay.bin"), None);
    }

    #[test]
    fn prunes_oldest_until_cap() {
        let names = [
            "replay2026111513233.bin",
            "replay2026111513235.bin",
            "replay2026111513234.bin",
            "other.log",
        ];
        let del = vault_names_to_delete(&names, None, 2);
        assert_eq!(del, vec!["replay2026111513233.bin".to_string()]);
    }

    #[test]
    fn pre_arm_leaves_room_for_one_new_file() {
        let stored: Vec<String> = (0..VAULT_REPLAY_CAP as u32).map(replay_name).collect();
        let refs: Vec<&str> = stored.iter().map(String::as_str).collect();
        let del = vault_names_to_delete(&refs, None, VAULT_REPLAY_PRE_ARM_CAP);
        assert_eq!(del, vec![replay_name(0)]);
    }

    #[test]
    fn post_export_keeps_the_new_file_and_drops_oldest() {
        let stored: Vec<String> = (0..=VAULT_REPLAY_CAP as u32).map(replay_name).collect();
        let keep = stored.last().unwrap().clone();
        let refs: Vec<&str> = stored.iter().map(String::as_str).collect();
        let del = vault_names_to_delete(&refs, Some(&keep), VAULT_REPLAY_CAP);
        assert_eq!(del, vec![replay_name(0)]);
        assert!(!del.iter().any(|n| n == &keep));
    }

    #[test]
    fn never_deletes_the_keep_name() {
        let names = ["replay2026111513233.bin"];
        let del = vault_names_to_delete(&names, Some(names[0]), 0);
        assert!(del.is_empty());
    }
}
