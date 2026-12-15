//! Per-World localhost for native processes. On macOS: a pinned, locally
//! patched silo-bind injected into supported programs (not a hostile-code
//! sandbox). On Linux: a per-World kernel network namespace.
//! Neither is a forkfs lifecycle implementation.
use crate::run;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{CString, OsString},
    fs::{File, OpenOptions},
    io::Write,
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::Duration,
};
#[cfg(target_os = "macos")]
use tokio::process::Command;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct World {
    pub id: String,
    pub ip: Ipv4Addr,
    pub workdir: PathBuf,
    /// `home/.world/tmp/<ip>`, fixed at `create` time from that process's
    /// `HOME` and persisted here so later executions -- possibly from a
    /// process with a different `HOME` -- keep sharing the same directory.
    /// `None` only for entries a pre-recording build of `world` created;
    /// `get` fills it in on first access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeObservation {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias_ready: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_error: Option<String>,
    pub note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeShow {
    #[serde(flatten)]
    pub world: World,
    pub backend: &'static str,
    pub execution_os: &'static str,
    #[serde(flatten)]
    pub observation: NativeObservation,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutableCheck {
    pub ok: bool,
    pub input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeChecks {
    pub runtime_ready: CheckItem,
    pub workdir: CheckItem,
    pub temp_root: CheckItem,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub silo_library: Option<CheckItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<ExecutableCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NativeCheck {
    #[serde(flatten)]
    pub world: World,
    pub backend: &'static str,
    pub execution_os: &'static str,
    #[serde(flatten)]
    pub observation: NativeObservation,
    pub ready: bool,
    pub checks: NativeChecks,
}

#[derive(Debug, Clone, Serialize)]
pub struct WrapperSpec {
    pub wrapper: PathBuf,
    pub workspace: String,
    pub shell: PathBuf,
    pub flag: String,
    pub timeout: String,
    pub env: BTreeMap<String, String>,
}

/// Directory holding the workspace registry when `--state-dir` is not given
/// (main.rs only calls this when that flag is absent; an explicit
/// `--state-dir` is used as-is and never migrated).
///
/// This directory was renamed from `~/.local/share/world/silo` to
/// `~/.local/share/world/workspaces` (the internal backend name must never
/// show up in a CLI-visible path), so anyone upgrading still has their
/// registry sitting under the old name. The first call after upgrading
/// migrates it in place, under both directories' locks, taken new-then-old
/// -- the same order every other multi-lock path here would use, so this
/// can never deadlock against a concurrent `create`/`get`. `registry.json`
/// and (Linux only) `holders.json` are moved independently: each is moved
/// only when `old` still has it and `new` doesn't already have one, so an
/// interrupted migration (a crash or a killed process between the two
/// renames) simply completes on the next run instead of being stuck or
/// redone. Holders are keyed by workspace id, so a `holders.json` is only
/// ever moved together with or after its `registry.json` -- never on its
/// own while an unrelated (or not yet migrated) registry sits at `new`,
/// which could otherwise pair holder records with the wrong workspace ids.
/// `old` itself is left behind holding nothing but its own `registry.lock`,
/// and no compatibility symlink is put back in its place. `old` is trusted
/// only when it is a real directory (not a symlink) owned by the calling
/// user, so a symlinked or other-owned `old` is left untouched rather than
/// migrated; within it, only a regular file at each name is moved, so one
/// swapped for something else is left alone too. Any failure -- including a
/// rename itself -- surfaces as an error naming both paths, rather than
/// silently starting a fresh, empty registry at `new` and losing every
/// workspace someone already registered.
pub fn default_state_dir() -> Result<PathBuf> {
    default_state_dir_in(Path::new(
        &std::env::var_os("HOME").context("HOME is required")?,
    ))
}

fn default_state_dir_in(home: &Path) -> Result<PathBuf> {
    let base = home.join(".local/share/world");
    let (new, old) = (base.join("workspaces"), base.join("silo"));
    if pending(&old, &new) == (false, false) && !pending_id(&old, &new, false) {
        return Ok(new);
    }
    let _new_lock = lock(&new)?;
    let _old_lock = {
        use std::os::unix::fs::OpenOptionsExt;
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(old.join("registry.lock"))?;
        f.lock_exclusive()?;
        f
    };
    // Re-check under both locks: another process may have raced us to the
    // migration, or created a fresh registry at `new`, since the check above.
    let (move_registry, move_holders) = pending(&old, &new);
    // The registry's identity (see `registry_id`) must travel with it: left
    // behind, the moved registry would get a new one while a fresh registry
    // at `old` inherited the old one, and with it the moved one's temp roots.
    // Moved first: interrupted before the registry follows, the next run
    // still moves the registry (and no identity is left to pair wrongly);
    // the other way round, a remnant id in `new` would stick to it.
    if pending_id(&old, &new, move_registry) {
        std::fs::rename(old.join("registry-id"), new.join("registry-id")).with_context(|| {
            format!(
                "moving workspace registry id from {} to {}",
                old.display(),
                new.display()
            )
        })?;
        File::open(&new)?.sync_all()?;
    }
    if move_registry {
        std::fs::rename(old.join("registry.json"), new.join("registry.json")).with_context(
            || {
                format!(
                    "moving workspace registry from {} to {}",
                    old.display(),
                    new.display()
                )
            },
        )?;
        File::open(&new)?.sync_all()?;
        eprintln!(
            "world: moved workspace registry from {} to {}",
            old.display(),
            new.display()
        );
    }
    // Linux also keeps live holder records (`holders.json`) alongside the
    // registry; move them too so upgrading doesn't orphan a running
    // namespace holder.
    if move_holders {
        std::fs::rename(old.join("holders.json"), new.join("holders.json")).with_context(|| {
            format!(
                "moving workspace holder records from {} to {}",
                old.display(),
                new.display()
            )
        })?;
        File::open(&new)?.sync_all()?;
        eprintln!(
            "world: moved workspace holder records from {} to {}",
            old.display(),
            new.display()
        );
    }
    Ok(new)
}

/// Whether `old` is a genuine pre-rename registry directory worth migrating
/// anything out of: a real directory (never a symlink) owned by the calling
/// user. Anything else -- missing, a symlink, or owned by someone else -- is
/// left alone entirely.
fn trusted_old(old: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let euid = unsafe { libc::geteuid() };
    matches!(old.symlink_metadata(), Ok(m) if m.is_dir() && m.uid() == euid)
}

/// Whether `p` is a regular file, never following a symlink at that name.
fn is_file(p: &Path) -> bool {
    matches!(p.symlink_metadata(), Ok(m) if m.is_file())
}

/// Which of `old`'s two files still need moving into `new`: `(registry,
/// holders)`. Each is pending only when `old` holds a regular file at that
/// name and `new` doesn't already have one there -- a `new` file, however it
/// got there, is never overwritten. `holders.json` additionally requires the
/// registry to be moved already or moving in this same call (`reg`), or to
/// have been moved by some earlier, possibly interrupted run (`old`'s
/// `registry.json` already gone): holders are keyed by workspace id, so
/// moving them alongside a registry `new` already had of its own -- a
/// different registry that happens to occupy `new` -- could pair a holder
/// record with the wrong workspace.
/// Whether `old`'s `registry-id` still needs moving into `new`, under the
/// same rule as `holders.json`: only with its own registry (`moving` now, or
/// already moved by an earlier, possibly interrupted run).
///
/// A `registry-id` already in `new` without a `registry.json` there (a
/// creation that failed after persisting its id) owns no recorded entry,
/// so it is replaced when the registry moves in now.
fn pending_id(old: &Path, new: &Path, moving: bool) -> bool {
    trusted_old(old)
        && is_file(&old.join("registry-id"))
        && (moving
            || (new.join("registry-id").symlink_metadata().is_err()
                && old.join("registry.json").symlink_metadata().is_err()))
}

fn pending(old: &Path, new: &Path) -> (bool, bool) {
    if !trusted_old(old) {
        return (false, false);
    }
    let reg = is_file(&old.join("registry.json"))
        && new.join("registry.json").symlink_metadata().is_err();
    let hold = is_file(&old.join("holders.json"))
        && new.join("holders.json").symlink_metadata().is_err()
        && (reg || old.join("registry.json").symlink_metadata().is_err());
    (reg, hold)
}

#[cfg(all(test, unix))]
mod state_dir_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        (dir, home)
    }

    fn new_dir(home: &Path) -> PathBuf {
        home.join(".local/share/world/workspaces")
    }

    fn old_dir(home: &Path) -> PathBuf {
        home.join(".local/share/world/silo")
    }

    /// Write an old-layout registry (`.../silo/registry.json`) under `home`
    /// holding a single entry, `X`, with no `temp_root` -- as a genuinely
    /// pre-migration registry would.
    fn write_old_registry(home: &Path, workdir: &Path) -> PathBuf {
        let old = old_dir(home);
        std::fs::create_dir_all(&old).unwrap();
        let entry = serde_json::json!({
            "X": {"id": "X", "ip": "127.77.0.9", "workdir": workdir.to_string_lossy()},
        });
        std::fs::write(
            old.join("registry.json"),
            serde_json::to_string_pretty(&entry).unwrap(),
        )
        .unwrap();
        old
    }

    #[test]
    fn migrates_an_old_only_registry() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        let new = default_state_dir_in(&home).unwrap();
        assert_eq!(new, new_dir(&home));
        let worlds = registry(&new).unwrap();
        assert_eq!(worlds["X"].ip, Ipv4Addr::new(127, 77, 0, 9));
        assert!(!old.join("registry.json").exists());
    }

    #[test]
    fn migrates_holder_records_alongside_the_registry() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        std::fs::write(old.join("holders.json"), b"{}\n").unwrap();
        let new = default_state_dir_in(&home).unwrap();
        assert!(!old.join("registry.json").exists());
        assert!(!old.join("holders.json").exists());
        assert_eq!(std::fs::read(new.join("holders.json")).unwrap(), b"{}\n");
    }

    #[test]
    fn migrates_the_registry_id_alongside_the_registry() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        std::fs::write(old.join("registry-id"), b"\"id\"\n").unwrap();
        let new = default_state_dir_in(&home).unwrap();
        assert!(!old.join("registry-id").exists());
        assert_eq!(std::fs::read(new.join("registry-id")).unwrap(), b"\"id\"\n");
    }

    #[test]
    fn migrating_the_registry_replaces_a_remnant_id() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        std::fs::write(old.join("registry-id"), b"\"old\"\n").unwrap();
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("registry-id"), b"\"remnant\"\n").unwrap();
        default_state_dir_in(&home).unwrap();
        assert!(new.join("registry.json").exists());
        assert_eq!(
            std::fs::read(new.join("registry-id")).unwrap(),
            b"\"old\"\n"
        );
        assert!(!old.join("registry-id").exists());
    }

    /// Interrupted after the id moved but before the registry did: the
    /// next run moves the registry to its own identity.
    #[test]
    fn resumes_after_the_id_moved_ahead_of_the_registry() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("registry-id"), b"\"old\"\n").unwrap();
        default_state_dir_in(&home).unwrap();
        assert!(new.join("registry.json").exists());
        assert!(!old.join("registry.json").exists());
        assert_eq!(
            std::fs::read(new.join("registry-id")).unwrap(),
            b"\"old\"\n"
        );
    }

    #[test]
    fn resumes_an_interrupted_registry_id_migration() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        let new = default_state_dir_in(&home).unwrap();
        // As if the id had been left behind by an interrupted run.
        std::fs::write(old.join("registry-id"), b"\"id\"\n").unwrap();
        default_state_dir_in(&home).unwrap();
        assert_eq!(std::fs::read(new.join("registry-id")).unwrap(), b"\"id\"\n");
    }

    #[test]
    fn leaves_old_holder_records_when_new_already_has_some() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        std::fs::write(old.join("holders.json"), b"{\"X\": 1}\n").unwrap();
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("holders.json"), b"{}\n").unwrap();

        default_state_dir_in(&home).unwrap();
        assert!(old.join("holders.json").exists(), "old holders.json moved");
        assert_eq!(
            std::fs::read(new.join("holders.json")).unwrap(),
            b"{}\n",
            "new holders.json overwritten"
        );
    }

    #[test]
    fn leaves_a_new_only_registry_untouched() {
        let (_h, home) = home();
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        let worlds = serde_json::json!({
            "Y": {"id": "Y", "ip": "127.77.0.1", "workdir": "/tmp/y"},
        });
        let bytes = serde_json::to_vec_pretty(&worlds).unwrap();
        std::fs::write(new.join("registry.json"), &bytes).unwrap();

        let result = default_state_dir_in(&home).unwrap();
        assert_eq!(result, new);
        assert_eq!(std::fs::read(new.join("registry.json")).unwrap(), bytes);
        assert!(!old_dir(&home).exists());
    }

    #[test]
    fn prefers_an_existing_new_registry_over_the_old_one() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        // `old` also has holder records for the (never-migrated) registry it
        // holds; since `new` already has a registry of its own -- a
        // different one, with different workspace ids -- the holders must
        // not be migrated either, or they would end up keyed against the
        // wrong registry's ids.
        std::fs::write(old.join("holders.json"), b"{\"X\": 1}\n").unwrap();
        let old_registry_bytes = std::fs::read(old.join("registry.json")).unwrap();
        let old_holders_bytes = std::fs::read(old.join("holders.json")).unwrap();
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        let new_worlds = serde_json::json!({
            "Y": {"id": "Y", "ip": "127.77.0.1", "workdir": "/tmp/y"},
        });
        let new_bytes = serde_json::to_vec_pretty(&new_worlds).unwrap();
        std::fs::write(new.join("registry.json"), &new_bytes).unwrap();

        let result = default_state_dir_in(&home).unwrap();
        assert_eq!(result, new);
        assert_eq!(std::fs::read(new.join("registry.json")).unwrap(), new_bytes);
        assert_eq!(
            std::fs::read(old.join("registry.json")).unwrap(),
            old_registry_bytes
        );
        assert!(!new.join("holders.json").exists());
        assert_eq!(
            std::fs::read(old.join("holders.json")).unwrap(),
            old_holders_bytes
        );
    }

    #[test]
    fn resumes_an_interrupted_holder_migration() {
        // Simulates a crash between the two renames: `old`'s registry.json
        // was already moved to `new` by an earlier run, but its
        // holders.json never made it over.
        let (_h, home) = home();
        let old = old_dir(&home);
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("holders.json"), b"{\"X\": 1}\n").unwrap();
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        let new_bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "X": {"id": "X", "ip": "127.77.0.9", "workdir": "/tmp/y"},
        }))
        .unwrap();
        std::fs::write(new.join("registry.json"), &new_bytes).unwrap();

        let result = default_state_dir_in(&home).unwrap();
        assert_eq!(result, new);
        assert!(!old.join("holders.json").exists());
        assert_eq!(
            std::fs::read(new.join("holders.json")).unwrap(),
            b"{\"X\": 1}\n"
        );
        assert_eq!(std::fs::read(new.join("registry.json")).unwrap(), new_bytes);
    }

    #[test]
    fn nothing_changes_once_both_files_are_already_in_new() {
        let (_h, home) = home();
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("registry.json"), b"{}\n").unwrap();
        std::fs::write(new.join("holders.json"), b"{}\n").unwrap();
        // `old` exists (a trusted, real directory) but holds neither file.
        let old = old_dir(&home);
        std::fs::create_dir_all(&old).unwrap();

        let result = default_state_dir_in(&home).unwrap();
        assert_eq!(result, new);
        assert_eq!(std::fs::read(new.join("registry.json")).unwrap(), b"{}\n");
        assert_eq!(std::fs::read(new.join("holders.json")).unwrap(), b"{}\n");
        assert!(!old.join("registry.json").exists());
        assert!(!old.join("holders.json").exists());
    }

    #[test]
    fn migration_with_holders_is_idempotent() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        std::fs::write(old.join("holders.json"), b"{}\n").unwrap();
        let new = default_state_dir_in(&home).unwrap();
        let registry_bytes = std::fs::read(new.join("registry.json")).unwrap();
        let holders_bytes = std::fs::read(new.join("holders.json")).unwrap();

        assert_eq!(default_state_dir_in(&home).unwrap(), new);
        assert_eq!(
            std::fs::read(new.join("registry.json")).unwrap(),
            registry_bytes
        );
        assert_eq!(
            std::fs::read(new.join("holders.json")).unwrap(),
            holders_bytes
        );
    }

    #[test]
    fn does_not_migrate_a_symlinked_holders_file() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let old = write_old_registry(&home, work.path());
        let (_real, real_home) = self::home();
        let target = real_home.join("holders-target.json");
        std::fs::write(&target, b"{\"X\": 1}\n").unwrap();
        symlink(&target, old.join("holders.json")).unwrap();

        let new = default_state_dir_in(&home).unwrap();
        assert!(!old.join("registry.json").exists(), "registry not migrated");
        assert!(
            old.join("holders.json").symlink_metadata().is_ok(),
            "symlink removed from old"
        );
        assert!(
            !new.join("holders.json").exists(),
            "symlinked holders migrated"
        );
    }

    #[test]
    fn does_not_migrate_through_a_symlinked_old_directory() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        let (_real, real_home) = self::home();
        write_old_registry(&real_home, work.path());
        std::fs::create_dir_all(home.join(".local/share/world")).unwrap();
        symlink(old_dir(&real_home), old_dir(&home)).unwrap();

        let result = default_state_dir_in(&home).unwrap();
        assert_eq!(result, new_dir(&home));
        assert!(!new_dir(&home).join("registry.json").exists());
        assert!(old_dir(&real_home).join("registry.json").exists());
    }

    #[test]
    fn migrates_when_new_holds_only_a_lock_file() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        write_old_registry(&home, work.path());
        let new = new_dir(&home);
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("registry.lock"), b"").unwrap();

        let result = default_state_dir_in(&home).unwrap();
        assert_eq!(result, new);
        assert!(registry(&new).unwrap().contains_key("X"));
    }

    #[test]
    fn is_idempotent() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        write_old_registry(&home, work.path());
        let new = default_state_dir_in(&home).unwrap();
        let bytes = std::fs::read(new.join("registry.json")).unwrap();

        assert_eq!(default_state_dir_in(&home).unwrap(), new);
        assert_eq!(std::fs::read(new.join("registry.json")).unwrap(), bytes);
    }

    // `get_in`'s legacy fill only recomputes `root_for(home, ip)`, doing no
    // I/O against `home`/`workdir` itself, so it does not strictly need
    // macOS; it is still gated here to match the rest of this crate's
    // registry tests (`registry_tests`, below), which assume macOS.
    #[cfg(target_os = "macos")]
    #[test]
    fn fills_in_the_temp_root_for_a_migrated_entry() {
        let (_h, home) = home();
        let work = tempfile::tempdir().unwrap();
        write_old_registry(&home, work.path());
        let new = default_state_dir_in(&home).unwrap();
        let world = get_in(&new, "X", || Ok(home.clone())).unwrap();
        assert_eq!(world.temp_root, Some(root_for(&home, world.ip)));
    }
}

fn supported() -> Result<()> {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        bail!("workspace localhost isolation requires macOS or Linux");
    }
    Ok(())
}

pub fn create(state: &Path, id: &str, workdir: &Path) -> Result<World> {
    create_in(state, id, workdir, host_home)
}

/// `home` is taken as a callback, rather than read from the environment,
/// so tests can exercise creation under a chosen `HOME` without mutating
/// global process state; it is only invoked when a temp root actually needs
/// computing (a brand-new entry, or filling in a legacy one), never for an
/// already-recorded entry.
fn create_in(
    state: &Path,
    id: &str,
    workdir: &Path,
    home: impl FnOnce() -> Result<PathBuf>,
) -> Result<World> {
    supported()?;
    if id.is_empty() || id.len() > 128 || id.contains(['\0', '\r', '\n']) {
        bail!("invalid workspace ID");
    }
    let workdir = run::workdir(workdir)?;
    check_workdir(&workdir)?;
    let _lock = lock(state)?;
    let mut worlds = registry(state)?;
    ensure!(
        crate::apple_vm::get(state, id)?.is_none(),
        "workspace already uses a Linux VM"
    );
    if let Some(world) = worlds.get(id) {
        let mut world = world.clone();
        let mut dirty = false;
        if world.workdir != workdir {
            // A workdir under /tmp or /var/tmp that a legacy build recorded
            // can no longer be executed against (see `stale_workdir`); let
            // it be re-pointed instead of leaving the workspace stuck. Any
            // other mismatch still means the id is taken by a different
            // workdir.
            if !stale_workdir(&world.workdir) {
                bail!("workspace already belongs to another workdir");
            }
            eprintln!(
                "world: workspace {id} moved from {} to {}; files left in the old directory are not moved",
                world.workdir.display(),
                workdir.display()
            );
            world.workdir = workdir;
            dirty = true;
        }
        // Never recompute a stored root from the current process's HOME:
        // only a legacy entry (predating this field) still has none.
        if world.temp_root.is_none() {
            fill_temp_root(
                state,
                &mut world,
                &worlds,
                &home()?,
                &root_owner(state, id)?,
            )?;
            dirty = true;
        }
        if dirty {
            worlds.insert(id.into(), world.clone());
            save(state, &worlds)?;
        }
        return Ok(world);
    }
    let (ip, temp_root) = allocate(state, &worlds, &home()?, &root_owner(state, id)?)?;
    let world = World {
        id: id.into(),
        ip,
        workdir,
        temp_root: Some(temp_root),
    };
    worlds.insert(id.into(), world.clone());
    save(state, &worlds)?;
    Ok(world)
}

/// Marker in a temp root naming the registry entry that owns it.
const ROOT_OWNER: &str = "owner";

/// A random identity for the registry in `state`, created on first use and
/// kept in the directory: unlike its path, it moves with the registry and
/// is never inherited by a new registry created where an old one was.
/// Callers hold the registry lock.
fn registry_id(state: &Path) -> Result<String> {
    match File::open(state.join("registry-id")) {
        Ok(file) => {
            let id: String = serde_json::from_reader(file).context("read registry-id")?;
            ensure!(
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid registry-id"
            );
            return Ok(id);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("read registry-id"),
    }
    let bytes: [u8; 16] = rand::random();
    let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    persist(state, "registry-id", &id)?;
    Ok(id)
}

/// Identity of a registry entry, as recorded in the temp root it owns.
fn root_owner(state: &Path, id: &str) -> Result<Vec<u8>> {
    let mut owner = registry_id(state)?.into_bytes();
    owner.push(b'\n');
    owner.extend_from_slice(id.as_bytes());
    owner.push(b'\n');
    Ok(owner)
}

/// Claim `ip`'s temp root under `home` for `owner`. Temp roots are keyed by
/// address under HOME, which registries with another `--state-dir` share,
/// so the owner marker is created exclusively: of concurrent claimants
/// only one wins. `None` when another owner holds the root, including one
/// created before markers existed.
fn claim_root(home: &Path, ip: Ipv4Addr, owner: &[u8]) -> Result<Option<PathBuf>> {
    if is_ip_retired_in_home(home, ip)? {
        return Ok(None);
    }
    let root = new_root(home, ip)?;
    let marker = root.join(ROOT_OWNER);
    if root.symlink_metadata().is_ok() && marker.symlink_metadata().is_err() {
        return Ok(None);
    }
    temp_root_in(home, ip)?;
    if !mark_root(&root, owner)? {
        return Ok(None);
    }
    if is_ip_retired_in_home(home, ip)? {
        if let Some((tmp_root_fd, ip_fd, _)) = open_owned_temp_root(&root, ip, owner)? {
            remove_owned_temp_root(tmp_root_fd, ip_fd, ip)?;
        }
        return Ok(None);
    }
    Ok(Some(root))
}

/// Create `root`'s owner marker exclusively, or check the existing one:
/// whether `owner` holds the root.
fn mark_root(root: &Path, owner: &[u8]) -> Result<bool> {
    let marker = root.join(ROOT_OWNER);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&marker)
    {
        Ok(mut file) => {
            file.write_all(owner)?;
            file.sync_all()?;
            Ok(true)
        }
        // A claimant still writing its marker reads as someone else's.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(std::fs::read(&marker)? == owner)
        }
        Err(e) => Err(e).context("claim workspace temp root"),
    }
}

/// The recorded temp root of `world`, checked to still belong to it, with
/// the entry as currently recorded. A root can be deleted and then claimed
/// by another registry under the same HOME; reusing it would share /tmp
/// with that workspace, so the workspace moves to a fresh address and root
/// instead. A root without a marker (rebuilt after deletion, or created
/// before markers existed) is claimed on the spot.
pub fn owned_temp_root(state: &Path, world: &World) -> Result<(World, PathBuf)> {
    let _lock = lock(state)?;
    let mut worlds = registry(state)?;
    let mut stored = worlds
        .get(&world.id)
        .cloned()
        .context("unknown workspace; run world workspace create first")?;
    valid(&stored, &world.id)?;
    let root = temp_root(&stored)?;
    let owner = root_owner(state, &stored.id)?;
    if mark_root(&root, &owner)? {
        return Ok((stored, root));
    }
    let home = root
        .ancestors()
        .nth(3)
        .context("workspace temp root is too shallow")?
        .to_path_buf();
    let (ip, _) = allocate(state, &worlds, &home, &owner)?;
    eprintln!(
        "world: workspace {} moved from address {} to {}: its temp directory now belongs to another workspace; run world workspace setup {} again",
        stored.id, stored.ip, ip, stored.id
    );
    stored.ip = ip;
    stored.temp_root = Some(root_for(&home, ip));
    worlds.insert(stored.id.clone(), stored.clone());
    save(state, &worlds)?;
    let root = temp_root(&stored)?;
    Ok((stored, root))
}

/// Addresses retired by deleting a native workspace in this registry. Kept
/// out of future allocations so any surviving process from a deleted macOS
/// workspace can never collide with a newly created workspace.
fn retired_ips(state: &Path) -> Result<BTreeSet<Ipv4Addr>> {
    match File::open(state.join("retired-ips.json")) {
        Ok(file) => serde_json::from_reader(file).context("read retired-ips.json"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(e).context("read retired-ips.json"),
    }
}

/// A free address, with its temp root claimed for `owner`.
fn allocate(
    state: &Path,
    worlds: &BTreeMap<String, World>,
    home: &Path,
    owner: &[u8],
) -> Result<(Ipv4Addr, PathBuf)> {
    let mut used: std::collections::HashSet<_> = worlds.values().map(|w| w.ip).collect();
    used.extend(retired_ips(state)?);
    for n in 1..=65534u32 {
        let ip = Ipv4Addr::new(127, 77, (n >> 8) as u8, n as u8);
        // On Linux the address only identifies the workspace; its namespace
        // provides localhost, and all of 127/8 is always bindable.
        if used.contains(&ip) || (cfg!(not(target_os = "linux")) && alias_ready(ip)) {
            continue;
        }
        if let Some(root) = claim_root(home, ip, owner)? {
            return Ok((ip, root));
        }
    }
    bail!("workspace address pool exhausted")
}

/// Give a legacy entry (predating `temp_root`) its temp root. Its address
/// may already own a root claimed by another registry under this HOME
/// (every registry starts at the same address); then it moves to a free
/// one, as the address only identifies it on Linux.
fn fill_temp_root(
    state: &Path,
    world: &mut World,
    worlds: &BTreeMap<String, World>,
    home: &Path,
    owner: &[u8],
) -> Result<()> {
    if let Some(root) = claim_root(home, world.ip, owner)? {
        world.temp_root = Some(root);
        return Ok(());
    }
    let (ip, root) = allocate(state, worlds, home, owner)?;
    eprintln!(
        "world: workspace {} moved from address {} to {}: another workspace under this HOME uses its temp directory; run world workspace setup {} again",
        world.id, world.ip, ip, world.id
    );
    world.ip = ip;
    world.temp_root = Some(root);
    Ok(())
}

/// Take the exclusive registry lock, creating `state` first if needed. The
/// returned file must be kept alive for as long as the lock must be held;
/// it is released when dropped.
pub(crate) fn lock(state: &Path) -> Result<File> {
    std::fs::create_dir_all(state)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(state.join("registry.lock"))?;
    lock.lock_exclusive()?;
    Ok(lock)
}

/// Open (creating if absent) the per-workspace lifecycle lock file. Never
/// unlink this file so concurrent callers always serialize on the same inode.
///
/// Lock ordering invariant: ALWAYS acquire `lifecycle_lock` BEFORE
/// `lock(state)` (`registry.lock`), never the reverse.
fn open_lifecycle_lock(state: &Path, id: &str) -> Result<File> {
    let dir = state.join("native-locks");
    std::fs::create_dir_all(&dir)?;
    let encoded = URL_SAFE_NO_PAD.encode(id.as_bytes());
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join(format!("{encoded}.lock")))
        .with_context(|| format!("open lifecycle lock for workspace {id}"))
}

fn lifecycle_lock(state: &Path, id: &str) -> Result<File> {
    let file = open_lifecycle_lock(state, id)?;
    file.lock_exclusive()
        .with_context(|| format!("lock lifecycle for workspace {id}"))?;
    Ok(file)
}

fn try_lifecycle_lock(state: &Path, id: &str) -> Result<File> {
    let file = open_lifecycle_lock(state, id)?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(file),
        Err(err)
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
        {
            bail!("workspace {id} is busy with another setup, teardown, or delete operation");
        }
        Err(err) => Err(err).with_context(|| format!("lock lifecycle for workspace {id}")),
    }
}

/// Commit `value` to `state/name` atomically: write to a temp file in the
/// same directory, fsync it, rename it into place, then fsync the directory
/// so the rename itself is durable.
pub(crate) fn persist<T: Serialize>(state: &Path, name: &str, value: &T) -> Result<()> {
    let mut temp = tempfile::NamedTempFile::new_in(state)?;
    serde_json::to_writer_pretty(&mut temp, value)?;
    temp.write_all(b"\n")?;
    temp.as_file().sync_all()?;
    temp.persist(state.join(name))?;
    File::open(state)?.sync_all()?;
    Ok(())
}

fn save(state: &Path, worlds: &BTreeMap<String, World>) -> Result<()> {
    let mut records = crate::apple_vm::records(state)?;
    records.retain(|_, v| matches!(v, crate::apple_vm::Record::Vm(_)));
    for (id, world) in worlds {
        ensure!(!records.contains_key(id), "workspace backend conflict");
        records.insert(id.clone(), crate::apple_vm::Record::Native(world.clone()));
    }
    persist(state, "registry.json", &records)
}

fn registry(state: &Path) -> Result<BTreeMap<String, World>> {
    Ok(crate::apple_vm::records(state)?
        .into_iter()
        .filter_map(|(id, record)| match record {
            crate::apple_vm::Record::Native(world) => Some((id, world)),
            crate::apple_vm::Record::Vm(_) => None,
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn read_map<T: serde::de::DeserializeOwned>(
    state: &Path,
    name: &str,
) -> Result<BTreeMap<String, T>> {
    match File::open(state.join(name)) {
        Ok(file) => Ok(serde_json::from_reader(file)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

pub fn get(state: &Path, id: &str) -> Result<World> {
    get_in(state, id, host_home)
}

fn valid(world: &World, id: &str) -> Result<()> {
    if world.id != id || world.ip.octets()[..2] != [127, 77] {
        bail!("invalid workspace registry entry");
    }
    Ok(())
}

/// `home` is only invoked for a legacy entry (one predating the `temp_root`
/// field) that still needs one filled in; a registry that already records a
/// temp root never calls it.
fn get_in(state: &Path, id: &str, home: impl FnOnce() -> Result<PathBuf>) -> Result<World> {
    let world = registry(state)?
        .remove(id)
        .context("unknown workspace; run world workspace create first")?;
    valid(&world, id)?;
    if world.temp_root.is_some() {
        return Ok(world);
    }
    // Legacy entry: fill in the temp root under lock, re-reading first in
    // case another process already did.
    let _lock = lock(state)?;
    let mut worlds = registry(state)?;
    let mut stored = worlds
        .remove(id)
        .context("unknown workspace; run world workspace create first")?;
    valid(&stored, id)?;
    if stored.temp_root.is_none() {
        fill_temp_root(
            state,
            &mut stored,
            &worlds,
            &home()?,
            &root_owner(state, id)?,
        )?;
        worlds.insert(id.into(), stored.clone());
        save(state, &worlds)?;
    }
    Ok(stored)
}

/// Observe local native runtime readiness without modifying host state.
pub fn observe(state: &Path, world: &World) -> NativeObservation {
    #[cfg(target_os = "macos")]
    {
        let _ = state;
        let ready = alias_ready(world.ip);
        NativeObservation {
            status: if ready { "ready" } else { "stopped" },
            alias_ready: Some(ready),
            holder_running: None,
            observation_error: None,
            note: "macOS native status reflects loopback alias presence, not active user processes",
        }
    }
    #[cfg(target_os = "linux")]
    {
        match read_map::<crate::linux::Holder>(state, "holders.json") {
            Ok(mut holders) => match holders.remove(&world.id) {
                None => NativeObservation {
                    status: "stopped",
                    alias_ready: None,
                    holder_running: Some(false),
                    observation_error: None,
                    note: "Linux native status reflects workspace namespace holder liveness",
                },
                Some(holder) => match holder.verify() {
                    Ok(None) => NativeObservation {
                        status: "stopped",
                        alias_ready: None,
                        holder_running: Some(false),
                        observation_error: None,
                        note: "Linux native status reflects workspace namespace holder liveness",
                    },
                    Ok(Some(_)) => {
                        let current_temp = world
                            .temp_root
                            .as_deref()
                            .is_some_and(|root| holder.temp_is(root));
                        let status = if holder.legacy() || !current_temp {
                            "needs_setup"
                        } else {
                            "ready"
                        };
                        NativeObservation {
                            status,
                            alias_ready: None,
                            holder_running: Some(true),
                            observation_error: None,
                            note: "Linux native status reflects workspace namespace holder liveness",
                        }
                    }
                    Err(err) => NativeObservation {
                        status: "unknown",
                        alias_ready: None,
                        holder_running: None,
                        observation_error: Some(format!("{err:#}")),
                        note: "Linux native status reflects workspace namespace holder liveness",
                    },
                },
            },
            Err(err) => NativeObservation {
                status: "unknown",
                alias_ready: None,
                holder_running: None,
                observation_error: Some(format!("{err:#}")),
                note: "Linux native status reflects workspace namespace holder liveness",
            },
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (state, world);
        NativeObservation {
            status: "unsupported",
            alias_ready: None,
            holder_running: None,
            observation_error: None,
            note: "native workspace isolation requires macOS or Linux",
        }
    }
}

pub fn show(state: &Path, id: &str) -> Result<NativeShow> {
    let world = get(state, id)?;
    let observation = observe(state, &world);
    Ok(NativeShow {
        world,
        backend: "native",
        execution_os: std::env::consts::OS,
        observation,
    })
}

/// Read-only preflight check for a native workspace and an optional executable.
/// Never mutates the registry, creates directories, requires sudo, or spawns
/// the target executable.
pub fn check(state: &Path, id: &str, executable: Option<&std::ffi::OsStr>) -> Result<NativeCheck> {
    supported()?;
    let world = registry(state)?
        .remove(id)
        .context("unknown workspace; run world workspace create first")?;
    valid(&world, id)?;
    let observation = observe(state, &world);

    let runtime_ready = if observation.status == "ready" {
        CheckItem {
            ok: true,
            path: None,
            error: None,
            hint: None,
        }
    } else {
        #[cfg(target_os = "macos")]
        let (error, hint) = (
            format!("workspace loopback alias {} is not configured", world.ip),
            format!("Run `world workspace setup {}` (requires sudo).", world.id),
        );
        #[cfg(target_os = "linux")]
        let (error, hint) = (
            observation.observation_error.clone().unwrap_or_else(|| {
                format!(
                    "workspace namespace holder is not ready (status: {})",
                    observation.status
                )
            }),
            format!("Run `world workspace setup {}`.", world.id),
        );
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let (error, hint) = (
            "native workspace isolation requires macOS or Linux".to_string(),
            String::new(),
        );
        CheckItem {
            ok: false,
            path: None,
            error: Some(error),
            hint: (!hint.is_empty()).then_some(hint),
        }
    };

    let (workdir, resolved_workdir) = match exec_workdir(&world) {
        Ok(dir) => (
            CheckItem {
                ok: true,
                path: Some(dir.clone()),
                error: None,
                hint: None,
            },
            Some(dir),
        ),
        Err(err) => (
            CheckItem {
                ok: false,
                path: Some(world.workdir.clone()),
                error: Some(format!("{err:#}")),
                hint: stale_workdir(&world.workdir).then(|| {
                    format!(
                        "Re-point with `world workspace create {} --workdir <dir outside /tmp>`.",
                        world.id
                    )
                }),
            },
            None,
        ),
    };

    let temp_root = check_temp_root_readonly(state, &world);

    #[cfg(target_os = "macos")]
    let silo_library = Some(match silo_library_path() {
        Ok(path) => CheckItem {
            ok: true,
            path: Some(path),
            error: None,
            hint: None,
        },
        Err(err) => CheckItem {
            ok: false,
            path: None,
            error: Some(format!("{err:#}")),
            hint: Some(
                "Build with `cargo build --workspace --locked` so libworld_silo_bind.dylib sits beside `world`."
                    .into(),
            ),
        },
    });
    #[cfg(not(target_os = "macos"))]
    let silo_library: Option<CheckItem> = None;

    let executable_check = executable.map(|exe| {
        check_target_executable(
            exe,
            resolved_workdir.as_deref().unwrap_or(&world.workdir),
            world.temp_root.as_deref(),
            &world.id,
        )
    });

    let ready = runtime_ready.ok
        && workdir.ok
        && temp_root.ok
        && silo_library.as_ref().is_none_or(|c| c.ok)
        && executable_check.as_ref().is_none_or(|c| c.ok);

    Ok(NativeCheck {
        world,
        backend: "native",
        execution_os: std::env::consts::OS,
        observation,
        ready,
        checks: NativeChecks {
            runtime_ready,
            workdir,
            temp_root,
            silo_library,
            executable: executable_check,
        },
    })
}

fn read_registry_id_readonly(state: &Path) -> Result<Option<String>> {
    match File::open(state.join("registry-id")) {
        Ok(file) => {
            let id: String = serde_json::from_reader(file).context("read registry-id")?;
            ensure!(
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid registry-id"
            );
            Ok(Some(id))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("read registry-id"),
    }
}

fn check_temp_root_readonly(state: &Path, world: &World) -> CheckItem {
    let Some(root) = world.temp_root.as_deref() else {
        return CheckItem {
            ok: false,
            path: None,
            error: Some("legacy workspace has no recorded temp_root".into()),
            hint: Some(format!(
                "Run `world workspace show {}` or `world workspace setup {}` to record a private temp root.",
                world.id, world.id
            )),
        };
    };
    let home = match temp_root_home(root, world.ip) {
        Ok(home) => home,
        Err(err) => {
            return CheckItem {
                ok: false,
                path: Some(root.to_path_buf()),
                error: Some(format!("{err:#}")),
                hint: None,
            };
        }
    };
    let tmp_root_fd = match open_existing_tmp_root(home, "open HOME for temp root check") {
        Ok(Some(fd)) => fd,
        Ok(None) => {
            return CheckItem {
                ok: false,
                path: Some(root.to_path_buf()),
                error: Some("workspace private temp root does not exist on disk".into()),
                hint: Some(format!("Run `world workspace setup {}`.", world.id)),
            };
        }
        Err(err) => {
            return CheckItem {
                ok: false,
                path: Some(root.to_path_buf()),
                error: Some(format!("{err:#}")),
                hint: None,
            };
        }
    };
    let ip_fd = match open_existing_dir(&tmp_root_fd, &world.ip.to_string(), "workspace temp root")
    {
        Ok(Some(fd)) => fd,
        Ok(None) => {
            return CheckItem {
                ok: false,
                path: Some(root.to_path_buf()),
                error: Some("workspace private temp root is missing on disk".into()),
                hint: Some(format!("Run `world workspace setup {}`.", world.id)),
            };
        }
        Err(err) => {
            return CheckItem {
                ok: false,
                path: Some(root.to_path_buf()),
                error: Some(format!("{err:#}")),
                hint: None,
            };
        }
    };
    let reg_id = match read_registry_id_readonly(state) {
        Ok(id) => id,
        Err(err) => {
            return CheckItem {
                ok: false,
                path: Some(root.to_path_buf()),
                error: Some(format!("{err:#}")),
                hint: None,
            };
        }
    };
    if let Some(reg_id) = reg_id {
        let mut expected_owner = reg_id.into_bytes();
        expected_owner.push(b'\n');
        expected_owner.extend_from_slice(world.id.as_bytes());
        expected_owner.push(b'\n');
        let marker_name = CString::new(ROOT_OWNER).unwrap();
        // SAFETY: `ip_fd` is a valid directory fd and `marker_name` is NUL-terminated.
        let marker_fd = unsafe {
            libc::openat(
                ip_fd.as_raw_fd(),
                marker_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if marker_fd >= 0 {
            // SAFETY: `marker_fd` was returned by `openat`.
            let marker_file = unsafe { File::from_raw_fd(marker_fd) };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(marker_file.as_raw_fd(), &mut st) } != 0 {
                return CheckItem {
                    ok: false,
                    path: Some(root.to_path_buf()),
                    error: Some(format!(
                        "stat workspace temp root owner: {}",
                        std::io::Error::last_os_error()
                    )),
                    hint: None,
                };
            }
            // SAFETY: getuid takes no arguments.
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || st.st_uid != unsafe { libc::getuid() }
            {
                return CheckItem {
                    ok: false,
                    path: Some(root.to_path_buf()),
                    error: Some("workspace temp root owner marker is invalid".into()),
                    hint: Some(format!("Run `world workspace setup {}`.", world.id)),
                };
            }
            use std::io::Read;
            let mut contents = Vec::new();
            if let Err(err) = marker_file.take(512).read_to_end(&mut contents) {
                return CheckItem {
                    ok: false,
                    path: Some(root.to_path_buf()),
                    error: Some(format!("read workspace temp root owner: {err}")),
                    hint: None,
                };
            }
            if contents != expected_owner {
                return CheckItem {
                    ok: false,
                    path: Some(root.to_path_buf()),
                    error: Some("workspace temp root now belongs to another workspace".into()),
                    hint: Some(format!(
                        "Run `world workspace setup {}` to allocate a fresh address.",
                        world.id
                    )),
                };
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return CheckItem {
                    ok: false,
                    path: Some(root.to_path_buf()),
                    error: Some(format!("open workspace temp root owner: {err}")),
                    hint: None,
                };
            }
        }
    }
    if let Err(err) = (|| -> Result<()> {
        let _ = open_existing_dir(&ip_fd, "tmp", "workspace temp root/tmp")?;
        if let Some(var_fd) = open_existing_dir(&ip_fd, "var", "workspace temp root/var")? {
            let _ = open_existing_dir(&var_fd, "tmp", "workspace temp root/var/tmp")?;
        }
        Ok(())
    })() {
        return CheckItem {
            ok: false,
            path: Some(root.to_path_buf()),
            error: Some(format!("{err:#}")),
            hint: None,
        };
    }
    CheckItem {
        ok: true,
        path: Some(root.to_path_buf()),
        error: None,
        hint: None,
    }
}

fn check_target_executable(
    exe: &std::ffi::OsStr,
    workdir: &Path,
    temp: Option<&Path>,
    workspace_id: &str,
) -> ExecutableCheck {
    let input = exe.to_string_lossy().into_owned();
    #[cfg(target_os = "macos")]
    {
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        let resolved = match temp {
            Some(temp) => resolve_executable_path_with_path(exe, workdir, temp, &path_var),
            None => resolve_host_executable_path(exe, workdir, &path_var),
        };
        let resolved = match resolved {
            Ok(path) => path,
            Err(err) => {
                return ExecutableCheck {
                    ok: false,
                    input,
                    resolved: None,
                    error: Some(format!("{err:#}")),
                    hint: None,
                };
            }
        };
        match validate_macos_executable(&resolved) {
            Ok(()) => ExecutableCheck {
                ok: true,
                input,
                resolved: Some(resolved),
                error: None,
                hint: None,
            },
            Err(err) => {
                let msg = format!("{err:#}");
                let hint = if msg.contains("Hardened Runtime")
                    || msg.contains("CS_RESTRICT")
                    || msg.contains("__RESTRICT")
                {
                    Some(format!(
                        "For Coding Agents like Claude Code, generate a single-path wrapper with `world workspace wrapper {workspace_id} --shell <non-sip-shell> --output <path>` and set CLAUDE_CODE_SHELL_PREFIX, or use a Linux VM workspace (--os linux)."
                    ))
                } else if msg.contains("SIP-protected") || msg.contains("non-SIP interpreter") {
                    Some(
                        "Use a non-SIP binary (e.g. Homebrew toolchain) or a Linux VM workspace (--os linux)."
                            .into(),
                    )
                } else {
                    None
                };
                ExecutableCheck {
                    ok: false,
                    input,
                    resolved: Some(resolved),
                    error: Some(msg),
                    hint,
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = workspace_id;
        let path_var = std::env::var_os("PATH");
        let default_path = std::ffi::OsStr::new("/bin:/usr/bin");
        let resolved = match temp {
            Some(temp) => {
                resolve_linux_executable_path_with_path(exe, workdir, temp, path_var.as_deref())
            }
            None => resolve_host_executable_path(
                exe,
                workdir,
                path_var.as_deref().unwrap_or(default_path),
            ),
        };
        match resolved {
            Ok(resolved) => ExecutableCheck {
                ok: true,
                input,
                resolved: Some(resolved),
                error: None,
                hint: None,
            },
            Err(err) => ExecutableCheck {
                ok: false,
                input,
                resolved: None,
                error: Some(format!("{err:#}")),
                hint: None,
            },
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (temp, workspace_id);
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        match resolve_host_executable_path(exe, workdir, &path_var) {
            Ok(resolved) => ExecutableCheck {
                ok: true,
                input,
                resolved: Some(resolved),
                error: None,
                hint: None,
            },
            Err(err) => ExecutableCheck {
                ok: false,
                input,
                resolved: None,
                error: Some(format!("{err:#}")),
                hint: None,
            },
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn translate_in_mounts(virtual_path: &Path, mounts: &[(PathBuf, PathBuf)]) -> PathBuf {
    for (mp, target) in mounts {
        if let Ok(rest) = virtual_path.strip_prefix(mp) {
            return if rest.as_os_str().is_empty() {
                target.clone()
            } else {
                target.join(rest)
            };
        }
    }
    virtual_path.to_path_buf()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_mount_point(virtual_path: &Path, mounts: &[(PathBuf, PathBuf)]) -> bool {
    mounts.iter().any(|(mp, _)| mp == virtual_path)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn resolve_path_in_mounts(path: &Path, mounts: &[(PathBuf, PathBuf)]) -> std::io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    if path.as_os_str().as_bytes().ends_with(b"/") {
        return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    let mut queue: VecDeque<OsString> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::CurDir => Some(OsString::from(".")),
            Component::RootDir | Component::Prefix(_) => None,
        })
        .collect();
    let mut resolved = PathBuf::from("/");
    let mut symlinks_followed = 0usize;
    while let Some(part) = queue.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            resolved.pop();
            continue;
        }
        let next_virtual = resolved.join(&part);
        let physical = translate_in_mounts(&next_virtual, mounts);
        let meta = std::fs::symlink_metadata(&physical)?;
        if is_mount_point(&next_virtual, mounts) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            resolved = next_virtual;
        } else if meta.file_type().is_symlink() {
            symlinks_followed += 1;
            if symlinks_followed > 40 {
                return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
            }
            let target = std::fs::read_link(&physical)?;
            if target.as_os_str().as_bytes().ends_with(b"/") && queue.is_empty() {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            if target.is_absolute() {
                resolved = PathBuf::from("/");
            }
            let target_parts: Vec<OsString> = target
                .components()
                .filter_map(|c| match c {
                    Component::Normal(name) => Some(name.to_os_string()),
                    Component::ParentDir => Some(OsString::from("..")),
                    Component::CurDir => Some(OsString::from(".")),
                    Component::RootDir | Component::Prefix(_) => None,
                })
                .collect();
            for part in target_parts.into_iter().rev() {
                queue.push_front(part);
            }
        } else {
            if !queue.is_empty() && !meta.is_dir() {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
            }
            resolved = next_virtual;
        }
    }
    let final_physical = translate_in_mounts(&resolved, mounts);
    final_physical.canonicalize()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn resolve_executable_in_mounts_with_invocation(
    name: &std::ffi::OsStr,
    workdir: &Path,
    mounts: &[(PathBuf, PathBuf)],
    path_var: Option<&std::ffi::OsStr>,
) -> Result<(PathBuf, PathBuf)> {
    if name.is_empty() {
        bail!("executable not found");
    }
    let abs_workdir = workdir
        .canonicalize()
        .unwrap_or_else(|_| workdir.to_path_buf());
    if name.as_bytes().contains(&b'/') {
        let candidate = abs_workdir.join(Path::new(name));
        let resolved = match resolve_path_in_mounts(&candidate, mounts) {
            Ok(resolved) => resolved,
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(err).context("resolve executable");
            }
            Err(_) => bail!("executable not found"),
        };
        ensure!(executable_file(&resolved), "executable not found");
        return Ok((candidate, resolved));
    }
    let search_path = path_var.unwrap_or_else(|| std::ffi::OsStr::new("/bin:/usr/bin"));
    for entry in std::env::split_paths(search_path) {
        let candidate = abs_workdir.join(entry).join(name);
        if let Ok(resolved) = resolve_path_in_mounts(&candidate, mounts)
            && executable_file(&resolved)
        {
            return Ok((candidate, resolved));
        }
    }
    bail!("executable not found in PATH")
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn resolve_executable_in_mounts(
    name: &std::ffi::OsStr,
    workdir: &Path,
    mounts: &[(PathBuf, PathBuf)],
    path_var: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    resolve_executable_in_mounts_with_invocation(name, workdir, mounts, path_var)
        .map(|(_, resolved)| resolved)
}

#[cfg(target_os = "linux")]
fn linux_temp_mounts(temp: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let tmp_real = Path::new("/tmp")
        .canonicalize()
        .context("resolve host /tmp")?;
    let mut mounts = vec![(tmp_real.clone(), temp.join("tmp"))];
    match crate::linux::var_tmp_placement(Path::new("/var/tmp"), Path::new("/tmp"))? {
        crate::linux::VarTmp::Absent | crate::linux::VarTmp::SameAsTmp => {}
        crate::linux::VarTmp::Outside(target) => mounts.push((target, temp.join("var/tmp"))),
        crate::linux::VarTmp::InsideTmp(rest) => {
            mounts.push((tmp_real.join(rest), temp.join("var/tmp")));
        }
    }
    mounts.sort_by_key(|a| std::cmp::Reverse(a.0.as_os_str().len()));
    Ok(mounts)
}

#[cfg(target_os = "linux")]
fn resolve_linux_executable_path_with_path(
    name: &std::ffi::OsStr,
    workdir: &Path,
    temp: &Path,
    path_var: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    let mounts = linux_temp_mounts(temp)?;
    resolve_executable_in_mounts(name, workdir, &mounts, path_var)
}

#[cfg(target_os = "linux")]
fn resolve_linux_shell_invocation_with_path(
    name: &std::ffi::OsStr,
    workdir: &Path,
    temp: &Path,
    path_var: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    let mounts = linux_temp_mounts(temp)?;
    resolve_executable_in_mounts_with_invocation(name, workdir, &mounts, path_var)
        .map(|(invocation, _)| invocation)
}

fn resolve_host_executable_with_invocation(
    name: &std::ffi::OsStr,
    workdir: &Path,
    path_var: &std::ffi::OsStr,
) -> Result<(PathBuf, PathBuf)> {
    let path = Path::new(name);
    let candidate = if path.components().count() > 1 || path.is_absolute() {
        let joined = workdir.join(path);
        ensure!(executable_file(&joined), "executable not found");
        joined
    } else {
        let mut found = None;
        for entry in std::env::split_paths(path_var) {
            let candidate = workdir.join(entry).join(name);
            if executable_file(&candidate) {
                found = Some(candidate);
                break;
            }
        }
        found.context("executable not found in PATH")?
    };
    let canonical = candidate.canonicalize()?;
    Ok((candidate, canonical))
}

fn resolve_host_executable_path(
    name: &std::ffi::OsStr,
    workdir: &Path,
    path_var: &std::ffi::OsStr,
) -> Result<PathBuf> {
    resolve_host_executable_with_invocation(name, workdir, path_var).map(|(_, canonical)| canonical)
}

/// Escape a string as a single POSIX shell word using single quotes.
fn posix_single_quote(s: &str) -> Result<String> {
    ensure!(
        !s.contains(['\0', '\r', '\n']),
        "wrapper argument must not contain NUL or newline characters"
    );
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Generate a single-path executable POSIX wrapper script that invokes
/// `world wrap` with a pre-validated shell (e.g. for `CLAUDE_CODE_SHELL_PREFIX`).
pub fn write_wrapper(
    state: &Path,
    id: &str,
    shell: &Path,
    flag: &str,
    timeout: &str,
    output: &Path,
    force: bool,
) -> Result<WrapperSpec> {
    let world_exe = std::env::current_exe()?
        .canonicalize()
        .context("resolve current world executable")?;
    write_wrapper_with_exe(state, id, &world_exe, shell, flag, timeout, output, force)
}

#[allow(clippy::too_many_arguments)]
fn write_wrapper_with_exe(
    state: &Path,
    id: &str,
    world_exe: &Path,
    shell: &Path,
    flag: &str,
    timeout: &str,
    output: &Path,
    force: bool,
) -> Result<WrapperSpec> {
    supported()?;
    ensure!(!flag.is_empty(), "--flag must not be empty");
    ensure!(!timeout.is_empty(), "--timeout must not be empty");
    ensure!(
        !id.starts_with('-'),
        "workspace ID starting with '-' is not supported in generated wrapper scripts"
    );

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = output
        .file_name()
        .context("wrapper output path must include a file name")?;
    let parent_canon = parent.canonicalize().with_context(|| {
        format!(
            "wrapper parent directory {} does not exist",
            parent.display()
        )
    })?;
    ensure!(
        parent_canon.is_dir(),
        "wrapper parent {} is not a directory",
        parent_canon.display()
    );
    let dest = parent_canon.join(file_name);

    match dest.symlink_metadata() {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_dir() {
                bail!(
                    "refusing to overwrite symlink or directory at {}",
                    dest.display()
                );
            }
            if !force {
                bail!(
                    "wrapper already exists at {}; pass --force to overwrite",
                    dest.display()
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("stat {}", dest.display())),
    }

    let world = get(state, id)?;
    let (world, temp) = owned_temp_root(state, &world)?;
    let dir = exec_workdir(&world)?;
    #[cfg(target_os = "macos")]
    let resolved_shell = resolve_shell_for_wrapper(shell, &dir, &temp)?;
    #[cfg(target_os = "linux")]
    let resolved_shell = {
        let path_var = std::env::var_os("PATH");
        resolve_linux_shell_invocation_with_path(
            shell.as_os_str(),
            &dir,
            &temp,
            path_var.as_deref(),
        )?
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let resolved_shell = {
        let _ = temp;
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        resolve_host_executable_with_invocation(shell.as_os_str(), &dir, &path_var)?.0
    };

    let state_abs = state
        .canonicalize()
        .context("canonicalize workspace state directory")?;
    let world_exe_str = world_exe
        .to_str()
        .context("world executable path must be valid UTF-8")?;
    let state_str = state_abs
        .to_str()
        .context("state directory path must be valid UTF-8")?;
    let shell_str = resolved_shell
        .to_str()
        .context("shell path must be valid UTF-8")?;

    let script = format!(
        "#!/bin/sh\n\
         # Generated by world workspace wrapper for native workspace {id}\n\
         if [ \"$#\" -ne 1 ]; then\n\
           printf 'world wrapper expects exactly 1 command argument, got %s\\n' \"$#\" >&2\n\
           exit 125\n\
         fi\n\
         exec {world_q} wrap --state-dir={state_q} --shell={shell_q} --flag={flag_q} --timeout={timeout_q} {id_q} -- \"$1\"\n",
        id = world.id,
        world_q = posix_single_quote(world_exe_str)?,
        state_q = posix_single_quote(state_str)?,
        shell_q = posix_single_quote(shell_str)?,
        flag_q = posix_single_quote(flag)?,
        timeout_q = posix_single_quote(timeout)?,
        id_q = posix_single_quote(&world.id)?,
    );

    let mut tmp = tempfile::NamedTempFile::new_in(&parent_canon)?;
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    tmp.write_all(script.as_bytes())?;
    tmp.as_file().sync_all()?;
    if force {
        tmp.persist(&dest)
            .map_err(|e| e.error)
            .with_context(|| format!("write wrapper {}", dest.display()))?;
    } else {
        tmp.persist_noclobber(&dest)
            .map_err(|e| e.error)
            .with_context(|| format!("write wrapper {}", dest.display()))?;
    }
    File::open(&parent_canon)?.sync_all()?;

    let wrapper_str = dest
        .to_str()
        .context("wrapper path must be valid UTF-8")?
        .to_string();
    let mut env = BTreeMap::new();
    env.insert("CLAUDE_CODE_SHELL_PREFIX".into(), wrapper_str);

    Ok(WrapperSpec {
        wrapper: dest,
        workspace: world.id,
        shell: resolved_shell,
        flag: flag.into(),
        timeout: timeout.into(),
        env,
    })
}

/// Host temp directories every process shares, as canonical paths; `world
/// exec` replaces them with the workspace's own (macOS: redirected by the
/// shim; Linux: bind-mounted in the workspace mount namespace).
#[cfg(target_os = "macos")]
const SHARED_TEMP: [&str; 2] = ["/private/tmp", "/private/var/tmp"];
#[cfg(not(target_os = "macos"))]
const SHARED_TEMP: [&str; 2] = ["/tmp", "/var/tmp"];

fn in_shared_temp(p: &Path) -> bool {
    in_temp_dirs(p, &SHARED_TEMP.map(Path::new))
}

/// Below one of `dirs`, or below where it really is: on Linux /var/tmp may
/// be a symlink to another volume, whose directory the workspace's own
/// /var/tmp is mounted over, and callers compare canonical paths.
fn in_temp_dirs(p: &Path, dirs: &[&Path]) -> bool {
    dirs.iter()
        .any(|dir| p.starts_with(dir) || dir.canonicalize().is_ok_and(|real| p.starts_with(real)))
}

fn reject_shared_temp(path: &Path, what: &str) -> Result<()> {
    if in_shared_temp(path) {
        bail!(
            "{what} must not be under /tmp or /var/tmp: they are redirected inside the workspace"
        );
    }
    Ok(())
}

/// A workdir under a host temp dir would be hidden by the workspace's own.
fn check_workdir(dir: &Path) -> Result<()> {
    reject_shared_temp(dir, "workdir")
}

/// A recorded workdir `world exec` now refuses (legacy /tmp layout).
///
/// Old builds of `world workspace create` accepted a workdir under `/tmp` or
/// `/var/tmp` (on macOS before symlink resolution made that `/private/tmp`
/// or `/private/var/tmp`; on Linux before workspaces had their own /tmp).
/// After a reboot `/tmp` may also have been cleared, so the directory may no
/// longer even exist -- `canonicalize` then fails and the raw-prefix checks
/// below are what catch it.
fn stale_workdir(stored: &Path) -> bool {
    in_shared_temp(stored)
        || ["/tmp", "/var/tmp"].iter().any(|t| stored.starts_with(t))
        || stored.canonicalize().is_ok_and(|p| in_shared_temp(&p))
}

/// Canonical `HOME` of the process running `world`, rejecting one below a
/// host temp directory (where the workspace's own temp tree would end up
/// redirected right back into itself).
fn host_home() -> Result<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME is required")?)
        .canonicalize()
        .context("HOME")?;
    reject_shared_temp(&home, "HOME")?;
    Ok(home)
}

/// Where a workspace's temp tree lives under `home`. Pure and cheap: it
/// performs no I/O and is used both to compute a fresh root and to validate
/// one already recorded in the registry.
fn root_for(home: &Path, ip: Ipv4Addr) -> PathBuf {
    home.join(".world/tmp").join(ip.to_string())
}

/// Reject a temp root the silo-bind shim itself would refuse to use: too long
/// for `WORLD_TMP` (Unix socket names below it are limited to 104 bytes, and
/// `world_tmp_path::valid_root` caps it well under that), or otherwise not a
/// usable root (relative, containing `.`/`..`, or itself under a host temp
/// directory). Checked both when a root is first computed and whenever one
/// already recorded is read back, so a root that was valid when written but
/// would no longer pass (e.g. after this limit was tightened) is refused
/// rather than silently trusted.
///
/// Linux bind-mounts the root at /tmp instead of rewriting paths, so only
/// the shape rules apply there, not the shim's length cap.
fn check_root(root: &Path) -> Result<()> {
    let b = root.as_os_str().as_bytes();
    if cfg!(not(target_os = "macos")) {
        let normalized = root.is_absolute()
            && !root.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            });
        ensure!(
            normalized && !in_shared_temp(root),
            "workspace temp root {} is not usable: it must be absolute, normalized and outside host temp directories",
            root.display()
        );
        return Ok(());
    }
    if b.len() > world_tmp_path::MAX_ROOT_LEN {
        bail!(
            "workspace temp root {} is {} bytes; it must be at most {} bytes (use a shorter HOME)",
            root.display(),
            b.len(),
            world_tmp_path::MAX_ROOT_LEN
        );
    }
    ensure!(
        world_tmp_path::valid_root(b),
        "workspace temp root {} is not usable: it must be absolute, normalized and outside host temp directories",
        root.display()
    );
    Ok(())
}

/// `root_for`, validated before it is ever handed back to a caller (and, at
/// the call sites below, before it is persisted): a root that the shim would
/// reject must never be written into the registry in the first place.
fn new_root(home: &Path, ip: Ipv4Addr) -> Result<PathBuf> {
    let r = root_for(home, ip);
    check_root(&r)?;
    Ok(r)
}

/// Per-workspace replacement for /tmp and /var/tmp, shared by all executions
/// of the workspace. It must not be below a host temp directory, or its own
/// path would be redirected. Keyed by the loopback address, which is already
/// host-global, and kept short: Unix socket names are limited to 104 bytes.
///
/// The root itself is *not* derived from the calling process's `HOME`: it was
/// fixed once, in `world.temp_root`, when the workspace was created (or, for
/// a legacy entry, on first access afterward), so executions from a process
/// with a different `HOME` still land in the same tree instead of getting
/// their own. This only rebuilds/hardens it under the home that root implies.
pub fn temp_root(world: &World) -> Result<PathBuf> {
    let root = world
        .temp_root
        .as_deref()
        .context("workspace has no temp root")?;
    check_root(root)?;
    let ip_name = world.ip.to_string();
    let shape_ok = root.is_absolute()
        && !root.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
        && root.file_name() == Some(std::ffi::OsStr::new(&ip_name))
        && root.parent().and_then(Path::file_name) == Some(std::ffi::OsStr::new("tmp"))
        && root
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            == Some(std::ffi::OsStr::new(".world"));
    if !shape_ok {
        bail!(
            "workspace temp root has an unexpected shape: {}",
            root.display()
        );
    }
    let home = root
        .ancestors()
        .nth(3)
        .context("workspace temp root is too shallow")?;
    reject_shared_temp(home, "workspace temp root")?;
    let got = temp_root_in(home, world.ip).with_context(|| {
        format!(
            "workspace temp root {} is unavailable (fixed when the workspace was created)",
            root.display()
        )
    })?;
    ensure!(
        got == root,
        "workspace temp root resolved to an unexpected location"
    );
    Ok(got)
}

/// Open (creating if absent) a single path component below `parent`, never
/// following a symlink placed at that name: `mkdirat` accepts an existing
/// directory but fails otherwise, then the child is reopened with
/// `O_NOFOLLOW` so a symlink swapped in for it (before or after the mkdirat)
/// is rejected rather than traversed, and its owner is checked before any of
/// its permissions are trusted. `create_mode` only applies when the entry is
/// freshly created; an existing directory's mode is judged or fixed by the
/// caller afterward.
fn step(parent: &OwnedFd, name: &str, create_mode: u32, label: &str) -> Result<OwnedFd> {
    let cname = CString::new(name).context("path contains NUL")?;
    // SAFETY: `parent` is a valid, open directory descriptor and `cname` is
    // NUL-terminated; `mkdirat` writes no memory through either pointer.
    let created = unsafe {
        libc::mkdirat(
            parent.as_raw_fd(),
            cname.as_ptr(),
            create_mode as libc::mode_t,
        )
    };
    if created != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err).with_context(|| format!("create {label}"));
        }
    }
    // SAFETY: same preconditions as above; O_NOFOLLOW makes the kernel
    // reject a symlink at this name instead of resolving it.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            bail!("{label} must be a real directory, not a symlink");
        }
        return Err(err).with_context(|| format!("open {label}"));
    }
    // SAFETY: `fd` was just returned by `openat` above and is owned here.
    let child = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `child` is a valid, open descriptor and `st` is a valid
    // out-pointer sized for `libc::stat`.
    if unsafe { libc::fstat(child.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("stat {label}"));
    }
    // SAFETY: getuid takes no arguments and always succeeds.
    if st.st_uid != unsafe { libc::getuid() } {
        bail!("{label} is not owned by this user");
    }
    Ok(child)
}

/// Reject a directory writable by group or other, without altering it.
fn require_private(fd: &OwnedFd, label: &str) -> Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid, open descriptor and `st` is a valid out-pointer.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("stat {label}"));
    }
    if st.st_mode & 0o022 != 0 {
        bail!("{label} must not be writable by group or other");
    }
    Ok(())
}

/// Force a directory this function owns end to end to the given mode.
fn chmod_dir(fd: &OwnedFd, mode: u32, label: &str) -> Result<()> {
    // SAFETY: `fd` is a valid, open directory descriptor.
    if unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("chmod {label}"));
    }
    Ok(())
}

/// Build (or reuse) `home/.world/tmp/<ip>` and its `tmp`/`var`/`var/tmp`
/// children by descriptor, so a symlink swapped in at any level -- before
/// this runs or between our own checks -- is rejected rather than followed.
/// `create_dir_all` plus path-based `set_permissions` do not have this
/// property: both accept and follow a pre-existing symlink. `.world` and
/// `.world/tmp` are shared by every workspace, so their permissions are only
/// checked, never fixed; everything below the per-workspace `<ip>` directory
/// is owned end to end by this function and is hardened to the exact mode it
/// needs on every call.
fn temp_root_in(home: &Path, ip: Ipv4Addr) -> Result<PathBuf> {
    let home_cstr = CString::new(home.as_os_str().as_bytes()).context("HOME contains NUL")?;
    // SAFETY: `home_cstr` is NUL-terminated; the returned fd is owned below.
    let home_fd = unsafe {
        libc::open(
            home_cstr.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if home_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open HOME");
    }
    // SAFETY: `home_fd` was just returned by `open` above.
    let home_fd = unsafe { OwnedFd::from_raw_fd(home_fd) };

    let world_fd = step(&home_fd, ".world", 0o700, "temp root .world")?;
    require_private(&world_fd, "temp root .world")?;
    let tmp_root_fd = step(&world_fd, "tmp", 0o700, "temp root .world/tmp")?;
    require_private(&tmp_root_fd, "temp root .world/tmp")?;

    let ip_name = ip.to_string();
    let ip_fd = step(&tmp_root_fd, &ip_name, 0o700, "workspace temp root")?;
    chmod_dir(&ip_fd, 0o700, "workspace temp root")?;
    let tmp_fd = step(&ip_fd, "tmp", 0o700, "workspace temp root/tmp")?;
    chmod_dir(&tmp_fd, 0o1777, "workspace temp root/tmp")?;
    let var_fd = step(&ip_fd, "var", 0o700, "workspace temp root/var")?;
    chmod_dir(&var_fd, 0o700, "workspace temp root/var")?;
    let var_tmp_fd = step(&var_fd, "tmp", 0o700, "workspace temp root/var/tmp")?;
    chmod_dir(&var_tmp_fd, 0o1777, "workspace temp root/var/tmp")?;

    // silo-bind's `..`-escape handling asks the kernel where a physical
    // prefix resolves and compares that against WORLD_TMP textually, so the
    // root must already be exactly canonical: nothing above rewrites it.
    let root = home.join(".world/tmp").join(&ip_name);
    let canonical = root.canonicalize().context("temp root")?;
    if canonical != root {
        bail!("workspace temp root resolved to an unexpected location");
    }
    Ok(root)
}

#[cfg(all(test, unix))]
mod temp_root_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn ip() -> Ipv4Addr {
        Ipv4Addr::new(127, 77, 0, 1)
    }

    // tempdir() on macOS lands under /var/folders, itself a host temp
    // directory in disguise via /private; canonicalizing first gives
    // temp_root_in a HOME it would actually accept.
    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        (dir, home)
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn hardens_a_fresh_tree_and_is_idempotent() {
        let (_dir, home) = home();
        let root = temp_root_in(&home, ip()).unwrap();
        assert_eq!(root, home.join(".world/tmp").join(ip().to_string()));
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("tmp")), 0o1777);
        assert_eq!(mode(&root.join("var")), 0o700);
        assert_eq!(mode(&root.join("var/tmp")), 0o1777);
        assert_eq!(temp_root_in(&home, ip()).unwrap(), root);
    }

    #[test]
    fn rejects_a_symlinked_tmp_without_touching_its_target() {
        let (_dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let ip_dir = home.join(".world/tmp").join(ip().to_string());
        std::fs::create_dir_all(&ip_dir).unwrap();
        symlink(outside.path(), ip_dir.join("tmp")).unwrap();
        let err = temp_root_in(&home, ip()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(mode(outside.path()), 0o755);
    }

    #[test]
    fn rejects_a_symlinked_var() {
        let (_dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        let ip_dir = home.join(".world/tmp").join(ip().to_string());
        std::fs::create_dir_all(&ip_dir).unwrap();
        symlink(outside.path(), ip_dir.join("var")).unwrap();
        let err = temp_root_in(&home, ip()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn rejects_a_symlinked_var_tmp() {
        let (_dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        let ip_dir = home.join(".world/tmp").join(ip().to_string());
        std::fs::create_dir_all(ip_dir.join("var")).unwrap();
        symlink(outside.path(), ip_dir.join("var").join("tmp")).unwrap();
        let err = temp_root_in(&home, ip()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn rejects_a_symlinked_dot_world() {
        let (_dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), home.join(".world")).unwrap();
        let err = temp_root_in(&home, ip()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn rejects_a_regular_file_in_place_of_tmp() {
        let (_dir, home) = home();
        let ip_dir = home.join(".world/tmp").join(ip().to_string());
        std::fs::create_dir_all(&ip_dir).unwrap();
        std::fs::File::create(ip_dir.join("tmp")).unwrap();
        let err = temp_root_in(&home, ip()).unwrap_err();
        assert!(err.to_string().contains("real directory"), "{err}");
    }

    #[test]
    fn rejects_a_group_writable_dot_world_without_fixing_it() {
        let (_dir, home) = home();
        let world_dir = home.join(".world");
        std::fs::create_dir_all(&world_dir).unwrap();
        std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = temp_root_in(&home, ip()).unwrap_err();
        assert!(err.to_string().contains("group or other"), "{err}");
        assert_eq!(mode(&world_dir), 0o770);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod registry_tests {
    use super::*;

    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        (dir, home)
    }

    fn fixed(home: PathBuf) -> impl FnOnce() -> Result<PathBuf> {
        move || Ok(home)
    }

    /// A `home` callback that fails the test if it is ever invoked: used
    /// where the registry already has a recorded temp root, which must be
    /// returned without recomputing it.
    fn unreachable_home() -> Result<PathBuf> {
        panic!("a registry with a recorded temp root must never call home()");
    }

    #[test]
    fn create_in_stores_the_root_for_the_creating_home() {
        let state = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (_h, home) = home();
        let world = create_in(state.path(), "A", work.path(), fixed(home.clone())).unwrap();
        assert_eq!(world.temp_root, Some(root_for(&home, world.ip)));
    }

    #[test]
    fn create_in_keeps_the_stored_root_across_different_homes() {
        let state = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (_h1, home1) = home();
        let (_h2, _home2) = home();
        let first = create_in(state.path(), "A", work.path(), fixed(home1.clone())).unwrap();
        // A second create for the same id+workdir must never recompute the
        // root from `home`, so a `home` that panics if called still passes.
        let second = create_in(state.path(), "A", work.path(), unreachable_home).unwrap();
        assert_eq!(second.temp_root, first.temp_root);
        assert_eq!(first.temp_root, Some(root_for(&home1, first.ip)));
    }

    fn seed(state: &Path, world: &World) {
        let mut worlds = BTreeMap::new();
        worlds.insert(world.id.clone(), world.clone());
        save(state, &worlds).unwrap();
    }

    /// A workdir recorded under `/private/tmp` (the canonical form of a
    /// legacy `/tmp/world-a`-style quickstart entry) can never be executed
    /// against on macOS; `create_in` must let it be re-pointed rather than
    /// bailing "workspace already belongs to another workdir" forever. The
    /// old directory need not even exist.
    #[test]
    fn create_in_repoints_a_stale_private_tmp_workdir() {
        let state = tempfile::tempdir().unwrap();
        let (_h, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 9);
        let root = root_for(&home, ip);
        seed(
            state.path(),
            &World {
                id: "A".into(),
                ip,
                workdir: PathBuf::from("/private/tmp/wt-3f9c2a10-71e4-4b8a-9c2d-2f6a1b8e9c40"),
                temp_root: Some(root.clone()),
            },
        );
        let work = tempfile::tempdir().unwrap();
        // The stored root must never be recomputed for a re-point.
        let world = create_in(state.path(), "A", work.path(), unreachable_home).unwrap();
        assert_eq!(world.ip, ip);
        assert_eq!(world.temp_root, Some(root));
        let expected_workdir = work.path().canonicalize().unwrap();
        assert_eq!(world.workdir, expected_workdir);
        assert_eq!(
            registry(state.path()).unwrap()["A"].workdir,
            expected_workdir
        );
    }

    /// Same, but recorded with the raw (pre-symlink-resolution) `/tmp` form
    /// some legacy entries still have on disk.
    #[test]
    fn create_in_repoints_a_stale_raw_tmp_workdir() {
        let state = tempfile::tempdir().unwrap();
        let (_h, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 9);
        let root = root_for(&home, ip);
        seed(
            state.path(),
            &World {
                id: "A".into(),
                ip,
                workdir: PathBuf::from("/tmp/wt-9b7e5d2c-4a11-4f0d-8e3b-1c5a7f6d9e02"),
                temp_root: Some(root.clone()),
            },
        );
        let work = tempfile::tempdir().unwrap();
        let world = create_in(state.path(), "A", work.path(), unreachable_home).unwrap();
        assert_eq!(world.ip, ip);
        assert_eq!(world.temp_root, Some(root));
        let expected_workdir = work.path().canonicalize().unwrap();
        assert_eq!(world.workdir, expected_workdir);
        assert_eq!(
            registry(state.path()).unwrap()["A"].workdir,
            expected_workdir
        );
    }

    /// A non-stale workdir mismatch (both real, ordinary directories) is
    /// still rejected: only a workdir `world exec` can no longer use may be
    /// re-pointed.
    #[test]
    fn create_in_still_rejects_swapping_a_real_workdir() {
        let state = tempfile::tempdir().unwrap();
        let (_h, home) = home();
        let work1 = tempfile::tempdir().unwrap();
        let work2 = tempfile::tempdir().unwrap();
        create_in(state.path(), "A", work1.path(), fixed(home)).unwrap();
        let err = create_in(state.path(), "A", work2.path(), unreachable_home).unwrap_err();
        assert!(
            err.to_string().contains("belongs to another workdir"),
            "{err}"
        );
    }

    #[test]
    fn exec_workdir_rejects_a_stale_entry_with_a_repoint_hint() {
        let ip = Ipv4Addr::new(127, 77, 0, 9);
        let world = World {
            id: "stuck".into(),
            ip,
            workdir: PathBuf::from("/private/tmp/wt-does-not-exist"),
            temp_root: Some(PathBuf::from("/Users/nobody/.world/tmp").join(ip.to_string())),
        };
        let err = exec_workdir(&world).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("re-point it with"), "{msg}");
        assert!(msg.contains("stuck"), "{msg}");
    }

    /// A `HOME` so deep that `root_for` produces a temp root longer than
    /// `world_tmp_path::MAX_ROOT_LEN`, without needing any of it to exist:
    /// `root_for` does no I/O.
    fn long_home(home: &Path) -> PathBuf {
        home.join("a".repeat(200))
            .join("b".repeat(200))
            .join("c".repeat(200))
    }

    #[test]
    fn create_in_rejects_an_overlong_temp_root() {
        let state = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let (_h, home) = home();
        let err = create_in(state.path(), "A", work.path(), fixed(long_home(&home))).unwrap_err();
        assert!(err.to_string().contains("at most 512"), "{err}");
        assert!(!registry(state.path()).unwrap().contains_key("A"));
    }

    #[test]
    fn get_in_fills_and_persists_a_legacy_entry_once() {
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(state.path()).unwrap();
        let legacy = serde_json::json!({
            "A": {"id": "A", "ip": "127.77.0.9", "workdir": "/tmp/nonexistent"},
        });
        std::fs::write(
            state.path().join("registry.json"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let (_h1, home1) = home();
        let filled = get_in(state.path(), "A", fixed(home1.clone())).unwrap();
        let expected = root_for(&home1, filled.ip);
        assert_eq!(filled.temp_root, Some(expected.clone()));
        let raw = std::fs::read_to_string(state.path().join("registry.json")).unwrap();
        assert!(raw.contains(expected.to_str().unwrap()), "{raw}");

        // Already filled: a `home` that panics if called still passes.
        let again = get_in(state.path(), "A", unreachable_home).unwrap();
        assert_eq!(again.temp_root, Some(expected));
    }

    #[test]
    fn get_in_rejects_an_overlong_temp_root_and_does_not_persist_it() {
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(state.path()).unwrap();
        let legacy = serde_json::json!({
            "A": {"id": "A", "ip": "127.77.0.9", "workdir": "/tmp/nonexistent"},
        });
        std::fs::write(
            state.path().join("registry.json"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let (_h, home) = home();
        let err = get_in(state.path(), "A", fixed(long_home(&home))).unwrap_err();
        assert!(err.to_string().contains("at most 512"), "{err}");
        let raw = std::fs::read_to_string(state.path().join("registry.json")).unwrap();
        assert!(!raw.contains("temp_root"), "{raw}");
    }

    #[test]
    fn temp_root_builds_the_tree_for_a_stored_root() {
        let (_h, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let world = World {
            id: "A".into(),
            ip,
            workdir: home.clone(),
            temp_root: Some(root_for(&home, ip)),
        };
        let root = temp_root(&world).unwrap();
        assert_eq!(root, root_for(&home, ip));
        assert!(root.join("tmp").is_dir());
        assert!(root.join("var/tmp").is_dir());
    }

    #[test]
    fn temp_root_rejects_a_mismatched_ip_name() {
        let (_h, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let world = World {
            id: "A".into(),
            ip,
            workdir: home.clone(),
            temp_root: Some(home.join(".world/tmp").join("127.77.0.6")),
        };
        let err = temp_root(&world).unwrap_err();
        assert!(err.to_string().contains("unexpected shape"), "{err}");
    }

    #[test]
    fn temp_root_rejects_a_root_missing_the_dot_world_tmp_structure() {
        let (_h, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let mut world = World {
            id: "A".into(),
            ip,
            workdir: home.clone(),
            temp_root: Some(home.join("elsewhere").join(ip.to_string())),
        };
        assert!(
            temp_root(&world)
                .unwrap_err()
                .to_string()
                .contains("unexpected shape")
        );
        world.temp_root = Some(home.join("other/tmp").join(ip.to_string()));
        assert!(
            temp_root(&world)
                .unwrap_err()
                .to_string()
                .contains("unexpected shape")
        );
    }

    #[test]
    fn temp_root_rejects_a_relative_root() {
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let world = World {
            id: "A".into(),
            ip,
            workdir: PathBuf::from("."),
            temp_root: Some(PathBuf::from(".world/tmp").join(ip.to_string())),
        };
        // `check_root` now runs before the shape check and rejects a
        // relative root itself (`valid_root` requires an absolute path), so
        // this never reaches the "unexpected shape" message.
        let err = temp_root(&world).unwrap_err();
        assert!(err.to_string().contains("not usable"), "{err}");
    }

    #[test]
    fn temp_root_rejects_a_root_containing_dotdot() {
        let (_h, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let world = World {
            id: "A".into(),
            ip,
            workdir: home.clone(),
            temp_root: Some(home.join(".world/tmp/../tmp").join(ip.to_string())),
        };
        // As above: `check_root`'s `valid_root` rejects a `..` component
        // before the shape check ever sees it.
        let err = temp_root(&world).unwrap_err();
        assert!(err.to_string().contains("not usable"), "{err}");
    }

    #[test]
    fn temp_root_rejects_a_root_under_a_host_temp_directory() {
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let world = World {
            id: "A".into(),
            ip,
            workdir: PathBuf::from("/private/tmp/x"),
            temp_root: Some(PathBuf::from("/private/tmp/x/.world/tmp").join(ip.to_string())),
        };
        // As above: `check_root`'s `valid_root` already refuses a root under
        // a host temp directory, before `reject_shared_temp` would.
        let err = temp_root(&world).unwrap_err();
        assert!(err.to_string().contains("not usable"), "{err}");
    }

    #[test]
    fn temp_root_rejects_an_overlong_root() {
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let root = PathBuf::from(format!("/Users/{}/.world/tmp/{ip}", "a".repeat(520)));
        let world = World {
            id: "A".into(),
            ip,
            workdir: PathBuf::from("/some/workdir"),
            temp_root: Some(root),
        };
        let err = temp_root(&world).unwrap_err();
        assert!(err.to_string().contains("512"), "{err}");
    }

    #[test]
    fn temp_root_reports_a_deleted_home_as_unavailable() {
        let (dir, home) = home();
        let ip = Ipv4Addr::new(127, 77, 0, 5);
        let world = World {
            id: "A".into(),
            ip,
            workdir: home.clone(),
            temp_root: Some(root_for(&home, ip)),
        };
        drop(dir);
        let err = temp_root(&world).unwrap_err();
        assert!(err.to_string().contains("unavailable"), "{err}");
    }

    #[test]
    fn unknown_field_is_still_rejected() {
        let json = serde_json::json!({
            "id": "A",
            "ip": "127.77.0.1",
            "workdir": "/some/dir",
            "bogus": true,
        });
        let err = serde_json::from_value::<World>(json).unwrap_err();
        assert!(err.to_string().contains("bogus"), "{err}");
    }
}

pub fn alias_ready(ip: Ipv4Addr) -> bool {
    // macOS only binds assigned aliases. Linux treats all of 127/8 as local.
    TcpListener::bind(SocketAddrV4::new(ip, 0)).is_ok()
}

#[cfg(target_os = "linux")]
fn holder(state: &Path, id: &str) -> Result<crate::linux::Holder> {
    read_map(state, "holders.json")?
        .remove(id)
        .context("workspace namespace is not running; run world workspace setup")
}

/// macOS: add the workspace loopback alias (sudo). Linux: start the process
/// holding the workspace network namespace; no privilege is required.
pub fn setup(state: &Path, world: &World) -> Result<()> {
    supported()?;
    let _lifecycle = lifecycle_lock(state, &world.id)?;
    let (world, root) = owned_temp_root(state, world)?;
    let world = &world;
    #[cfg(target_os = "linux")]
    {
        let temp = crate::linux::PrivateTemp::new(&root)?;
        let egress = crate::linux::Egress::new(&root)?;
        if egress.is_none() && std::env::var_os("WORLD_PASTA").is_none() {
            eprintln!(
                "world: pasta not found (install the passt package); workspace {} has no outbound network",
                world.id
            );
        }
        let _lock = lock(state)?;
        let mut holders = read_map::<crate::linux::Holder>(state, "holders.json")?;
        if let Some(holder) = holders.get(&world.id) {
            // A transient verification error must not orphan a live holder.
            if holder.verify()?.is_some() {
                if holder.legacy() {
                    // Started before workspaces had a private /tmp.
                    eprintln!(
                        "world: restarting workspace {} to give it a private /tmp; processes already running keep the old namespace",
                        world.id
                    );
                } else if !holder.temp_is(&root) {
                    // Its temp root was deleted, or the workspace moved to
                    // a new one (see `owned_temp_root`).
                    eprintln!(
                        "world: restarting workspace {} because its temp directory changed; processes already running keep the old namespace",
                        world.id
                    );
                } else if holder.egress
                    && std::env::var_os("WORLD_PASTA").is_some_and(|v| v.is_empty())
                {
                    // Outbound network explicitly disabled.
                    eprintln!(
                        "world: restarting workspace {} without outbound network (WORLD_PASTA is empty); processes already running keep the old namespace",
                        world.id
                    );
                } else if egress.is_some() && (!holder.egress || !holder.pasta_running()?) {
                    // Started without pasta (not installed then, or before
                    // workspaces had network), or pasta has died.
                    eprintln!(
                        "world: restarting workspace {} to connect its outbound network; processes already running keep the old namespace",
                        world.id
                    );
                } else {
                    return Ok(());
                }
                crate::linux::stop_holder(holder)?;
            } else {
                crate::linux::reap_stale_holder(holder);
            }
        }
        let started = crate::linux::start_holder(&temp, egress.as_ref())?;
        if egress.is_some() && !started.holder.egress {
            eprintln!(
                "world: pasta could not connect workspace {} (no usable host network?); it has loopback only until setup runs again",
                world.id
            );
        }
        holders.insert(world.id.clone(), started.holder);
        if let Err(err) = persist(state, "holders.json", &holders) {
            // An unrecorded holder could never be torn down or reused.
            let pid = started.holder.pid;
            if let Err(kill) = started.kill() {
                return Err(err.context(format!("could not stop unrecorded holder {pid}: {kill}")));
            }
            return Err(err);
        }
        started
            .commit()
            .context("workspace namespace holder exited before its record was committed")?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, root);
        if alias_ready(world.ip) {
            return Ok(());
        }
        let status = std::process::Command::new("/usr/bin/sudo")
            .args([
                "/sbin/ifconfig",
                "lo0",
                "alias",
                &world.ip.to_string(),
                "netmask",
                "255.0.0.0",
            ])
            .status()?;
        if !status.success() || !alias_ready(world.ip) {
            bail!("loopback setup failed; workspace is not ready");
        }
        Ok(())
    }
}

/// macOS: remove the workspace loopback alias (idempotent when already absent).
/// Linux: stop the namespace holder. Processes still running in the World
/// keep its namespace, but later executions can no longer join it.
pub fn teardown(state: &Path, world: &World) -> Result<()> {
    supported()?;
    let _lifecycle = lifecycle_lock(state, &world.id)?;
    #[cfg(target_os = "linux")]
    {
        let _lock = lock(state)?;
        let mut holders = read_map::<crate::linux::Holder>(state, "holders.json")?;
        if let Some(holder) = holders.remove(&world.id) {
            // Forget the record only once the holder is stopped or gone;
            // a transient verification error keeps it for a retry.
            if holder.verify()?.is_some() {
                crate::linux::stop_holder(&holder)?;
            } else {
                crate::linux::reap_stale_holder(&holder);
            }
            persist(state, "holders.json", &holders)?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let ip = {
            let _lock = lock(state)?;
            let worlds = registry(state)?;
            let stored = worlds
                .get(&world.id)
                .context("unknown workspace; run world workspace create first")?;
            valid(stored, &world.id)?;
            ensure!(
                stored.ip == world.ip,
                "workspace {} address changed from {} to {}",
                world.id,
                world.ip,
                stored.ip
            );
            stored.ip
        };
        if !alias_ready(ip) {
            return Ok(());
        }
        let status = std::process::Command::new("/usr/bin/sudo")
            .args(["/sbin/ifconfig", "lo0", "-alias", &ip.to_string()])
            .status()?;
        if !status.success() || alias_ready(ip) {
            bail!("loopback teardown failed; alias {} is still configured", ip);
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (state, world);
        unreachable!("supported() checked above")
    }
}

/// Remove a stopped native workspace registration and its owned private temp
/// directory. Never modifies or removes `world.workdir`. The workspace's
/// address is recorded in `retired-ips.json` and under
/// `<home>/.world/tmp/retired/<ip>` so future workspaces in this registry or
/// other registries sharing `HOME` will not reuse it.
pub fn delete(state: &Path, id: &str, discard_runtime_data: bool) -> Result<()> {
    supported()?;
    let _lifecycle = try_lifecycle_lock(state, id)?;
    delete_locked(state, id, discard_runtime_data)
}

fn delete_locked(state: &Path, id: &str, discard_runtime_data: bool) -> Result<()> {
    let _lock = lock(state)?;
    let mut worlds = registry(state)?;
    let world = worlds
        .get(id)
        .cloned()
        .context("unknown workspace; run world workspace create first")?;
    valid(&world, id)?;

    #[cfg(target_os = "macos")]
    {
        if alias_ready(world.ip) {
            bail!(
                "workspace {} loopback alias {} is still configured; run world workspace teardown {} first",
                world.id,
                world.ip,
                world.id
            );
        }
    }

    #[cfg(target_os = "linux")]
    let mut stale_holders: Option<BTreeMap<String, crate::linux::Holder>> = {
        let mut holders = read_map::<crate::linux::Holder>(state, "holders.json")?;
        if let Some(holder) = holders.get(&world.id) {
            if holder.verify()?.is_some() {
                bail!(
                    "workspace {} namespace is still running; run world workspace teardown {} first",
                    world.id,
                    world.id
                );
            }
            crate::linux::reap_stale_holder(holder);
            holders.remove(&world.id);
            Some(holders)
        } else {
            None
        }
    };

    let owner = root_owner(state, &world.id)?;
    let mut owned_root = if let Some(root) = world.temp_root.as_deref() {
        open_owned_temp_root(root, world.ip, &owner)?
    } else {
        None
    };

    if let Some((_, ref ip_fd, ref root_path)) = owned_root
        && temp_root_has_data(ip_fd)?
        && !discard_runtime_data
    {
        bail!(
            "workspace {} private temp directory {} is not empty; pass --discard-runtime-data to remove it",
            world.id,
            root_path.display()
        );
    }

    // Retire the IP before deleting the temp root so an interrupted delete
    // cannot free the address for another workspace to claim.
    let mut retired = retired_ips(state)?;
    if retired.insert(world.ip) {
        persist(state, "retired-ips.json", &retired)?;
    }

    if let Some((tmp_root_fd, ip_fd, _)) = owned_root.take() {
        retire_ip_under_tmp_root(&tmp_root_fd, world.ip)?;
        remove_owned_temp_root(tmp_root_fd, ip_fd, world.ip)?;
    } else if let Some(ref root) = world.temp_root {
        let home = temp_root_home(root, world.ip)?;
        retire_ip_in_home(home, world.ip)?;
    }

    worlds.remove(id);
    save(state, &worlds)?;

    #[cfg(target_os = "linux")]
    if let Some(holders) = stale_holders.take() {
        persist(state, "holders.json", &holders)?;
    }

    Ok(())
}

/// Open an existing directory component below `parent` without creating it or
/// following symlinks, verifying it is owned by the calling user. Returns
/// `Ok(None)` when the entry does not exist.
fn open_existing_dir(parent: &OwnedFd, name: &str, label: &str) -> Result<Option<OwnedFd>> {
    let cname = CString::new(name).context("path contains NUL")?;
    // SAFETY: `parent` is a valid directory fd and `cname` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            bail!("{label} must be a real directory, not a symlink");
        }
        return Err(err).with_context(|| format!("open {label}"));
    }
    // SAFETY: `fd` was just returned by `openat`.
    let child = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `child` is a valid fd and `st` is sized for `libc::stat`.
    if unsafe { libc::fstat(child.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("stat {label}"));
    }
    // SAFETY: getuid takes no arguments.
    if st.st_uid != unsafe { libc::getuid() } {
        bail!("{label} is not owned by this user");
    }
    Ok(Some(child))
}

fn temp_root_home(root: &Path, ip: Ipv4Addr) -> Result<&Path> {
    check_root(root)?;
    let ip_name = ip.to_string();
    let shape_ok = root.is_absolute()
        && !root.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
        && root.file_name() == Some(std::ffi::OsStr::new(&ip_name))
        && root.parent().and_then(Path::file_name) == Some(std::ffi::OsStr::new("tmp"))
        && root
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            == Some(std::ffi::OsStr::new(".world"));
    ensure!(
        shape_ok,
        "workspace temp root has an unexpected shape: {}",
        root.display()
    );
    let home = root
        .ancestors()
        .nth(3)
        .context("workspace temp root is too shallow")?;
    reject_shared_temp(home, "workspace temp root")?;
    Ok(home)
}

fn open_home_dir(home: &Path, context: &str) -> Result<Option<OwnedFd>> {
    let home_cstr = CString::new(home.as_os_str().as_bytes()).context("HOME contains NUL")?;
    // SAFETY: `home_cstr` is NUL-terminated.
    let home_fd = unsafe {
        libc::open(
            home_cstr.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if home_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(err).with_context(|| context.to_owned());
    }
    // SAFETY: `home_fd` was returned by `open`.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(home_fd) }))
}

fn open_existing_tmp_root(home: &Path, context: &str) -> Result<Option<OwnedFd>> {
    let Some(home_fd) = open_home_dir(home, context)? else {
        return Ok(None);
    };
    let Some(world_fd) = open_existing_dir(&home_fd, ".world", "temp root .world")? else {
        return Ok(None);
    };
    require_private(&world_fd, "temp root .world")?;
    let Some(tmp_root_fd) = open_existing_dir(&world_fd, "tmp", "temp root .world/tmp")? else {
        return Ok(None);
    };
    require_private(&tmp_root_fd, "temp root .world/tmp")?;
    Ok(Some(tmp_root_fd))
}

fn retire_ip_under_tmp_root(tmp_root_fd: &OwnedFd, ip: Ipv4Addr) -> Result<()> {
    let retired_fd = step(
        tmp_root_fd,
        "retired",
        0o700,
        "temp root .world/tmp/retired",
    )?;
    require_private(&retired_fd, "temp root .world/tmp/retired")?;
    let ip_cstr = CString::new(ip.to_string()).unwrap();
    // SAFETY: `retired_fd` is a valid directory fd and `ip_cstr` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            retired_fd.as_raw_fd(),
            ip_cstr.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("create retired IP marker");
    }
    // SAFETY: `fd` was returned by `openat`.
    let file = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is a valid open fd.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("stat retired IP marker");
    }
    // SAFETY: getuid takes no arguments.
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_uid != unsafe { libc::getuid() } {
        bail!("retired IP marker must be a regular file owned by this user");
    }
    // SAFETY: `file` is a valid open file fd.
    if unsafe { libc::fsync(file.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("sync retired IP marker");
    }
    // SAFETY: `retired_fd` is a valid open directory fd.
    if unsafe { libc::fsync(retired_fd.as_raw_fd()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("sync retired IP directory");
    }
    Ok(())
}

fn retire_ip_in_home(home: &Path, ip: Ipv4Addr) -> Result<()> {
    let Some(tmp_root_fd) = open_existing_tmp_root(home, "open HOME for retired IP marker")? else {
        return Ok(());
    };
    retire_ip_under_tmp_root(&tmp_root_fd, ip)
}

fn is_ip_retired_in_home(home: &Path, ip: Ipv4Addr) -> Result<bool> {
    let Some(tmp_root_fd) = open_existing_tmp_root(home, "open HOME for retired IP check")? else {
        return Ok(false);
    };
    let Some(retired_fd) =
        open_existing_dir(&tmp_root_fd, "retired", "temp root .world/tmp/retired")?
    else {
        return Ok(false);
    };
    require_private(&retired_fd, "temp root .world/tmp/retired")?;
    let ip_cstr = CString::new(ip.to_string()).unwrap();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `retired_fd` is a valid directory fd and `ip_cstr` is NUL-terminated.
    if unsafe {
        libc::fstatat(
            retired_fd.as_raw_fd(),
            ip_cstr.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOENT) {
        return Ok(false);
    }
    Err(err).context("stat retired IP marker")
}

/// Open `root` (`<home>/.world/tmp/<ip>`) without creating directories or
/// following symlinks, returning `Ok(Some((tmp_root_fd, ip_fd, root)))` only
/// when `root` exists and its `ROOT_OWNER` marker matches `owner`. Returns
/// `Ok(None)` if `root` is absent or belongs to another workspace.
fn open_owned_temp_root(
    root: &Path,
    ip: Ipv4Addr,
    owner: &[u8],
) -> Result<Option<(OwnedFd, OwnedFd, PathBuf)>> {
    let home = temp_root_home(root, ip)?;
    let Some(tmp_root_fd) = open_existing_tmp_root(home, "open HOME for temp root cleanup")? else {
        return Ok(None);
    };
    let ip_name = ip.to_string();
    let Some(ip_fd) = open_existing_dir(&tmp_root_fd, &ip_name, "workspace temp root")? else {
        return Ok(None);
    };

    let marker_name = CString::new(ROOT_OWNER).unwrap();
    // SAFETY: `ip_fd` is a valid directory fd and `marker_name` is NUL-terminated.
    let marker_fd = unsafe {
        libc::openat(
            ip_fd.as_raw_fd(),
            marker_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if marker_fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
        ) {
            return Ok(None);
        }
        return Err(err).context("read workspace temp root owner marker");
    }
    // SAFETY: `marker_fd` was returned by `openat`.
    let marker_file = unsafe { File::from_raw_fd(marker_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `marker_file` is a valid fd.
    if unsafe { libc::fstat(marker_file.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("stat workspace temp root owner");
    }
    // SAFETY: getuid takes no arguments.
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_uid != unsafe { libc::getuid() } {
        return Ok(None);
    }
    use std::io::Read;
    let mut contents = Vec::new();
    marker_file
        .take(512)
        .read_to_end(&mut contents)
        .context("read workspace temp root owner")?;
    if contents != owner {
        return Ok(None);
    }
    Ok(Some((tmp_root_fd, ip_fd, root.to_path_buf())))
}

/// List entry names (excluding `.` and `..`) in an open directory descriptor.
fn read_dir_entries(dir_fd: &OwnedFd) -> Result<Vec<CString>> {
    // SAFETY: F_DUPFD_CLOEXEC duplicates `dir_fd` for `fdopendir`, which takes
    // ownership of the duplicate and closes it in `closedir`.
    let dup = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error()).context("dup directory fd");
    }
    // SAFETY: `dup` is a valid open directory fd owned exclusively here.
    let dirp = unsafe { libc::fdopendir(dup) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so `dup` is still owned here.
        unsafe { libc::close(dup) };
        return Err(err).context("fdopendir");
    }
    // `dup` shares the open file description offset with `dir_fd`, so rewind
    // in case a prior scan already walked the directory.
    // SAFETY: `dirp` is a valid non-null DIR* stream.
    unsafe { libc::rewinddir(dirp) };
    let mut names = Vec::new();
    let result = (|| -> Result<()> {
        loop {
            // Clear errno before each readdir to distinguish EOF from error.
            #[cfg(target_os = "macos")]
            unsafe {
                *libc::__error() = 0;
            }
            #[cfg(target_os = "linux")]
            unsafe {
                *libc::__errno_location() = 0;
            }
            // SAFETY: `dirp` is a valid DIR* stream.
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err).context("readdir");
                }
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated string inside the dirent.
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
            let bytes = name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.push(name.to_owned());
        }
        Ok(())
    })();
    // SAFETY: `dirp` is valid and closed exactly once.
    unsafe { libc::closedir(dirp) };
    result?;
    Ok(names)
}

/// Whether an owned temp root contains any runtime files beyond its empty
/// `owner`, `tmp/`, and `var/tmp/` skeleton.
fn temp_root_has_data(ip_fd: &OwnedFd) -> Result<bool> {
    for name in read_dir_entries(ip_fd)? {
        match name.as_bytes() {
            b"owner" => {}
            b"tmp" => {
                let Some(tmp_fd) = open_existing_dir_relaxed(ip_fd, &name)? else {
                    return Ok(true);
                };
                if !read_dir_entries(&tmp_fd)?.is_empty() {
                    return Ok(true);
                }
            }
            b"var" => {
                let Some(var_fd) = open_existing_dir_relaxed(ip_fd, &name)? else {
                    return Ok(true);
                };
                for var_entry in read_dir_entries(&var_fd)? {
                    if var_entry.as_bytes() != b"tmp" {
                        return Ok(true);
                    }
                    let Some(var_tmp_fd) = open_existing_dir_relaxed(&var_fd, &var_entry)? else {
                        return Ok(true);
                    };
                    if !read_dir_entries(&var_tmp_fd)?.is_empty() {
                        return Ok(true);
                    }
                }
            }
            _ => return Ok(true),
        }
    }
    Ok(false)
}

/// Open a child directory inside an already-owned temp root without following
/// symlinks. Returns `Ok(None)` if the entry is missing, not a directory (e.g.
/// a symlink or file placed by a workload), or unreadable (`EACCES`, treated
/// conservatively as containing runtime data).
fn open_existing_dir_relaxed(parent: &OwnedFd, name: &CString) -> Result<Option<OwnedFd>> {
    match open_dir_readonly(parent, name) {
        Ok(fd) => Ok(Some(fd)),
        Err(err) if is_non_dir_or_missing(&err) || err.raw_os_error() == Some(libc::EACCES) => {
            Ok(None)
        }
        Err(err) => Err(err).context("open temp root subdirectory"),
    }
}

fn open_dir_readonly(parent: &OwnedFd, name: &CString) -> std::io::Result<OwnedFd> {
    // SAFETY: `parent` is a valid directory fd and `name` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was returned by `openat`.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn is_non_dir_or_missing(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOENT) | Some(libc::ELOOP) | Some(libc::ENOTDIR)
    )
}

/// Open a child directory inside an already-owned temp root for recursive
/// cleanup without following symlinks. If the directory lacks owner-read
/// permission (`EACCES`), safely repair `0o700` only on real directories owned
/// by the calling user.
fn open_dir_for_cleanup(parent: &OwnedFd, name: &CString) -> Result<Option<OwnedFd>> {
    match open_dir_readonly(parent, name) {
        Ok(fd) => return Ok(Some(fd)),
        Err(err) if is_non_dir_or_missing(&err) => return Ok(None),
        Err(err) if err.raw_os_error() == Some(libc::EACCES) => {}
        Err(err) => return Err(err).context("open temp root subdirectory"),
    }

    #[cfg(target_os = "macos")]
    {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent` is a valid directory fd and `name` is NUL-terminated.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(err).context("stat temp root subdirectory");
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Ok(None);
        }
        // SAFETY: getuid takes no arguments.
        let uid = unsafe { libc::getuid() };
        if st.st_uid != uid {
            bail!("workspace temp subdirectory is not owned by this user");
        }
        let repaired = (st.st_mode & 0o7777) | 0o700;
        // SAFETY: `parent` is a valid directory fd, `name` is NUL-terminated,
        // and `AT_SYMLINK_NOFOLLOW` prevents modifying any symlink target.
        if unsafe {
            libc::fchmodat(
                parent.as_raw_fd(),
                name.as_ptr(),
                repaired,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(err).context("chmod temp root subdirectory");
        }
        let child = match open_dir_readonly(parent, name) {
            Ok(fd) => fd,
            Err(err) if is_non_dir_or_missing(&err) => return Ok(None),
            Err(err) => return Err(err).context("open temp root subdirectory"),
        };
        let mut opened_st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `child` is a valid open directory fd.
        if unsafe { libc::fstat(child.as_raw_fd(), &mut opened_st) } != 0 {
            return Err(std::io::Error::last_os_error()).context("stat temp root subdirectory");
        }
        if opened_st.st_uid != uid {
            bail!("workspace temp subdirectory is not owned by this user");
        }
        Ok(Some(child))
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `parent` is a valid directory fd and `name` is NUL-terminated.
        let path_fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if path_fd < 0 {
            let err = std::io::Error::last_os_error();
            if is_non_dir_or_missing(&err) {
                return Ok(None);
            }
            return Err(err).context("open temp root subdirectory");
        }
        // SAFETY: `path_fd` was returned by `openat`.
        let path_fd = unsafe { OwnedFd::from_raw_fd(path_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path_fd` is a valid O_PATH fd.
        if unsafe { libc::fstat(path_fd.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).context("stat temp root subdirectory");
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Ok(None);
        }
        // SAFETY: getuid takes no arguments.
        if st.st_uid != unsafe { libc::getuid() } {
            bail!("workspace temp subdirectory is not owned by this user");
        }
        let proc_fd_path = CString::new(format!("/proc/self/fd/{}", path_fd.as_raw_fd()))
            .context("format proc fd path")?;
        let repaired = (st.st_mode & 0o7777) | 0o700;
        // SAFETY: `proc_fd_path` refers directly to the pinned `path_fd` inode.
        if unsafe { libc::chmod(proc_fd_path.as_ptr(), repaired) } != 0 {
            return Err(std::io::Error::last_os_error()).context("chmod temp root subdirectory");
        }
        // SAFETY: `proc_fd_path` is NUL-terminated and pinned to the same directory inode.
        let fd = unsafe {
            libc::open(
                proc_fd_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("open temp root subdirectory");
        }
        // SAFETY: `fd` was returned by `open`.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(std::io::Error::from_raw_os_error(libc::EACCES)).context("open temp root subdirectory")
    }
}

/// Remove an owned temp root via directory descriptors without following
/// symlinks, unlinking `ROOT_OWNER` last so an interrupted deletion can be
/// retried safely.
fn remove_owned_temp_root(tmp_root_fd: OwnedFd, ip_fd: OwnedFd, ip: Ipv4Addr) -> Result<()> {
    ensure_dir_writable(&ip_fd)?;
    remove_children_at(&ip_fd, Some(ROOT_OWNER.as_bytes()), 0)?;
    let owner_cstr = CString::new(ROOT_OWNER).unwrap();
    // SAFETY: `ip_fd` is a valid directory fd and `owner_cstr` is NUL-terminated.
    if unsafe { libc::unlinkat(ip_fd.as_raw_fd(), owner_cstr.as_ptr(), 0) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(err).context("unlink temp root owner marker");
        }
    }
    drop(ip_fd);
    let ip_cstr = CString::new(ip.to_string()).unwrap();
    // SAFETY: `tmp_root_fd` is a valid directory fd and `ip_cstr` is NUL-terminated.
    if unsafe {
        libc::unlinkat(
            tmp_root_fd.as_raw_fd(),
            ip_cstr.as_ptr(),
            libc::AT_REMOVEDIR,
        )
    } != 0
    {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(err).context("remove workspace temp root directory");
        }
    }
    Ok(())
}

fn ensure_dir_writable(dir_fd: &OwnedFd) -> Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is a valid open directory fd.
    if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("stat temp directory");
    }
    let mode = st.st_mode & 0o7777;
    if mode & 0o700 != 0o700 {
        // SAFETY: `dir_fd` is a valid open directory fd inside our owned temp root.
        if unsafe { libc::fchmod(dir_fd.as_raw_fd(), mode | 0o700) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("chmod temp directory for removal");
        }
    }
    Ok(())
}

fn remove_children_at(dir_fd: &OwnedFd, skip_name: Option<&[u8]>, depth: usize) -> Result<()> {
    ensure!(
        depth <= 128,
        "workspace temp directory exceeds maximum cleanup depth"
    );
    for name in read_dir_entries(dir_fd)? {
        if skip_name.is_some_and(|skip| name.as_bytes() == skip) {
            continue;
        }
        // SAFETY: `dir_fd` is a valid directory fd and `name` is NUL-terminated.
        if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            continue;
        }
        if !matches!(err.raw_os_error(), Some(libc::EISDIR) | Some(libc::EPERM)) {
            return Err(err).context("unlink entry in workspace temp directory");
        }
        let Some(child_fd) = open_dir_for_cleanup(dir_fd, &name)? else {
            return Err(err).context("unlink entry in workspace temp directory");
        };
        ensure_dir_writable(&child_fd)?;
        remove_children_at(&child_fd, None, depth + 1)?;
        drop(child_fd);
        // SAFETY: `dir_fd` is a valid directory fd and `name` is NUL-terminated.
        if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            let rm_err = std::io::Error::last_os_error();
            if rm_err.raw_os_error() != Some(libc::ENOENT) {
                return Err(rm_err).context("remove subdirectory in workspace temp directory");
            }
        }
    }
    Ok(())
}

pub async fn exec(
    state: &Path,
    world: World,
    command: Vec<OsString>,
    duration: Duration,
    cancel: CancellationToken,
) -> Result<i32> {
    run::validate_command(&command, duration)?;
    run::check_sigchld()?;
    #[cfg(target_os = "linux")]
    {
        linux_exec(state, world, command, duration, cancel).await
    }
    #[cfg(target_os = "macos")]
    {
        macos_exec(state, world, command, duration, cancel).await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (state, world, cancel);
        bail!(
            "workspace localhost isolation requires macOS or Linux; refusing unisolated execution"
        );
    }
}

#[cfg(target_os = "linux")]
async fn linux_exec(
    state: &Path,
    world: World,
    command: Vec<OsString>,
    duration: Duration,
    cancel: CancellationToken,
) -> Result<i32> {
    use std::os::fd::AsRawFd;
    let deadline = Instant::now() + duration;
    let dir = exec_workdir(&world)?;
    // The checked descriptor itself, never whatever fd 0 is at spawn: a
    // host socket swapped in by another thread would cross into the World.
    let stdin = run::pin_stdin_with(false)?;
    let holder = holder(state, &world.id)?;
    if holder.legacy() {
        bail!(
            "workspace {} was set up before it had a private /tmp; run world workspace setup {} again",
            world.id,
            world.id
        );
    }
    let root = world
        .temp_root
        .as_ref()
        .context("workspace has no temp root")?;
    if !holder.temp_is(root) {
        bail!(
            "workspace {}'s temp directory changed since setup; run world workspace setup {} again",
            world.id,
            world.id
        );
    }
    let namespaces = holder.open().with_context(|| {
        format!(
            "workspace namespace is not running; run world workspace setup {}",
            world.id
        )
    })?;
    let (user, net) = (
        crate::linux::above_stdio(namespaces.user)?,
        crate::linux::above_stdio(namespaces.net)?,
    );
    let mnt = crate::linux::above_stdio(namespaces.mnt.context("workspace mount namespace")?)?;
    let (user_fd, mnt_fd, net_fd) = (user.as_raw_fd(), mnt.as_raw_fd(), net.as_raw_fd());
    let cwd = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    // The workspace's resolv.conf (see `linux::heal_resolv`).
    let resolv = if holder.egress {
        let path = root.join("resolv.conf");
        std::fs::metadata(&path).ok().map(|meta| {
            use std::os::unix::fs::MetadataExt;
            let path = std::ffi::CString::new(path.into_os_string().into_encoded_bytes());
            (path, (meta.dev(), meta.ino()))
        })
    } else {
        None
    };
    let resolv = match resolv {
        Some((path, own)) => Some((path?, own)),
        None => None,
    };
    // /tmp is the workspace's own; a TMPDIR elsewhere would be shared.
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(key, _)| key != "WORLD_ID" && key != "TMPDIR")
        .collect();
    env.push(("WORLD_ID".into(), world.id.clone().into()));
    env.push(("TMPDIR".into(), "/tmp".into()));
    let setup = move || -> std::io::Result<()> {
        // SAFETY: raw system calls on open descriptors (see linux::Spawn).
        unsafe {
            crate::linux::join_namespaces(user_fd, mnt_fd, net_fd)?;
            // Joining the mount namespace moved us to its root.
            if libc::chdir(cwd.as_ptr()) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some((path, own)) = &resolv {
                crate::linux::heal_resolv(path, *own);
            }
            crate::linux::close_extra_descriptors()?;
            crate::linux::enter_pid_namespace()?;
            // Root keeps capabilities in the workspace user namespace; it
            // must not unmount or replace mounts of the shared namespace.
            crate::linux::drop_capabilities()
        }
    };
    if cancel.is_cancelled() || Instant::now() >= deadline {
        return Ok(124);
    }
    let child = crate::linux::spawn(crate::linux::Spawn {
        program: command[0].clone(),
        args: command[1..].to_vec(),
        cwd: dir,
        env,
        stdin,
        setup: Box::new(setup),
    })?;
    // The PID namespace the workload runs in: its listeners are what this
    // exec forwards.
    let owner = std::fs::metadata(format!("/proc/{}/ns/pid_for_children", child.pid))
        .ok()
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.ino()
        });
    let workload = run::raw_workload(child);
    // The host reaches the workspace's listeners at its own address while
    // the workload runs (see `forward`); not being able to is no reason to
    // fail the workload.
    let forwarding = match crate::forward::NsConnector::start(user_fd, net_fd) {
        Ok(connector) => {
            let (state, id) = (state.to_path_buf(), world.id.clone());
            let current = move || {
                read_map::<crate::linux::Holder>(&state, "holders.json")
                    .ok()?
                    .get(&id)
                    .map(|holder| holder.net_ns())
            };
            Some(crate::forward::Forwarding::start(
                world.id.clone(),
                world.ip,
                connector,
                owner,
                Box::new(current),
            ))
        }
        Err(err) => {
            eprintln!(
                "world: workspace {}: ports are not forwarded to the host: {err:#}",
                world.id
            );
            None
        }
    };
    let result = run::wait(workload, deadline, cancel, &mut None, None).await;
    drop(forwarding);
    drop((user, mnt, net));
    result
}

/// The workdir to execute in, refusing one `world exec` cannot run against:
/// a live host temp directory it would hide behind the workspace's own, or a
/// legacy entry recorded under one before workspaces had a private /tmp.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn exec_workdir(world: &World) -> Result<PathBuf> {
    if stale_workdir(&world.workdir) {
        bail!(
            "workspace {}'s workdir {} is under /tmp or /var/tmp, which world exec replaces inside the workspace; re-point it with `world workspace create {} --workdir <dir outside /tmp>`",
            world.id,
            world.workdir.display(),
            world.id
        )
    }
    let dir = run::workdir(&world.workdir)?;
    check_workdir(&dir)?;
    Ok(dir)
}

#[cfg(target_os = "macos")]
async fn macos_exec(
    state: &Path,
    world: World,
    command: Vec<OsString>,
    duration: Duration,
    cancel: CancellationToken,
) -> Result<i32> {
    // May move the workspace to a new address if its root was taken over;
    // the alias check below then asks for setup again.
    let (world, temp) = owned_temp_root(state, &world)?;
    if !alias_ready(world.ip) {
        bail!(
            "workspace loopback alias is not configured; run world workspace setup {}",
            world.id
        );
    }
    let dir = exec_workdir(&world)?;
    let executable = resolve_executable(&command[0], &dir, &temp)?;
    let library = silo_library_path()?;
    let ack = tempfile::NamedTempFile::new()?;
    let mut cmd = Command::new(executable);
    // Validate/execute the canonical binary while preserving alias-sensitive argv[0].
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.as_std_mut().arg0(&command[0]);
    }
    cmd.args(&command[1..]).current_dir(&dir);
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("DYLD_")
            || name.starts_with("SILO_")
            || name.starts_with("WORLD_SILO_")
            || name == "WORLD_TMP"
        {
            cmd.env_remove(&key);
        }
    }
    cmd.env("DYLD_INSERT_LIBRARIES", library)
        .env("SILO_IP", world.ip.to_string())
        .env("SILO_CONNECT", "1")
        .env("WORLD_SILO_ACTIVE", "1")
        .env("WORLD_SILO_ACK", ack.path())
        .env("WORLD_TMP", &temp)
        .env("TMPDIR", temp.join("tmp/"))
        .env("WORLD_ID", world.id);
    #[cfg(unix)]
    // SAFETY: after fork only async-signal-safe fcntl calls are made. Mark all
    // additional descriptors CLOEXEC without running a SIP-protected shell.
    unsafe {
        cmd.pre_exec(|| {
            let limit = libc::sysconf(libc::_SC_OPEN_MAX);
            if limit < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in 3..limit as i32 {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    run::supervise(
        cmd,
        None,
        Instant::now() + duration,
        cancel,
        &mut None,
        Some(ack.path()),
    )
    .await
}

#[cfg(target_os = "macos")]
fn silo_library_path() -> Result<PathBuf> {
    std::env::current_exe()?
        .parent()
        .context("executable directory")?
        .join("libworld_silo_bind.dylib")
        .canonicalize()
        .context("build/install libworld_silo_bind.dylib beside world")
}

fn executable_file(path: &Path) -> bool {
    path.is_file()
        && std::ffi::CString::new(path.as_os_str().as_bytes())
            .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 })
}

/// Map a candidate executable path the same way its containing workspace's
/// temp directories are redirected at exec time, so an entry point below the
/// host's `/tmp` resolves to the workspace's private copy instead. `Ok(None)`
/// means the candidate does not exist and the caller should keep searching;
/// any other error (a malformed root, an overlong result) is not a "try the
/// next candidate" situation and is propagated instead.
#[cfg(target_os = "macos")]
fn map_candidate(temp: &Path, candidate: &Path) -> Result<Option<PathBuf>> {
    match world_tmp_path::map_under(temp, candidate) {
        Ok(mapped) => Ok(Some(mapped)),
        Err(e) if e.raw_os_error().is_some_and(world_tmp_path::skippable) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("resolve {}", candidate.display())),
    }
}

#[cfg(target_os = "macos")]
fn resolve_executable(name: &std::ffi::OsStr, workdir: &Path, temp: &Path) -> Result<PathBuf> {
    resolve_executable_with_path(
        name,
        workdir,
        temp,
        &std::env::var_os("PATH").unwrap_or_default(),
    )
}

#[cfg(target_os = "macos")]
fn resolve_executable_path_with_invocation(
    name: &std::ffi::OsStr,
    workdir: &Path,
    temp: &Path,
    path_var: &std::ffi::OsStr,
) -> Result<(PathBuf, PathBuf)> {
    let path = Path::new(name);
    if path.components().count() > 1 || path.is_absolute() {
        let invocation = workdir.join(path);
        let canonical = map_candidate(temp, &invocation)?
            .context("executable not found")?
            .canonicalize()?;
        return Ok((invocation, canonical));
    }
    for entry in std::env::split_paths(path_var) {
        let candidate = workdir.join(entry).join(name);
        let Some(mapped) = map_candidate(temp, &candidate)? else {
            continue;
        };
        if executable_file(&mapped) {
            return Ok((candidate, mapped.canonicalize()?));
        }
    }
    bail!("executable not found in PATH")
}

#[cfg(target_os = "macos")]
fn resolve_executable_path_with_path(
    name: &std::ffi::OsStr,
    workdir: &Path,
    temp: &Path,
    path_var: &std::ffi::OsStr,
) -> Result<PathBuf> {
    resolve_executable_path_with_invocation(name, workdir, temp, path_var)
        .map(|(_, canonical)| canonical)
}

#[cfg(target_os = "macos")]
fn resolve_shell_for_wrapper(shell: &Path, workdir: &Path, temp: &Path) -> Result<PathBuf> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let (invocation, canonical) =
        resolve_executable_path_with_invocation(shell.as_os_str(), workdir, temp, &path_var)?;
    validate_macos_executable(&canonical)?;
    Ok(invocation)
}

#[cfg(target_os = "macos")]
fn validate_macos_executable(path: &Path) -> Result<()> {
    if ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/System"]
        .iter()
        .any(|p| path.starts_with(p))
    {
        bail!(
            "SIP-protected executable unsupported: {}; use a non-SIP toolchain",
            path.display()
        );
    }
    use std::os::unix::fs::PermissionsExt;
    if path.metadata()?.permissions().mode() & 0o6000 != 0 {
        bail!("privileged executable unsupported: setuid/setgid can suppress localhost isolation");
    }
    let mut file = File::open(path)?;
    let mut header = [0u8; 32];
    use std::io::Read;
    let n = file.read(&mut header)?;
    // Scripts may hide a SIP-protected interpreter. Require an explicit
    // non-SIP interpreter, e.g. world exec W1 -- python3 script.py.
    if n < 28 || header.starts_with(b"#!") {
        bail!("use an explicit native, non-SIP interpreter for scripts");
    }
    let magic = u32::from_le_bytes(header[..4].try_into().unwrap());
    if ![0xfeedfacf, 0xfeedface, 0xbebafeca, 0xbfbafeca, 0xcafebabe].contains(&magic) {
        bail!("unsupported executable format");
    }
    check_macho_dyld_injectable(&mut file, path)?;
    Ok(())
}

/// `path_var` is taken as a parameter, rather than read from the
/// environment, so tests can exercise PATH search without mutating global
/// process state.
#[cfg(target_os = "macos")]
fn resolve_executable_with_path(
    name: &std::ffi::OsStr,
    workdir: &Path,
    temp: &Path,
    path_var: &std::ffi::OsStr,
) -> Result<PathBuf> {
    let path = resolve_executable_path_with_path(name, workdir, temp, path_var)?;
    validate_macos_executable(&path)?;
    Ok(path)
}

#[cfg(target_os = "macos")]
pub fn check_executable_injectable(path: &Path) -> Result<()> {
    let mut file = File::open(path)?;
    check_macho_dyld_injectable(&mut file, path)
}

#[cfg(target_os = "macos")]
fn check_macho_dyld_injectable(file: &mut File, path: &Path) -> Result<()> {
    use std::io::Seek;
    file.rewind()?;
    check_macho_reader(file, path)
}

#[cfg(target_os = "macos")]
fn check_macho_reader<R: std::io::Read + std::io::Seek>(reader: &mut R, path: &Path) -> Result<()> {
    use std::io::SeekFrom;

    const MH_MAGIC: u32 = 0xfeed_face;
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const FAT_MAGIC: u32 = 0xcafe_babe;
    const FAT_MAGIC_64: u32 = 0xcafe_babf;
    const CPU_TYPE_X86_64: u32 = 0x0100_0007;
    const CPU_TYPE_ARM64: u32 = 0x0100_000c;

    let mut magic_bytes = [0u8; 4];
    reader
        .read_exact(&mut magic_bytes)
        .context("read Mach-O header")?;
    let magic_le = u32::from_le_bytes(magic_bytes);
    let magic_be = u32::from_be_bytes(magic_bytes);

    let slice_offset = if matches!(magic_le, MH_MAGIC | MH_MAGIC_64) {
        0u64
    } else if matches!(magic_be, FAT_MAGIC | FAT_MAGIC_64) {
        let mut count_bytes = [0u8; 4];
        reader
            .read_exact(&mut count_bytes)
            .context("read Mach-O fat header")?;
        let nfat = u32::from_be_bytes(count_bytes) as usize;
        ensure!(nfat > 0 && nfat <= 64, "invalid Mach-O fat header");
        let is_fat64 = magic_be == FAT_MAGIC_64;
        let preferred = if cfg!(target_arch = "aarch64") {
            CPU_TYPE_ARM64
        } else {
            CPU_TYPE_X86_64
        };
        let mut selected = None;
        let mut fallback = None;
        for _ in 0..nfat {
            if is_fat64 {
                let mut entry = [0u8; 32];
                reader
                    .read_exact(&mut entry)
                    .context("read Mach-O fat64 entry")?;
                let cputype = u32::from_be_bytes(entry[0..4].try_into().unwrap());
                let offset = u64::from_be_bytes(entry[8..16].try_into().unwrap());
                if cputype == preferred {
                    selected = Some(offset);
                } else if cfg!(target_arch = "aarch64") && cputype == CPU_TYPE_X86_64 {
                    fallback = Some(offset);
                }
            } else {
                let mut entry = [0u8; 20];
                reader
                    .read_exact(&mut entry)
                    .context("read Mach-O fat entry")?;
                let cputype = u32::from_be_bytes(entry[0..4].try_into().unwrap());
                let offset = u32::from_be_bytes(entry[8..12].try_into().unwrap()) as u64;
                if cputype == preferred {
                    selected = Some(offset);
                } else if cfg!(target_arch = "aarch64") && cputype == CPU_TYPE_X86_64 {
                    fallback = Some(offset);
                }
            }
        }
        selected
            .or(fallback)
            .context("executable has no compatible Mach-O slice for this host")?
    } else {
        bail!("unsupported executable format");
    };

    reader
        .seek(SeekFrom::Start(slice_offset))
        .context("seek Mach-O slice")?;
    let mut header = [0u8; 32];
    reader
        .read_exact(&mut header[..28])
        .context("read Mach-O slice header")?;
    let slice_magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let is_64 = match slice_magic {
        MH_MAGIC_64 => {
            reader
                .read_exact(&mut header[28..32])
                .context("read Mach-O 64-bit header")?;
            true
        }
        MH_MAGIC => false,
        _ => bail!("unsupported Mach-O slice format"),
    };
    let ncmds = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
    const MAX_LOAD_COMMANDS: usize = 4096;
    const MAX_LOAD_COMMANDS_BYTES: usize = 16 * 1024 * 1024;
    ensure!(
        ncmds <= MAX_LOAD_COMMANDS && sizeofcmds <= MAX_LOAD_COMMANDS_BYTES,
        "Mach-O load commands exceed supported bounds"
    );
    let mut cmds = vec![0u8; sizeofcmds];
    reader
        .read_exact(&mut cmds)
        .context("read Mach-O load commands")?;

    const LC_SEGMENT: u32 = 0x01;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_CODE_SIGNATURE: u32 = 0x1d;

    let mut pos = 0usize;
    let mut code_sig: Option<(u64, u64)> = None;
    for _ in 0..ncmds {
        if pos + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes(cmds[pos..pos + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(cmds[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || pos + cmdsize > cmds.len() {
            break;
        }
        let slice = &cmds[pos..pos + cmdsize];
        if (cmd == LC_SEGMENT_64 && is_64 && slice.len() >= 72)
            || (cmd == LC_SEGMENT && !is_64 && slice.len() >= 56)
        {
            if mach_name_eq(&slice[8..24], b"__RESTRICT") {
                let (nsects_off, sect_start, sect_size): (usize, usize, usize) =
                    if cmd == LC_SEGMENT_64 {
                        (64, 72, 80)
                    } else {
                        (48, 56, 68)
                    };
                let nsects =
                    u32::from_le_bytes(slice[nsects_off..nsects_off + 4].try_into().unwrap())
                        as usize;
                for i in 0..nsects {
                    let off = sect_start.saturating_add(i.saturating_mul(sect_size));
                    if off + 16 > slice.len() {
                        break;
                    }
                    if mach_name_eq(&slice[off..off + 16], b"__restrict") {
                        bail!(
                            "restricted executable unsupported (__RESTRICT,__restrict blocks DYLD injection): {}; refusing unisolated execution",
                            path.display()
                        );
                    }
                }
            }
        } else if cmd == LC_CODE_SIGNATURE && slice.len() >= 16 {
            let dataoff = u32::from_le_bytes(slice[8..12].try_into().unwrap()) as u64;
            let datasize = u32::from_le_bytes(slice[12..16].try_into().unwrap()) as u64;
            code_sig = Some((slice_offset.saturating_add(dataoff), datasize));
        }
        pos += cmdsize;
    }

    let Some((sig_offset, sig_size)) = code_sig else {
        return Ok(());
    };
    if sig_size < 12 {
        return Ok(());
    }

    const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
    const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
    const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
    const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
    const CS_RESTRICT: u32 = 0x0000_0800;
    const CS_RUNTIME: u32 = 0x0001_0000;
    const MAX_ENTITLEMENTS_BYTES: usize = 1024 * 1024;

    reader
        .seek(SeekFrom::Start(sig_offset))
        .context("seek Mach-O code signature")?;
    let mut sb = [0u8; 12];
    if reader.read_exact(&mut sb).is_err() {
        return Ok(());
    }
    let sb_magic = u32::from_be_bytes(sb[0..4].try_into().unwrap());
    let sb_count = u32::from_be_bytes(sb[8..12].try_into().unwrap()) as usize;
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE || sb_count > 64 {
        return Ok(());
    }
    let mut index = vec![0u8; sb_count * 8];
    if reader.read_exact(&mut index).is_err() {
        return Ok(());
    }

    let mut has_restrict = false;
    let mut has_runtime = false;
    let mut allows_dyld_env = false;

    for chunk in index.as_chunks::<8>().0 {
        let blob_offset = u32::from_be_bytes(chunk[4..8].try_into().unwrap()) as u64;
        if blob_offset >= sig_size {
            continue;
        }
        if reader
            .seek(SeekFrom::Start(sig_offset.saturating_add(blob_offset)))
            .is_err()
        {
            continue;
        }
        let mut blob_hdr = [0u8; 8];
        if reader.read_exact(&mut blob_hdr).is_err() {
            continue;
        }
        let blob_magic = u32::from_be_bytes(blob_hdr[0..4].try_into().unwrap());
        let blob_len = u32::from_be_bytes(blob_hdr[4..8].try_into().unwrap()) as usize;
        if blob_magic == CSMAGIC_CODEDIRECTORY && blob_len >= 16 {
            let mut cd = [0u8; 8];
            if reader.read_exact(&mut cd).is_ok() {
                let flags = u32::from_be_bytes(cd[4..8].try_into().unwrap());
                if flags & CS_RESTRICT != 0 {
                    has_restrict = true;
                }
                if flags & CS_RUNTIME != 0 {
                    has_runtime = true;
                }
            }
        } else if blob_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS
            && (8..=MAX_ENTITLEMENTS_BYTES).contains(&blob_len)
        {
            let mut xml = vec![0u8; blob_len - 8];
            if reader.read_exact(&mut xml).is_ok()
                && plist_allows_dyld_env(&String::from_utf8_lossy(&xml))
            {
                allows_dyld_env = true;
            }
        } else if blob_magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
            && (8..=MAX_ENTITLEMENTS_BYTES).contains(&blob_len)
        {
            let mut der = vec![0u8; blob_len - 8];
            if reader.read_exact(&mut der).is_ok() && der_allows_dyld_env(&der) {
                allows_dyld_env = true;
            }
        }
    }

    if has_restrict {
        bail!(
            "restricted executable unsupported (CS_RESTRICT blocks DYLD injection): {}; refusing unisolated execution — use a non-restricted build or a Linux VM workspace (--os linux)",
            path.display()
        );
    }
    if has_runtime && !allows_dyld_env {
        bail!(
            "Hardened Runtime executable unsupported (missing com.apple.security.cs.allow-dyld-environment-variables): {}; refusing unisolated execution — use a compatible build, a command wrapper with a non-SIP shell, or a Linux VM workspace (--os linux)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn mach_name_eq(field: &[u8], expected: &[u8]) -> bool {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end] == expected
}

#[cfg(target_os = "macos")]
fn plist_allows_dyld_env(xml: &str) -> bool {
    // Strip XML comments so commented-out entitlements cannot match.
    let mut cleaned = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        cleaned.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        let Some(end) = after.find("-->") else {
            return false;
        };
        rest = &after[end + 3..];
    }
    cleaned.push_str(rest);

    const KEY_TAG: &str = "<key>com.apple.security.cs.allow-dyld-environment-variables</key>";
    let mut search = cleaned.as_str();
    while let Some(pos) = search.find(KEY_TAG) {
        let after = search[pos + KEY_TAG.len()..].trim_start();
        if let Some(after_true) = after.strip_prefix("<true")
            && after_true.trim_start().starts_with("/>")
        {
            return true;
        }
        search = &search[pos + KEY_TAG.len()..];
    }
    false
}

#[cfg(target_os = "macos")]
fn der_allows_dyld_env(der: &[u8]) -> bool {
    const KEY: &[u8] = b"com.apple.security.cs.allow-dyld-environment-variables";
    let mut needle = Vec::with_capacity(2 + KEY.len());
    needle.push(0x0c); // UTF8String tag
    needle.push(KEY.len() as u8);
    needle.extend_from_slice(KEY);
    let mut offset = 0usize;
    while let Some(pos) = der[offset..]
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
    {
        let after = offset + pos + needle.len();
        if after + 3 <= der.len()
            && der[after] == 0x01
            && der[after + 1] == 0x01
            && der[after + 2] != 0
        {
            return true;
        }
        offset = after;
    }
    false
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::*;

    /// A workdir outside the host temp dirs, which workspaces now refuse.
    fn workdir() -> tempfile::TempDir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-work");
        std::fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    /// `create` under a throwaway HOME, so the temp root never lands in the
    /// real one.
    fn create_at(state: &Path, id: &str, work: &Path, home: &Path) -> Result<World> {
        let home = home.canonicalize().unwrap();
        create_in(state, id, work, || Ok(home))
    }

    /// The library API must work from any executable, not only `world`:
    /// this test binary would not understand a re-exec with CLI arguments.
    #[cfg(target_os = "linux")]
    #[test]
    fn setup_works_from_an_embedding_executable() {
        let _serial = crate::linux::HOLDER_TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let world = create_at(state.path(), "embedded", work.path(), home.path()).unwrap();
        setup(state.path(), &world).unwrap();
        let holder = holder(state.path(), "embedded").unwrap();
        assert!(
            holder.verify().unwrap().is_some(),
            "holder did not survive setup"
        );
        teardown(state.path(), &world).unwrap();
        for _ in 0..50 {
            if holder.verify().unwrap().is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("holder still running after teardown");
    }

    /// A caller that is a child subreaper adopts the double-forked holder;
    /// teardown must reap it rather than leave a zombie behind.
    #[cfg(target_os = "linux")]
    #[test]
    fn teardown_reaps_holder_adopted_by_subreaper() {
        let _serial = crate::linux::HOLDER_TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: prctl with integer arguments on this test process.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let world = create_at(state.path(), "adopted", work.path(), home.path()).unwrap();
        setup(state.path(), &world).unwrap();
        let pid = holder(state.path(), "adopted").unwrap().pid;
        let parent = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(parent.contains(&format!("PPid:\t{}\n", std::process::id())));
        // With pasta, the holder's monitor is adopted too once it dies.
        let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"));
        let monitor = children.unwrap_or_default();
        teardown(state.path(), &world).unwrap();
        // SAFETY: as above.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) };
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "holder left as a zombie"
        );
        for child in monitor.split_whitespace() {
            assert!(
                !std::path::Path::new(&format!("/proc/{child}")).exists(),
                "pasta monitor {child} left as a zombie"
            );
        }
    }

    /// A holder killed externally stays a zombie of a subreaper caller;
    /// replacing its stale record must reap it.
    #[cfg(target_os = "linux")]
    #[test]
    fn setup_reaps_externally_killed_holder_of_subreaper() {
        let _serial = crate::linux::HOLDER_TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // SAFETY: prctl with integer arguments on this test process.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let world = create_at(state.path(), "killed", work.path(), home.path()).unwrap();
        setup(state.path(), &world).unwrap();
        let old = holder(state.path(), "killed").unwrap().pid;
        let children = std::fs::read_to_string(format!("/proc/{old}/task/{old}/children"));
        let monitor = children.unwrap_or_default();
        // SAFETY: kill with integer arguments.
        unsafe { libc::kill(old as libc::pid_t, libc::SIGKILL) };
        std::thread::sleep(Duration::from_millis(100));
        setup(state.path(), &world).unwrap();
        teardown(state.path(), &world).unwrap();
        // SAFETY: as above.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) };
        assert!(
            !std::path::Path::new(&format!("/proc/{old}")).exists(),
            "killed holder left as a zombie"
        );
        for child in monitor.split_whitespace() {
            assert!(
                !std::path::Path::new(&format!("/proc/{child}")).exists(),
                "killed holder's pasta monitor {child} left as a zombie"
            );
        }
    }

    #[test]
    fn allocation_serializes_world_identity() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let mut jobs = Vec::new();
        for _ in 0..8 {
            let s = state.path().to_path_buf();
            let (w, h) = (work.path().to_path_buf(), home.path().to_path_buf());
            jobs.push(std::thread::spawn(move || {
                create_at(&s, "A", &w, &h).unwrap().ip
            }));
        }
        let ips: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
        assert!(ips.iter().all(|ip| ip == &ips[0]));
        let other = create_at(state.path(), "B", work.path(), home.path()).unwrap();
        assert_ne!(other.ip, ips[0]);
        let another = workdir();
        assert!(create_at(state.path(), "A", another.path(), home.path()).is_err());
    }

    /// A workdir under `/tmp` recorded before Linux workspaces had a private
    /// /tmp can no longer be executed against, so `create` re-points it,
    /// keeping the address and filling in the temp root.
    #[cfg(target_os = "linux")]
    #[test]
    fn create_in_repoints_a_legacy_tmp_workdir() {
        let state = tempfile::tempdir().unwrap();
        let stored = tempfile::Builder::new()
            .prefix("wt-")
            .tempdir_in("/tmp")
            .unwrap();
        let stored_path = stored.path().canonicalize().unwrap();
        let mut worlds = std::collections::BTreeMap::new();
        worlds.insert(
            "A".to_string(),
            World {
                id: "A".into(),
                ip: Ipv4Addr::new(127, 77, 0, 9),
                workdir: stored_path,
                temp_root: None,
            },
        );
        save(state.path(), &worlds).unwrap();
        let (other, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        let world = create_in(state.path(), "A", other.path(), || Ok(home_path.clone())).unwrap();
        assert_eq!(world.workdir, other.path().canonicalize().unwrap());
        assert_eq!(world.ip, Ipv4Addr::new(127, 77, 0, 9));
        assert_eq!(world.temp_root, Some(root_for(&home_path, world.ip)));
        // Re-pointed: a different workdir is again someone else's.
        let third = workdir();
        let err = create_in(state.path(), "A", third.path(), || unreachable!()).unwrap_err();
        assert!(
            err.to_string().contains("belongs to another workdir"),
            "{err}"
        );
    }

    /// Linux hides /tmp and /var/tmp behind the workspace's own, so a
    /// workdir below them is refused; `/private/tmp` is not special there.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_rejects_a_workdir_under_tmp() {
        for dir in ["/tmp/w", "/var/tmp/w"] {
            let err = check_workdir(Path::new(dir)).unwrap_err();
            assert!(err.to_string().contains("must not be under /tmp"), "{err}");
        }
        check_workdir(Path::new("/private/tmp/w")).unwrap();
    }

    /// macOS redirects host temp dirs, so a workdir under either raw form
    /// still must be rejected.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_rejects_a_workdir_under_private_tmp() {
        let err = check_workdir(Path::new("/private/tmp/w")).unwrap_err();
        assert!(err.to_string().contains("must not be under /tmp"), "{err}");
    }

    /// The 512-byte cap exists for the macOS shim; Linux bind-mounts the
    /// root at /tmp, so a long HOME is fine.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_accepts_a_long_temp_root() {
        let home = Path::new("/").join("h".repeat(600));
        check_root(&root_for(&home, Ipv4Addr::new(127, 77, 0, 1))).unwrap();
        let err = check_root(Path::new("/tmp/h/.world/tmp/127.77.0.1")).unwrap_err();
        assert!(err.to_string().contains("not usable"), "{err}");
    }

    /// A path below the real directory of a symlinked temp dir counts as
    /// being in it: that directory is hidden inside the workspace.
    #[test]
    fn temp_dirs_include_their_symlink_targets() {
        let root = workdir();
        let root = root.path().canonicalize().unwrap();
        let (volume, link) = (root.join("volume"), root.join("var-tmp"));
        std::fs::create_dir(&volume).unwrap();
        std::os::unix::fs::symlink(&volume, &link).unwrap();
        assert!(in_temp_dirs(&volume.join("project"), &[&link]));
        assert!(in_temp_dirs(&link.join("project"), &[&link]));
        assert!(!in_temp_dirs(&root.join("elsewhere"), &[&link]));
    }

    /// Registries sharing a HOME (different --state-dir) must not hand out
    /// the same temp root: an address whose root exists is skipped.
    #[test]
    fn registries_sharing_a_home_get_distinct_temp_roots() {
        let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (work, home) = (workdir(), workdir());
        let a = create_at(first.path(), "A", work.path(), home.path()).unwrap();
        let b = create_at(second.path(), "A", work.path(), home.path()).unwrap();
        assert_ne!(a.temp_root, b.temp_root);
        assert!(a.temp_root.unwrap().is_dir());
    }

    /// Claims are exclusive: registries creating concurrently under one
    /// HOME still end up with distinct temp roots.
    #[test]
    fn concurrent_registries_claim_distinct_temp_roots() {
        let (work, home) = (workdir(), workdir());
        let states: Vec<_> = (0..8).map(|_| tempfile::tempdir().unwrap()).collect();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(states.len()));
        let jobs: Vec<_> = states
            .iter()
            .map(|state| {
                let (s, w, h) = (
                    state.path().to_owned(),
                    work.path().to_owned(),
                    home.path().to_owned(),
                );
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    create_at(&s, "A", &w, &h).unwrap().temp_root.unwrap()
                })
            })
            .collect();
        let roots: std::collections::HashSet<_> =
            jobs.into_iter().map(|job| job.join().unwrap()).collect();
        assert_eq!(roots.len(), states.len());
    }

    /// Legacy entries of two registries under one HOME share the address
    /// every registry starts at; filling in their temp roots must keep them
    /// apart, moving the second to a free address.
    #[test]
    fn legacy_entries_sharing_an_address_get_distinct_temp_roots() {
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        let states = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        for state in &states {
            let mut worlds = BTreeMap::new();
            let legacy = World {
                id: "A".into(),
                ip: Ipv4Addr::new(127, 77, 0, 1),
                workdir: work.path().canonicalize().unwrap(),
                temp_root: None,
            };
            worlds.insert("A".to_string(), legacy);
            save(state.path(), &worlds).unwrap();
        }
        let first = get_in(states[0].path(), "A", || Ok(home_path.clone())).unwrap();
        let second = get_in(states[1].path(), "A", || Ok(home_path.clone())).unwrap();
        assert_eq!(first.ip, Ipv4Addr::new(127, 77, 0, 1));
        assert_ne!(second.ip, first.ip);
        assert_ne!(second.temp_root, first.temp_root);
        // Recorded: a later lookup keeps the moved address.
        assert_eq!(
            get_in(states[1].path(), "A", || unreachable!()).unwrap().ip,
            second.ip
        );
    }

    /// A moved registry keeps its identity; a new registry created at the old
    /// path must not inherit the roots the moved one still uses.
    #[test]
    fn a_new_registry_at_a_moved_ones_path_gets_its_own_roots() {
        let (base, work, home) = (tempfile::tempdir().unwrap(), workdir(), workdir());
        let (old, moved) = (base.path().join("old"), base.path().join("moved"));
        let first = create_at(&old, "A", work.path(), home.path()).unwrap();
        std::fs::rename(&old, &moved).unwrap();
        let second = create_at(&old, "A", work.path(), home.path()).unwrap();
        assert_ne!(second.temp_root, first.temp_root);
        assert_eq!(get(&moved, "A").unwrap().temp_root, first.temp_root);
    }

    /// A recorded root that was deleted and then claimed by another
    /// registry under the same HOME is not reused: the workspace moves to a
    /// fresh address and root, recorded in its registry.
    #[test]
    fn owned_temp_root_moves_off_a_root_taken_by_another_registry() {
        let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (work, home) = (workdir(), workdir());
        let a = create_at(first.path(), "A", work.path(), home.path()).unwrap();
        let taken = a.temp_root.clone().unwrap();
        std::fs::remove_dir_all(&taken).unwrap();
        let b = create_at(second.path(), "B", work.path(), home.path()).unwrap();
        assert_eq!(b.temp_root.as_ref(), Some(&taken));
        let (moved, root) = owned_temp_root(first.path(), &a).unwrap();
        assert_ne!(moved.ip, a.ip);
        assert_ne!(root, taken);
        assert_eq!(moved.temp_root.as_ref(), Some(&root));
        assert_eq!(get(first.path(), "A").unwrap().ip, moved.ip);
        // The other registry's claim is untouched.
        let owner = std::fs::read(taken.join(ROOT_OWNER)).unwrap();
        assert_eq!(owner, root_owner(second.path(), "B").unwrap());
    }

    /// A recorded root without a marker (rebuilt, or from before markers)
    /// is claimed in place; a deleted one nobody took is rebuilt in place.
    #[test]
    fn owned_temp_root_keeps_an_unclaimed_root() {
        let (state, work, home) = (tempfile::tempdir().unwrap(), workdir(), workdir());
        let a = create_at(state.path(), "A", work.path(), home.path()).unwrap();
        let recorded = a.temp_root.clone().unwrap();
        std::fs::remove_file(recorded.join(ROOT_OWNER)).unwrap();
        let (kept, root) = owned_temp_root(state.path(), &a).unwrap();
        assert_eq!((kept.ip, &root), (a.ip, &recorded));
        let owner = std::fs::read(recorded.join(ROOT_OWNER)).unwrap();
        assert_eq!(owner, root_owner(state.path(), "A").unwrap());

        std::fs::remove_dir_all(&recorded).unwrap();
        let (kept, root) = owned_temp_root(state.path(), &a).unwrap();
        assert_eq!((kept.ip, &root), (a.ip, &recorded));
        assert!(root.join("tmp").is_dir() && root.join("var/tmp").is_dir());
    }

    /// A holder left on a deleted (or abandoned) temp root is replaced by
    /// setup rather than kept as already running.
    #[cfg(target_os = "linux")]
    #[test]
    fn setup_restarts_a_holder_whose_temp_root_changed() {
        let _serial = crate::linux::HOLDER_TESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (state, work, home) = (tempfile::tempdir().unwrap(), workdir(), workdir());
        let world = create_at(state.path(), "T", work.path(), home.path()).unwrap();
        setup(state.path(), &world).unwrap();
        let first = holder(state.path(), "T").unwrap();
        let root = world.temp_root.clone().unwrap();
        assert!(first.temp_is(&root));
        std::fs::remove_dir_all(&root).unwrap();
        setup(state.path(), &world).unwrap();
        let second = holder(state.path(), "T").unwrap();
        assert_ne!(second.pid, first.pid);
        assert!(second.temp_is(&root));
        // Only the private /var/tmp replaced: also a changed temp directory.
        std::fs::remove_dir_all(root.join("var/tmp")).unwrap();
        std::fs::create_dir(root.join("var/tmp")).unwrap();
        let var_mounted = Path::new("/var/tmp")
            .canonicalize()
            .is_ok_and(|p| !p.starts_with("/tmp"));
        assert_eq!(second.temp_is(&root), !var_mounted);
        teardown(state.path(), &world).unwrap();
    }

    /// A root that predates owner markers belongs to someone: skip it.
    #[test]
    fn allocation_skips_a_root_without_an_owner() {
        let (state, work, home) = (tempfile::tempdir().unwrap(), workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        std::fs::create_dir_all(root_for(&home_path, Ipv4Addr::new(127, 77, 0, 1))).unwrap();
        let world = create_at(state.path(), "A", work.path(), home.path()).unwrap();
        assert_eq!(world.ip, Ipv4Addr::new(127, 77, 0, 2));
    }

    /// End to end: a new workspace with a workdir under `/tmp` is refused
    /// before anything is recorded.
    #[cfg(target_os = "linux")]
    #[test]
    fn create_in_rejects_a_tmp_workdir_on_linux() {
        let state = tempfile::tempdir().unwrap();
        let work = tempfile::Builder::new()
            .prefix("wt-")
            .tempdir_in("/tmp")
            .unwrap();
        let err = create_in(state.path(), "A", work.path(), || unreachable!()).unwrap_err();
        assert!(err.to_string().contains("must not be under /tmp"), "{err}");
        assert!(registry(state.path()).unwrap().is_empty());
    }

    #[cfg(target_os = "macos")]
    fn unique_name() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        format!(
            "wrt-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[cfg(target_os = "macos")]
    // A copy of the running test binary: a real, native, non-SIP Mach-O
    // executable that resolve_executable's SIP/setuid/magic checks accept.
    fn place_copy(temp: &Path, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp.join("tmp").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("x");
        std::fs::copy(std::env::current_exe().unwrap(), &bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_executable_maps_an_absolute_entry_point_below_host_tmp() {
        let temp_dir = tempfile::tempdir().unwrap();
        let temp = temp_dir.path().canonicalize().unwrap();
        let workdir = tempfile::tempdir().unwrap();
        let name = unique_name();
        let bin = place_copy(&temp, &name);
        let requested = format!("/tmp/{name}/x");
        let resolved = resolve_executable_with_path(
            std::ffi::OsStr::new(&requested),
            workdir.path(),
            &temp,
            std::ffi::OsStr::new(""),
        )
        .unwrap();
        assert_eq!(resolved, bin.canonicalize().unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_executable_maps_a_path_search_entry_point_below_host_tmp() {
        let temp_dir = tempfile::tempdir().unwrap();
        let temp = temp_dir.path().canonicalize().unwrap();
        let workdir = tempfile::tempdir().unwrap();
        let name = unique_name();
        let bin = place_copy(&temp, &name);
        let path_var = format!("/tmp/{name}");
        let resolved = resolve_executable_with_path(
            std::ffi::OsStr::new("x"),
            workdir.path(),
            &temp,
            std::ffi::OsStr::new(&path_var),
        )
        .unwrap();
        assert_eq!(resolved, bin.canonicalize().unwrap());
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod vm_registry_tests {
    use super::*;

    #[test]
    fn native_updates_preserve_vm_and_old_readers_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let workdir = root.path().join("project");
        let home = root.path().join("home");
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let home = home.canonicalize().unwrap();
        let vm = crate::apple_vm::create(&state, "linux", 1, 256).unwrap();
        let native = create_in(&state, "native", &workdir, || Ok(home.clone())).unwrap();
        assert_eq!(get(&state, "native").unwrap().ip, native.ip);
        assert_eq!(
            crate::apple_vm::get(&state, "linux")
                .unwrap()
                .unwrap()
                .owner,
            vm.owner
        );
        assert!(create_in(&state, "linux", &workdir, || Ok(home.clone())).is_err());
        assert!(crate::apple_vm::create(&state, "native", 1, 256).is_err());
        assert!(crate::apple_vm::create(&state, "linux", 2, 256).is_err());
        let data = std::fs::read(state.join("registry.json")).unwrap();
        assert!(serde_json::from_slice::<BTreeMap<String, World>>(&data).is_err());
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod native_lifecycle_tests {
    use super::*;

    fn workdir() -> tempfile::TempDir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-work");
        std::fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    #[test]
    fn delete_retires_ip_cleans_owned_temp_and_keeps_workdir() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        let marker = work.path().join("keep.txt");
        std::fs::write(&marker, b"project-data").unwrap();

        let world = create_in(state.path(), "A", work.path(), || Ok(home_path.clone())).unwrap();
        let root = world.temp_root.clone().unwrap();
        assert!(root.exists());

        // Non-empty temp directory requires --discard-runtime-data.
        std::fs::write(root.join("tmp/runtime.sock"), b"temp").unwrap();
        let ro_dir = root.join("tmp/ro-sub");
        std::fs::create_dir(&ro_dir).unwrap();
        std::fs::write(ro_dir.join("nested.txt"), b"nested").unwrap();
        let outside = workdir();
        let outside_file = outside.path().join("must-survive.txt");
        std::fs::write(&outside_file, b"outside").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("tmp/escape-link")).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        let err = delete(state.path(), "A", false).unwrap_err();
        assert!(err.to_string().contains("--discard-runtime-data"), "{err}");
        assert!(get(state.path(), "A").is_ok());

        delete(state.path(), "A", true).unwrap();
        assert!(get(state.path(), "A").is_err());
        assert!(!root.exists(), "owned temp root was not removed");
        assert!(marker.exists(), "workdir must never be modified or deleted");
        assert!(
            outside_file.exists(),
            "symlink target outside temp root must never be deleted"
        );

        // Creating a new workspace (or recreating the same name) must not reuse
        // the retired address.
        let recreated =
            create_in(state.path(), "A", work.path(), || Ok(home_path.clone())).unwrap();
        assert_ne!(recreated.ip, world.ip);
        let other = create_in(state.path(), "B", work.path(), || Ok(home_path.clone())).unwrap();
        assert_ne!(other.ip, world.ip);
        assert_ne!(other.ip, recreated.ip);
    }

    #[test]
    fn delete_empty_temp_root_needs_no_discard_flag_and_preserves_vm_records() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let vm = crate::apple_vm::create(state.path(), "linux", 1, 256).unwrap();

        let world =
            create_in(state.path(), "empty", work.path(), || Ok(home_path.clone())).unwrap();
        let root = world.temp_root.clone().unwrap();
        delete(state.path(), "empty", false).unwrap();
        assert!(!root.exists());
        assert!(get(state.path(), "empty").is_err());

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(
            crate::apple_vm::get(state.path(), "linux")
                .unwrap()
                .unwrap()
                .owner,
            vm.owner
        );
    }

    #[test]
    fn delete_leaves_foreign_owned_temp_root_untouched() {
        let state1 = tempfile::tempdir().unwrap();
        let state2 = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        let w1 = create_in(state1.path(), "A", work.path(), || Ok(home_path.clone())).unwrap();
        let root1 = w1.temp_root.clone().unwrap();
        // Simulate external deletion and takeover by another registry.
        std::fs::remove_dir_all(&root1).unwrap();
        let w2 = create_in(state2.path(), "B", work.path(), || Ok(home_path.clone())).unwrap();
        assert_eq!(w2.ip, w1.ip);
        let foreign_file = root1.join("tmp/foreign.txt");
        std::fs::write(&foreign_file, b"owned-by-state2").unwrap();

        delete(state1.path(), "A", true).unwrap();
        assert!(get(state1.path(), "A").is_err());
        assert!(
            foreign_file.exists(),
            "delete must not touch a temp root owned by another registry"
        );
    }

    #[test]
    fn delete_retires_ip_across_registries_sharing_home() {
        let state1 = tempfile::tempdir().unwrap();
        let state2 = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        let a = create_in(state1.path(), "A", work.path(), || Ok(home_path.clone())).unwrap();
        let root1 = a.temp_root.clone().unwrap();
        assert!(root1.exists());

        delete(state1.path(), "A", false).unwrap();
        assert!(!root1.exists(), "owned temp root was not removed");
        assert!(
            home_path
                .join(".world/tmp/retired")
                .join(a.ip.to_string())
                .exists(),
            "deleted IP must be recorded in shared HOME retired directory"
        );

        let b = create_in(state2.path(), "B", work.path(), || Ok(home_path.clone())).unwrap();
        assert_ne!(
            b.ip, a.ip,
            "second registry sharing HOME must not reuse retired IP"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_teardown_is_idempotent_when_alias_is_absent_and_show_reports_stopped() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        let world = create_in(state.path(), "mac", work.path(), || Ok(home_path.clone())).unwrap();
        let shown = show(state.path(), "mac").unwrap();
        assert_eq!(shown.world.id, "mac");
        assert_eq!(shown.backend, "native");
        assert_eq!(shown.execution_os, "macos");
        assert_eq!(shown.observation.status, "stopped");
        assert_eq!(shown.observation.alias_ready, Some(false));
        teardown(state.path(), &world).unwrap();
    }

    #[test]
    fn delete_repairs_mode_0000_nested_dir_and_does_not_chmod_symlink_target() {
        use std::os::unix::fs::PermissionsExt;

        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        let marker = work.path().join("keep.txt");
        std::fs::write(&marker, b"project-data").unwrap();

        let world = create_in(state.path(), "nested0000", work.path(), || {
            Ok(home_path.clone())
        })
        .unwrap();
        let root = world.temp_root.clone().unwrap();

        let locked_sub = root.join("tmp/locked-sub");
        std::fs::create_dir(&locked_sub).unwrap();
        std::fs::write(locked_sub.join("nested.txt"), b"nested").unwrap();
        std::fs::set_permissions(&locked_sub, std::fs::Permissions::from_mode(0o000)).unwrap();

        let outside = workdir();
        let outside_locked = outside.path().join("locked-outside");
        std::fs::create_dir(&outside_locked).unwrap();
        let outside_file = outside_locked.join("must-survive.txt");
        std::fs::write(&outside_file, b"outside").unwrap();
        std::fs::set_permissions(&outside_locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::os::unix::fs::symlink(&outside_locked, root.join("tmp/escape-link")).unwrap();

        delete(state.path(), "nested0000", true).unwrap();
        assert!(get(state.path(), "nested0000").is_err());
        assert!(!root.exists(), "owned temp root was not removed");
        assert!(marker.exists(), "workdir must never be modified or deleted");

        let outside_mode = std::fs::symlink_metadata(&outside_locked)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            outside_mode, 0o000,
            "symlink target outside temp root must never be chmodded"
        );
        std::fs::set_permissions(&outside_locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            outside_file.exists(),
            "symlink target outside temp root must never be deleted"
        );
    }

    #[test]
    fn delete_handles_mode_0000_tmp_root_subdir() {
        use std::os::unix::fs::PermissionsExt;

        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        let marker = work.path().join("keep.txt");
        std::fs::write(&marker, b"project-data").unwrap();

        let world = create_in(state.path(), "tmp0000", work.path(), || {
            Ok(home_path.clone())
        })
        .unwrap();
        let root = world.temp_root.clone().unwrap();

        let tmp_dir = root.join("tmp");
        std::fs::write(tmp_dir.join("inside.txt"), b"data").unwrap();
        std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let err = delete(state.path(), "tmp0000", false).unwrap_err();
        assert!(err.to_string().contains("--discard-runtime-data"), "{err}");
        assert!(get(state.path(), "tmp0000").is_ok());

        delete(state.path(), "tmp0000", true).unwrap();
        assert!(get(state.path(), "tmp0000").is_err());
        assert!(!root.exists(), "owned temp root was not removed");
        assert!(marker.exists(), "workdir must never be modified or deleted");
    }

    #[test]
    fn delete_is_refused_while_lifecycle_lock_is_held() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        let world = create_in(state.path(), "busy", work.path(), || Ok(home_path.clone())).unwrap();
        let root = world.temp_root.clone().unwrap();

        let held = lifecycle_lock(state.path(), "busy").unwrap();
        let err = delete(state.path(), "busy", true).unwrap_err();
        assert!(err.to_string().contains("busy"), "{err}");
        assert!(get(state.path(), "busy").is_ok());
        assert!(root.exists());

        drop(held);
        delete(state.path(), "busy", true).unwrap();
        assert!(get(state.path(), "busy").is_err());
        assert!(!root.exists());
    }

    #[test]
    fn setup_serialized_behind_delete_sees_removed_workspace() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        let world = create_in(state.path(), "race", work.path(), || Ok(home_path.clone())).unwrap();
        let held = lifecycle_lock(state.path(), "race").unwrap();

        let state_path = state.path().to_path_buf();
        let world_for_thread = world.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            setup(&state_path, &world_for_thread)
        });

        started_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        delete_locked(state.path(), "race", true).unwrap();
        drop(held);

        let err = handle.join().unwrap().unwrap_err();
        assert!(err.to_string().contains("unknown workspace"), "{err}");
    }

    #[test]
    fn posix_single_quote_escapes_quotes_and_rejects_newlines() {
        assert_eq!(posix_single_quote("simple").unwrap(), "'simple'");
        assert_eq!(
            posix_single_quote("a 'b' $c `d`").unwrap(),
            "'a '\\''b'\\'' $c `d`'"
        );
        assert!(posix_single_quote("bad\nline").is_err());
        assert!(posix_single_quote("bad\rline").is_err());
        assert!(posix_single_quote("bad\0nul").is_err());
    }

    #[test]
    fn check_reports_stopped_workspace_and_executable_status_without_mutating() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();

        let world = create_in(state.path(), "chk", work.path(), || Ok(home_path.clone())).unwrap();
        let current_exe = std::env::current_exe().unwrap();

        let report = check(state.path(), "chk", Some(current_exe.as_os_str())).unwrap();
        assert_eq!(report.world.id, "chk");
        assert_eq!(report.backend, "native");
        assert!(!report.ready);
        assert!(!report.checks.runtime_ready.ok);
        assert!(report.checks.workdir.ok);
        assert!(report.checks.temp_root.ok);
        let exe_check = report.checks.executable.as_ref().unwrap();
        assert!(exe_check.ok, "{:?}", exe_check.error);

        // Removing the temp root externally must be detected as not ok without recreating it.
        let root = world.temp_root.clone().unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let missing = check(state.path(), "chk", None).unwrap();
        assert!(!missing.checks.temp_root.ok);
        assert!(
            !root.exists(),
            "read-only check must not recreate temp_root"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn check_reports_hardened_runtime_binary_with_actionable_hint() {
        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        create_in(state.path(), "hrchk", work.path(), || Ok(home_path.clone())).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("hr-app");
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let status = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--options", "runtime", "-s", "-"])
            .arg(&copy)
            .output()
            .unwrap();
        assert!(status.status.success());

        let report = check(state.path(), "hrchk", Some(copy.as_os_str())).unwrap();
        let exe = report.checks.executable.unwrap();
        assert!(!exe.ok);
        assert!(exe.resolved.is_some());
        assert!(
            exe.error
                .as_deref()
                .unwrap_or("")
                .contains("Hardened Runtime"),
            "{:?}",
            exe.error
        );
        assert!(
            exe.hint
                .as_deref()
                .unwrap_or("")
                .contains("CLAUDE_CODE_SHELL_PREFIX"),
            "{:?}",
            exe.hint
        );
    }

    #[test]
    fn write_wrapper_validates_shell_writes_0755_and_protects_existing_files() {
        use std::os::unix::fs::PermissionsExt;

        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        create_in(state.path(), "dev", work.path(), || Ok(home_path.clone())).unwrap();

        let out_dir = tempfile::tempdir().unwrap();
        let out_file = out_dir.path().join("world-dev-prefix");
        let fake_world = work.path().join("world 'bin'");
        std::fs::write(&fake_world, b"").unwrap();
        let shell = std::env::current_exe().unwrap();

        #[cfg(target_os = "macos")]
        {
            let sip_err = write_wrapper_with_exe(
                state.path(),
                "dev",
                &fake_world,
                Path::new("/bin/sh"),
                "-c",
                "5m",
                &out_file,
                false,
            )
            .unwrap_err();
            assert!(sip_err.to_string().contains("SIP"), "{sip_err}");
            assert!(!out_file.exists());
        }

        let spec = write_wrapper_with_exe(
            state.path(),
            "dev",
            &fake_world,
            &shell,
            "-c",
            "5m",
            &out_file,
            false,
        )
        .unwrap();
        assert!(out_file.exists());
        let mode = std::fs::symlink_metadata(&out_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        assert_eq!(
            spec.env.get("CLAUDE_CODE_SHELL_PREFIX").map(String::as_str),
            Some(spec.wrapper.to_str().unwrap())
        );
        let content = std::fs::read_to_string(&out_file).unwrap();
        assert!(content.starts_with("#!/bin/sh\n"));
        assert!(
            content.contains("'world '\\''bin'\\'''") || content.contains("world '\\''bin'\\''")
        );
        assert!(content.contains("--flag='-c'"));
        assert!(content.contains("-- \"$1\""));

        // Existing regular file refused without --force, overwritten with --force.
        let err = write_wrapper_with_exe(
            state.path(),
            "dev",
            &fake_world,
            &shell,
            "-c",
            "5m",
            &out_file,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--force"), "{err}");

        write_wrapper_with_exe(
            state.path(),
            "dev",
            &fake_world,
            &shell,
            "-c",
            "10m",
            &out_file,
            true,
        )
        .unwrap();
        assert!(
            std::fs::read_to_string(&out_file)
                .unwrap()
                .contains("--timeout='10m'")
        );

        // Existing symlink must be refused even with --force.
        let target = out_dir.path().join("target.txt");
        std::fs::write(&target, b"keep").unwrap();
        let link = out_dir.path().join("link-wrapper");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_err = write_wrapper_with_exe(
            state.path(),
            "dev",
            &fake_world,
            &shell,
            "-c",
            "5m",
            &link,
            true,
        )
        .unwrap_err();
        assert!(link_err.to_string().contains("symlink"), "{link_err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }

    #[test]
    fn resolve_executable_in_mounts_respects_private_temp_and_symlink_semantics() {
        use std::ffi::OsStr;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let write_with_mode = |path: &Path, mode: u32| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };

        let root = workdir();
        let base = root.path().canonicalize().unwrap();
        let host_root = base.join("host_root");
        let host_tmp = host_root.join("tmp");
        let host_var_tmp = host_root.join("var/tmp");
        let work = base.join("work");
        let ws_temp = base.join("ws_temp");
        let ws_tmp = ws_temp.join("tmp");
        let ws_var_tmp = ws_temp.join("var/tmp");
        for dir in [&host_tmp, &host_var_tmp, &work, &ws_tmp, &ws_var_tmp] {
            std::fs::create_dir_all(dir).unwrap();
        }

        let mut mounts = vec![
            (host_var_tmp.clone(), ws_var_tmp.clone()),
            (host_tmp.clone(), ws_tmp.clone()),
        ];
        mounts.sort_by_key(|a| std::cmp::Reverse(a.0.as_os_str().len()));

        // Host-only /tmp/tool rejected (explicit + PATH).
        write_with_mode(&host_tmp.join("host-only"), 0o755);
        assert!(
            resolve_executable_in_mounts(
                host_tmp.join("host-only").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );
        assert!(
            resolve_executable_in_mounts(
                OsStr::new("host-only"),
                &work,
                &mounts,
                Some(host_tmp.as_os_str()),
            )
            .is_err()
        );

        // Workspace-private /tmp/tool accepted and resolved to workspace temp path (explicit + PATH).
        let ws_tool = ws_tmp.join("ws-only");
        write_with_mode(&ws_tool, 0o755);
        assert_eq!(
            resolve_executable_in_mounts(
                host_tmp.join("ws-only").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            ws_tool
        );
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("ws-only"),
                &work,
                &mounts,
                Some(host_tmp.as_os_str()),
            )
            .unwrap(),
            ws_tool
        );

        // Shadowed name resolves to workspace copy.
        write_with_mode(&host_tmp.join("shared"), 0o755);
        let ws_shared = ws_tmp.join("shared");
        write_with_mode(&ws_shared, 0o755);
        assert_eq!(
            resolve_executable_in_mounts(
                host_tmp.join("shared").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            ws_shared
        );
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("shared"),
                &work,
                &mounts,
                Some(host_tmp.as_os_str()),
            )
            .unwrap(),
            ws_shared
        );

        // /var/tmp host-only rejected and workspace-private accepted (explicit + PATH).
        write_with_mode(&host_var_tmp.join("vt-host"), 0o755);
        assert!(
            resolve_executable_in_mounts(
                host_var_tmp.join("vt-host").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );
        assert!(
            resolve_executable_in_mounts(
                OsStr::new("vt-host"),
                &work,
                &mounts,
                Some(host_var_tmp.as_os_str()),
            )
            .is_err()
        );
        let ws_vt_tool = ws_var_tmp.join("vt-ws");
        write_with_mode(&ws_vt_tool, 0o755);
        assert_eq!(
            resolve_executable_in_mounts(
                host_var_tmp.join("vt-ws").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            ws_vt_tool
        );
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("vt-ws"),
                &work,
                &mounts,
                Some(host_var_tmp.as_os_str()),
            )
            .unwrap(),
            ws_vt_tool
        );

        // InsideTmp mount point (/var/tmp symlink -> <host_tmp>/vt mounted to ws_temp/var/tmp).
        let in_base = base.join("inside_tmp_case");
        let in_host_tmp = in_base.join("host_root/tmp");
        let in_host_vt = in_host_tmp.join("vt");
        let in_host_var = in_base.join("host_root/var");
        let in_host_var_tmp = in_host_var.join("tmp");
        let in_ws_temp = in_base.join("ws_temp");
        let in_ws_tmp = in_ws_temp.join("tmp");
        let in_ws_var_tmp = in_ws_temp.join("var/tmp");
        for dir in [&in_host_vt, &in_host_var, &in_ws_tmp, &in_ws_var_tmp] {
            std::fs::create_dir_all(dir).unwrap();
        }
        symlink(&in_host_vt, &in_host_var_tmp).unwrap();
        let mut in_mounts = vec![
            (in_host_vt.clone(), in_ws_var_tmp.clone()),
            (in_host_tmp.clone(), in_ws_tmp.clone()),
        ];
        in_mounts.sort_by_key(|a| std::cmp::Reverse(a.0.as_os_str().len()));

        write_with_mode(&in_host_vt.join("vt-host-only"), 0o755);
        assert!(
            resolve_executable_in_mounts(
                in_host_var_tmp.join("vt-host-only").as_os_str(),
                &work,
                &in_mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );
        let in_ws_vt_tool = in_ws_var_tmp.join("vt-ws-tool");
        write_with_mode(&in_ws_vt_tool, 0o755);
        assert_eq!(
            resolve_executable_in_mounts(
                in_host_var_tmp.join("vt-ws-tool").as_os_str(),
                &work,
                &in_mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            in_ws_vt_tool
        );
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("vt-ws-tool"),
                &work,
                &in_mounts,
                Some(in_host_var_tmp.as_os_str()),
            )
            .unwrap(),
            in_ws_vt_tool
        );

        // Symlink inside workdir pointing into <host_tmp> resolves inside ws_temp/tmp.
        symlink(host_tmp.join("ws-only"), work.join("link-to-ws")).unwrap();
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("./link-to-ws"),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            ws_tool
        );
        write_with_mode(&ws_tmp.join("sub/nested"), 0o755);
        symlink(host_tmp.join("sub"), work.join("link-dir")).unwrap();
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("link-dir/nested"),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            ws_tmp.join("sub/nested")
        );
        symlink(host_tmp.join("host-only"), work.join("link-to-host")).unwrap();
        assert!(
            resolve_executable_in_mounts(
                OsStr::new("./link-to-host"),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );

        // Symlink inside ws_temp/tmp escaping via `..` lands in virtual parent of <host_tmp>
        // (host_root), not ws_temp.
        write_with_mode(&ws_temp.join("secret-in-ws-temp"), 0o755);
        symlink("../secret-in-ws-temp", ws_tmp.join("escape-secret")).unwrap();
        assert!(
            resolve_executable_in_mounts(
                host_tmp.join("escape-secret").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );
        let host_parent_tool = host_root.join("parent-tool");
        write_with_mode(&host_parent_tool, 0o755);
        symlink("../parent-tool", ws_tmp.join("escape-parent")).unwrap();
        assert_eq!(
            resolve_executable_in_mounts(
                host_tmp.join("escape-parent").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            host_parent_tool
        );

        // Symlink loop returns an error (ELOOP).
        symlink("loop-b", ws_tmp.join("loop-a")).unwrap();
        symlink("loop-a", ws_tmp.join("loop-b")).unwrap();
        let loop_err = resolve_executable_in_mounts(
            host_tmp.join("loop-a").as_os_str(),
            &work,
            &mounts,
            Some(OsStr::new("")),
        )
        .unwrap_err();
        assert!(
            loop_err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.raw_os_error() == Some(libc::ELOOP))
            }),
            "expected ELOOP, got {loop_err:#}"
        );

        // Non-executable file rejected (explicit + PATH), along with trailing slash and directory.
        write_with_mode(&ws_tmp.join("non-exec"), 0o644);
        assert!(
            resolve_executable_in_mounts(
                host_tmp.join("non-exec").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );
        assert!(
            resolve_executable_in_mounts(
                OsStr::new("non-exec"),
                &work,
                &mounts,
                Some(host_tmp.as_os_str()),
            )
            .is_err()
        );
        std::fs::create_dir_all(ws_tmp.join("a-dir")).unwrap();
        assert!(
            resolve_executable_in_mounts(
                host_tmp.join("a-dir").as_os_str(),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );
        assert!(
            resolve_executable_in_mounts(
                OsStr::new(&format!("{}/", host_tmp.join("ws-only").display())),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );

        // Empty PATH (`Some("")`) searches cwd (`work`), not host_tmp or default `/bin:/usr/bin`.
        let local_tool = work.join("local-tool");
        write_with_mode(&local_tool, 0o755);
        assert_eq!(
            resolve_executable_in_mounts(
                OsStr::new("local-tool"),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .unwrap(),
            local_tool
        );
        assert!(
            resolve_executable_in_mounts(
                OsStr::new("ws-only"),
                &work,
                &mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );

        // Unset PATH (`None`) falls back to `/bin:/usr/bin`.
        let fake_bin = base.join("fake_bin");
        let default_path_tool = fake_bin.join("default-path-tool");
        write_with_mode(&default_path_tool, 0o755);
        let default_mounts = vec![(PathBuf::from("/bin"), fake_bin.clone())];
        let expected_default = (PathBuf::from("/bin/default-path-tool"), default_path_tool);
        assert_eq!(
            resolve_executable_in_mounts_with_invocation(
                OsStr::new("default-path-tool"),
                &work,
                &default_mounts,
                None,
            )
            .unwrap(),
            expected_default
        );
        assert!(
            resolve_executable_in_mounts(
                OsStr::new("default-path-tool"),
                &work,
                &default_mounts,
                Some(OsStr::new("")),
            )
            .is_err()
        );

        // Empty executable name is rejected.
        let empty = OsStr::new("");
        assert!(resolve_executable_in_mounts(empty, &work, &mounts, None).is_err());
        assert!(resolve_executable_in_mounts(empty, &work, &mounts, Some(empty)).is_err());
    }

    #[test]
    fn write_wrapper_preserves_shell_symlink_invocation_name() {
        use std::ffi::OsStr;
        use std::os::unix::fs::{PermissionsExt, symlink};

        let state = tempfile::tempdir().unwrap();
        let (work, home) = (workdir(), workdir());
        let home_path = home.path().canonicalize().unwrap();
        create_in(state.path(), "dev", work.path(), || Ok(home_path.clone())).unwrap();

        let sh_dir = workdir();
        let sh_dir_path = sh_dir.path().canonicalize().unwrap();
        let current_exe = std::env::current_exe().unwrap();
        let current_exe_canon = current_exe.canonicalize().unwrap();
        let sh_link = sh_dir_path.join("sh");
        symlink(&current_exe, &sh_link).unwrap();

        let out_dir = tempfile::tempdir().unwrap();
        let out_file = out_dir.path().join("world-dev-prefix");
        let fake_world = work.path().join("world");
        std::fs::write(&fake_world, b"").unwrap();

        let spec = write_wrapper_with_exe(
            state.path(),
            "dev",
            &fake_world,
            &sh_link,
            "-c",
            "5m",
            &out_file,
            false,
        )
        .unwrap();
        assert_eq!(spec.shell, sh_link);
        let content = std::fs::read_to_string(&out_file).unwrap();
        let expected_arg = format!(
            "--shell={}",
            posix_single_quote(sh_link.to_str().unwrap()).unwrap()
        );
        assert!(content.contains(&expected_arg), "{content}");
        if sh_link != current_exe_canon {
            assert!(
                !content.contains(current_exe_canon.to_str().unwrap()),
                "{content}"
            );
        }

        // Also verify resolve_executable_in_mounts_with_invocation preserves symlink invocation
        // name while returning the canonical target path for both explicit and PATH lookups.
        let mount_base = workdir();
        let base = mount_base.path().canonicalize().unwrap();
        let host_tmp = base.join("host/tmp");
        let ws_tmp = base.join("ws/tmp");
        std::fs::create_dir_all(&host_tmp).unwrap();
        std::fs::create_dir_all(&ws_tmp).unwrap();
        let busybox = ws_tmp.join("busybox");
        std::fs::write(&busybox, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&busybox, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&busybox, ws_tmp.join("sh")).unwrap();
        let mounts = vec![(host_tmp.clone(), ws_tmp.clone())];

        let (explicit_inv, explicit_res) = resolve_executable_in_mounts_with_invocation(
            host_tmp.join("sh").as_os_str(),
            work.path(),
            &mounts,
            Some(OsStr::new("")),
        )
        .unwrap();
        assert_eq!(explicit_inv, host_tmp.join("sh"));
        assert_eq!(explicit_res, busybox);

        let (path_inv, path_res) = resolve_executable_in_mounts_with_invocation(
            OsStr::new("sh"),
            work.path(),
            &mounts,
            Some(host_tmp.as_os_str()),
        )
        .unwrap();
        assert_eq!(path_inv, host_tmp.join("sh"));
        assert_eq!(path_res, busybox);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macho_preflight_tests {
    use super::*;
    use std::io::Cursor;

    fn build_macho64(
        has_restrict_section: bool,
        cd_flags: Option<u32>,
        xml_entitlements: Option<&[u8]>,
        der_entitlements: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut cmds = Vec::new();
        let mut ncmds = 0u32;

        if has_restrict_section {
            // LC_SEGMENT_64 (72 bytes) + 1 section_64 (80 bytes) = 152 bytes
            let mut seg = vec![0u8; 152];
            seg[0..4].copy_from_slice(&0x19u32.to_le_bytes());
            seg[4..8].copy_from_slice(&152u32.to_le_bytes());
            seg[8..18].copy_from_slice(b"__RESTRICT");
            seg[64..68].copy_from_slice(&1u32.to_le_bytes());
            seg[72..82].copy_from_slice(b"__restrict");
            cmds.extend_from_slice(&seg);
            ncmds += 1;
        }

        let sig_blob = if let Some(flags) = cd_flags {
            let mut blobs: Vec<(u32, Vec<u8>)> = Vec::new();
            let mut cd = Vec::new();
            cd.extend_from_slice(&0xfade_0c02u32.to_be_bytes());
            cd.extend_from_slice(&16u32.to_be_bytes());
            cd.extend_from_slice(&0x20500u32.to_be_bytes());
            cd.extend_from_slice(&flags.to_be_bytes());
            blobs.push((0, cd));

            if let Some(xml) = xml_entitlements {
                let mut ent = Vec::new();
                ent.extend_from_slice(&0xfade_7171u32.to_be_bytes());
                ent.extend_from_slice(&((8 + xml.len()) as u32).to_be_bytes());
                ent.extend_from_slice(xml);
                blobs.push((5, ent));
            }
            if let Some(der) = der_entitlements {
                let mut ent = Vec::new();
                ent.extend_from_slice(&0xfade_7172u32.to_be_bytes());
                ent.extend_from_slice(&((8 + der.len()) as u32).to_be_bytes());
                ent.extend_from_slice(der);
                blobs.push((7, ent));
            }

            let header_len = 12 + blobs.len() * 8;
            let total_len: usize = header_len + blobs.iter().map(|(_, b)| b.len()).sum::<usize>();
            let mut sb = Vec::with_capacity(total_len);
            sb.extend_from_slice(&0xfade_0cc0u32.to_be_bytes());
            sb.extend_from_slice(&(total_len as u32).to_be_bytes());
            sb.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
            let mut off = header_len;
            for (slot, b) in &blobs {
                sb.extend_from_slice(&slot.to_be_bytes());
                sb.extend_from_slice(&(off as u32).to_be_bytes());
                off += b.len();
            }
            for (_, b) in blobs {
                sb.extend_from_slice(&b);
            }
            Some(sb)
        } else {
            None
        };

        let sig_cmd_size = if sig_blob.is_some() { 16 } else { 0 };
        let sig_offset = 32 + cmds.len() + sig_cmd_size;
        if let Some(ref sb) = sig_blob {
            let mut lc = [0u8; 16];
            lc[0..4].copy_from_slice(&0x1du32.to_le_bytes());
            lc[4..8].copy_from_slice(&16u32.to_le_bytes());
            lc[8..12].copy_from_slice(&(sig_offset as u32).to_le_bytes());
            lc[12..16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
            cmds.extend_from_slice(&lc);
            ncmds += 1;
        }

        let mut bin = Vec::new();
        bin.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        bin.extend_from_slice(&0u32.to_le_bytes());
        bin.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bin.extend_from_slice(&ncmds.to_le_bytes());
        bin.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        bin.extend_from_slice(&0u32.to_le_bytes());
        bin.extend_from_slice(&0u32.to_le_bytes());
        bin.extend_from_slice(&cmds);
        if let Some(sb) = sig_blob {
            bin.extend_from_slice(&sb);
        }
        bin
    }

    #[test]
    fn unsigned_and_adhoc_binaries_are_allowed() {
        let unsigned = build_macho64(false, None, None, None);
        check_macho_reader(&mut Cursor::new(unsigned), Path::new("unsigned")).unwrap();

        let adhoc = build_macho64(false, Some(0x2), None, None);
        check_macho_reader(&mut Cursor::new(adhoc), Path::new("adhoc")).unwrap();
    }

    #[test]
    fn hardened_runtime_without_dyld_entitlement_is_rejected() {
        let plist = br#"<plist><dict><key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>"#;
        let bin = build_macho64(false, Some(0x10000), Some(plist), None);
        let err = check_macho_reader(&mut Cursor::new(bin), Path::new("claude")).unwrap_err();
        assert!(err.to_string().contains("Hardened Runtime"), "{err}");

        let false_plist = br#"<plist><dict><key>com.apple.security.cs.allow-dyld-environment-variables</key><false/></dict></plist>"#;
        let bin_false = build_macho64(false, Some(0x10000), Some(false_plist), None);
        assert!(check_macho_reader(&mut Cursor::new(bin_false), Path::new("false")).is_err());

        let commented = br#"<plist><dict><!-- <key>com.apple.security.cs.allow-dyld-environment-variables</key><true/> --></dict></plist>"#;
        let bin_comment = build_macho64(false, Some(0x10000), Some(commented), None);
        assert!(check_macho_reader(&mut Cursor::new(bin_comment), Path::new("comment")).is_err());
    }

    #[test]
    fn hardened_runtime_with_dyld_entitlement_xml_or_der_is_allowed() {
        let plist = br#"<plist><dict><key>com.apple.security.cs.allow-dyld-environment-variables</key><true/></dict></plist>"#;
        let bin = build_macho64(false, Some(0x10000), Some(plist), None);
        check_macho_reader(&mut Cursor::new(bin), Path::new("opencode")).unwrap();

        let key = b"com.apple.security.cs.allow-dyld-environment-variables";
        let mut der = vec![0x0c, key.len() as u8];
        der.extend_from_slice(key);
        der.extend_from_slice(&[0x01, 0x01, 0xff]);
        let bin_der = build_macho64(false, Some(0x10000), None, Some(&der));
        check_macho_reader(&mut Cursor::new(bin_der), Path::new("der-entitled")).unwrap();
    }

    #[test]
    fn cs_restrict_and_restrict_section_are_rejected() {
        let cs_restrict = build_macho64(false, Some(0x0800), None, None);
        let err =
            check_macho_reader(&mut Cursor::new(cs_restrict), Path::new("restricted")).unwrap_err();
        assert!(err.to_string().contains("CS_RESTRICT"), "{err}");

        let sect_restrict = build_macho64(true, None, None, None);
        let err =
            check_macho_reader(&mut Cursor::new(sect_restrict), Path::new("sect")).unwrap_err();
        assert!(err.to_string().contains("__RESTRICT,__restrict"), "{err}");
    }

    #[test]
    fn fat_binary_checks_host_slice() {
        let good = build_macho64(false, Some(0x2), None, None);
        let bad = build_macho64(false, Some(0x10000), None, None);
        let host_cpu: u32 = if cfg!(target_arch = "aarch64") {
            0x0100_000c
        } else {
            0x0100_0007
        };
        let other_cpu: u32 = if cfg!(target_arch = "aarch64") {
            0x0100_0007
        } else {
            0x0100_000c
        };
        let off1 = 8 + 2 * 20;
        let off2 = off1 + good.len();
        let mut fat = Vec::new();
        fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        // other_cpu = good, host_cpu = bad -> must reject
        fat.extend_from_slice(&other_cpu.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&(off1 as u32).to_be_bytes());
        fat.extend_from_slice(&(good.len() as u32).to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());

        fat.extend_from_slice(&host_cpu.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&(off2 as u32).to_be_bytes());
        fat.extend_from_slice(&(bad.len() as u32).to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());

        fat.extend_from_slice(&good);
        fat.extend_from_slice(&bad);

        assert!(check_macho_reader(&mut Cursor::new(fat), Path::new("fat-bad")).is_err());
    }

    #[test]
    fn real_codesigned_hardened_runtime_binaries_match_dyld_entitlement_policy() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("probe-bin");
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();

        // Current cargo test binary is ad-hoc signed without Hardened Runtime.
        check_executable_injectable(&copy).unwrap();

        // Re-sign with Hardened Runtime and no DYLD entitlement: must be rejected.
        let status = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--options", "runtime", "-s", "-"])
            .arg(&copy)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "codesign runtime failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let err = check_executable_injectable(&copy).unwrap_err();
        assert!(err.to_string().contains("Hardened Runtime"), "{err}");

        // Re-sign with Hardened Runtime + allow-dyld-environment-variables: must be allowed.
        let ent = dir.path().join("ent.plist");
        std::fs::write(
            &ent,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
</dict></plist>
"#,
        )
        .unwrap();
        let status = std::process::Command::new("/usr/bin/codesign")
            .args(["--force", "--options", "runtime", "--entitlements"])
            .arg(&ent)
            .args(["-s", "-"])
            .arg(&copy)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "codesign runtime+entitlements failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        check_executable_injectable(&copy).unwrap();
    }
}
