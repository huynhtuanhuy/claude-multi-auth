//! Windows primitives, through std and safe crates only (no `unsafe`).
//!
//! Owner-only access on Windows is an ACL, not a mode. Until cma sets and
//! verifies ACLs, the functions that would do so are marked
//! `TODO(windows-port)`: they either refuse with [`Error::Unsupported`] or
//! leave the default (inherited) ACL in place.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use super::FileId;
use crate::error::{Error, Result, ToolFailure};

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a symlink or junction itself.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
/// `FILE_ATTRIBUTE_READONLY`.
const FILE_ATTRIBUTE_READONLY: u32 = 0x0001;
/// `FILE_FLAG_BACKUP_SEMANTICS`: needed to open a directory.
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `FILE_WRITE_ATTRIBUTES`: enough access to set timestamps.
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
/// `ERROR_STOPPED_ON_SYMLINK`, the error [`open_nofollow`] reports.
const ERROR_STOPPED_ON_SYMLINK: i32 = 681;

/// Create one directory.
// TODO(windows-port): apply an owner-only ACL.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir(path)
}

/// Create a directory and any missing parents.
// TODO(windows-port): apply an owner-only ACL.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Open `path` with `opts` without following a reparse point (symlink,
/// junction) at its final component: the reparse point itself is opened
/// and then refused. The refusal is recognised by [`is_symlink_refusal`].
pub fn open_nofollow(opts: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let f = opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    if f.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::from_raw_os_error(ERROR_STOPPED_ON_SYMLINK));
    }
    Ok(f)
}

/// Whether `e` is [`open_nofollow`] refusing a reparse point.
pub fn is_symlink_refusal(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_STOPPED_ON_SYMLINK)
}

/// Files created through `opts` keep the inherited ACL.
// TODO(windows-port): owner-only ACL for new private files.
pub fn private_file_options(opts: &mut OpenOptions) -> &mut OpenOptions {
    opts
}

/// An approximation of Unix permission bits from the read-only attribute
/// (0o444 or 0o666). Windows has no mode; nothing security-relevant may be
/// decided from it.
// TODO(windows-port): replace mode checks by ACL checks.
pub fn file_mode(meta: &Metadata) -> u32 {
    if meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
        0o444
    } else {
        0o666
    }
}

/// Windows has no mode bits: the file keeps its ACL.
// TODO(windows-port): owner-only ACL for private files.
pub fn set_file_mode(_file: &File, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Owner and ACL verification of a private directory.
// TODO(windows-port): verify the owner SID and an owner-only ACL.
pub fn check_private_dir(path: &Path, _meta: &Metadata) -> Result<()> {
    Err(Error::Unsupported(format!(
        "verifying the owner and ACL of {} on Windows",
        path.display()
    )))
}

/// Identity of the file at `path`: volume serial number and file ID.
pub fn file_identity(path: &Path, _meta: &Metadata) -> io::Result<FileId> {
    Ok(match file_id::get_file_id(path)? {
        file_id::FileId::HighRes {
            volume_serial_number,
            file_id,
        } => FileId {
            volume: volume_serial_number,
            index: file_id,
        },
        file_id::FileId::LowRes {
            volume_serial_number,
            file_index,
        } => FileId {
            volume: u64::from(volume_serial_number),
            index: u128::from(file_index),
        },
        file_id::FileId::Inode {
            device_id,
            inode_number,
        } => FileId {
            volume: device_id,
            index: u128::from(inode_number),
        },
    })
}

/// The volume (serial number) `path` lives on, symlinks followed.
pub fn volume_id(path: &Path) -> io::Result<u64> {
    let meta = std::fs::metadata(path)?;
    file_identity(path, &meta).map(|id| id.volume)
}

/// Modification time of `meta` in nanoseconds since the Unix epoch.
pub fn mtime_ns(meta: &Metadata) -> i128 {
    let ns = |d: std::time::Duration| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX);
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => ns(d),
            Err(e) => -ns(e.duration()),
        },
        Err(_) => 0,
    }
}

/// Set the modification time of a directory (symlinks followed).
pub fn set_dir_mtime(dir: &Path, when: std::time::SystemTime) -> io::Result<()> {
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?
        .set_modified(when)
}

/// No-op: NTFS makes a completed `MoveFileExW` (what `tempfile::persist`
/// and `std::fs::rename` use) durable without a directory fsync, and a
/// directory cannot be opened with `File::open`.
pub fn fsync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// A string naming the current user: the SID, from `whoami /user`, read
/// once per process.
pub fn current_user_token() -> Result<String> {
    static SID: OnceLock<Option<String>> = OnceLock::new();
    SID.get_or_init(read_sid)
        .clone()
        .ok_or(Error::ExternalTool {
            program: "whoami",
            sub: "/user",
            code: None,
            class: ToolFailure::Other,
        })
}

fn whoami_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Path::new(&root).join("System32").join("whoami.exe")
}

/// `whoami /user /fo csv /nh` prints `"DOMAIN\user","S-1-5-..."`.
fn read_sid() -> Option<String> {
    let out = Command::new(whoami_path())
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text.trim().rsplit(',').next()?.trim_matches('"');
    sid.starts_with("S-").then(|| sid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_is_read() {
        let sid = current_user_token().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
    }

    #[test]
    fn identity_is_stable_and_distinct() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let b = t.path().join("b");
        std::fs::write(&a, b"x").unwrap();
        std::fs::write(&b, b"y").unwrap();
        let id = |p: &Path| file_identity(p, &std::fs::metadata(p).unwrap()).unwrap();
        assert_eq!(id(&a), id(&a));
        assert_ne!(id(&a), id(&b));
        assert_eq!(id(&a).volume, id(&b).volume);
    }

    #[test]
    fn mtime_is_after_epoch() {
        let t = tempfile::tempdir().unwrap();
        assert!(mtime_ns(&std::fs::metadata(t.path()).unwrap()) > 0);
    }

    #[test]
    fn directory_mtime_is_set() {
        let t = tempfile::tempdir().unwrap();
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        set_dir_mtime(t.path(), when).unwrap();
        let got = std::fs::metadata(t.path()).unwrap().modified().unwrap();
        let diff = got.duration_since(when).unwrap_or_else(|e| e.duration());
        assert!(diff < std::time::Duration::from_millis(1), "{diff:?}");
    }

    #[test]
    fn regular_file_opens_without_following() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("a");
        std::fs::write(&p, b"x").unwrap();
        assert!(open_nofollow(OpenOptions::new().read(true), &p).is_ok());
    }
}
