//! Unix primitives (macOS today).

use std::fs::{DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use super::FileId;
use crate::error::{Error, Result};

/// Create one directory with mode 0700.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Create a directory and any missing parents, each with mode 0700.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Open `path` with `opts`, refusing a symlink at its final component
/// (`O_NOFOLLOW`). The refusal is recognised by [`is_symlink_refusal`].
pub fn open_nofollow(opts: &mut OpenOptions, path: &Path) -> io::Result<File> {
    opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

/// Whether `e` is [`open_nofollow`] refusing a symlink (ELOOP).
pub fn is_symlink_refusal(e: &io::Error) -> bool {
    e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
}

/// A file created through `opts` gets mode 0600.
pub fn private_file_options(opts: &mut OpenOptions) -> &mut OpenOptions {
    opts.mode(0o600)
}

/// Permission bits of `meta` (`st_mode`).
pub fn file_mode(meta: &Metadata) -> u32 {
    meta.mode()
}

/// Set the permission bits of an open file.
pub fn set_file_mode(file: &File, mode: u32) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(mode))
}

/// Refuse a directory not owned by the current user or not mode 0700.
/// The caller has already refused a symlink or a non-directory.
pub fn check_private_dir(path: &Path, meta: &Metadata) -> Result<()> {
    let unsafe_home = |reason: String| Error::UnsafeHome {
        path: path.to_path_buf(),
        reason,
    };
    let uid = rustix::process::getuid().as_raw();
    if meta.uid() != uid {
        return Err(unsafe_home(format!(
            "owned by uid {}, not {}",
            meta.uid(),
            uid
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        return Err(unsafe_home(format!("mode is {mode:o}, expected 700")));
    }
    Ok(())
}

/// Identity of the file `meta` describes (`path` is unused on Unix).
pub fn file_identity(_path: &Path, meta: &Metadata) -> io::Result<FileId> {
    Ok(FileId {
        volume: meta.dev(),
        index: u128::from(meta.ino()),
    })
}

/// The volume (device) `path` lives on, symlinks followed.
pub fn volume_id(path: &Path) -> io::Result<u64> {
    std::fs::metadata(path).map(|m| m.dev())
}

/// Modification time of `meta` in nanoseconds since the Unix epoch.
pub fn mtime_ns(meta: &Metadata) -> i128 {
    i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())
}

/// Set the modification time of a directory (symlinks followed).
pub fn set_dir_mtime(dir: &Path, when: std::time::SystemTime) -> io::Result<()> {
    File::open(dir)?.set_modified(when)
}

/// fsync a directory, so a rename or removal inside it survives a power loss.
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir).and_then(|d| d.sync_all())
}

/// A string naming the current user: the uid.
pub fn current_user_token() -> Result<String> {
    Ok(rustix::process::getuid().as_raw().to_string())
}
