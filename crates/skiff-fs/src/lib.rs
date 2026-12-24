#![forbid(unsafe_code)]

//! Shared fail-closed private directory and file trust validation for Unix paths.
//!
//! All workspace binaries delegate to this crate so symlink rejection, owner-only mode bits
//! (`(mode & 0o077) == 0`), and effective UID ownership checks stay consistent across crates.

use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Typed error returned when a private directory or file fails trust validation.
#[derive(Debug)]
pub enum PrivatePathError {
    /// The supplied path is empty.
    EmptyPath,
    /// The path is a symlink or not a real directory.
    NotADirectory { path: PathBuf },
    /// The path is not a regular file.
    NotARegularFile { path: PathBuf },
    /// The path is a symlink or its inode changed between open and `lstat`.
    SymlinkOrChanged { path: PathBuf },
    /// The path has group or world access bits set (`(mode & 0o077) != 0`).
    UnsafePermissions {
        path: PathBuf,
        mode: u32,
        expected: u32,
    },
    /// The path is owned by a UID other than the current effective UID.
    UnexpectedOwner {
        path: PathBuf,
        actual_uid: u32,
        expected_uid: u32,
    },
    /// An underlying filesystem I/O error occurred while inspecting or creating the path.
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for PrivatePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPath => f.write_str("private path must not be empty"),
            Self::NotADirectory { path } => write!(
                f,
                "refusing path {} (must be a real directory, not a symlink)",
                path.display()
            ),
            Self::NotARegularFile { path } => {
                write!(f, "{} must be a regular file", path.display())
            }
            Self::SymlinkOrChanged { path } => {
                write!(f, "{} must not be a symlink", path.display())
            }
            Self::UnsafePermissions {
                path,
                mode,
                expected,
            } => write!(
                f,
                "refusing group/world-accessible path {} (mode {mode:03o}; expected {expected:03o})",
                path.display()
            ),
            Self::UnexpectedOwner {
                path,
                actual_uid,
                expected_uid,
            } => write!(
                f,
                "refusing path {} owned by uid {actual_uid} (expected uid {expected_uid})",
                path.display()
            ),
            Self::Io { path, source } => {
                write!(
                    f,
                    "failed to access private path {}: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for PrivatePathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Returns the current process effective UID via `/proc/self` metadata when available.
///
/// Returns `None` on non-Linux Unix systems where `/proc/self` is unavailable so callers
/// preserve consistent fallback behavior without unsafe code.
#[must_use]
pub fn current_euid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|meta| meta.uid())
}

fn verify_private_dir_metadata_with_euid(
    dir: &Path,
    meta: &fs::Metadata,
    expected_euid: Option<u32>,
) -> Result<(), PrivatePathError> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(PrivatePathError::NotADirectory {
            path: dir.to_path_buf(),
        });
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(PrivatePathError::UnsafePermissions {
            path: dir.to_path_buf(),
            mode,
            expected: 0o700,
        });
    }
    if let Some(euid) = expected_euid
        && meta.uid() != euid
    {
        return Err(PrivatePathError::UnexpectedOwner {
            path: dir.to_path_buf(),
            actual_uid: meta.uid(),
            expected_uid: euid,
        });
    }
    Ok(())
}

fn verify_or_create_private_dir_with_euid(
    dir: &Path,
    expected_euid: Option<u32>,
) -> Result<(), PrivatePathError> {
    if dir.as_os_str().is_empty() {
        return Err(PrivatePathError::EmptyPath);
    }

    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            return verify_private_dir_metadata_with_euid(dir, &meta, expected_euid);
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(PrivatePathError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    }

    let mut builder = DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir).map_err(|source| PrivatePathError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    let meta = fs::symlink_metadata(dir).map_err(|source| PrivatePathError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(PrivatePathError::NotADirectory {
            path: dir.to_path_buf(),
        });
    }
    if let Some(euid) = expected_euid
        && meta.uid() != euid
    {
        return Err(PrivatePathError::UnexpectedOwner {
            path: dir.to_path_buf(),
            actual_uid: meta.uid(),
            expected_uid: euid,
        });
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|source| {
            PrivatePathError::Io {
                path: dir.to_path_buf(),
                source,
            }
        })?;
        let rechecked = fs::symlink_metadata(dir).map_err(|source| PrivatePathError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        return verify_private_dir_metadata_with_euid(dir, &rechecked, expected_euid);
    }
    Ok(())
}

/// Ensures `dir` exists as a real, non-symlink directory owned by the current effective UID with
/// no group/world permission bits (`(mode & 0o077) == 0`), without mutating permissions of a
/// pre-existing directory.
///
/// # Errors
/// Returns [`PrivatePathError`] if `dir` is empty, is a symlink or non-directory, has unsafe
/// permissions, is owned by another UID, or cannot be inspected/created.
pub fn verify_or_create_private_dir(dir: &Path) -> Result<(), PrivatePathError> {
    verify_or_create_private_dir_with_euid(dir, current_euid())
}

fn verify_private_file_metadata_with_euid(
    path: &Path,
    meta: &fs::Metadata,
    expected_euid: Option<u32>,
) -> Result<(), PrivatePathError> {
    if !meta.is_file() {
        return Err(PrivatePathError::NotARegularFile {
            path: path.to_path_buf(),
        });
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(PrivatePathError::UnsafePermissions {
            path: path.to_path_buf(),
            mode,
            expected: 0o600,
        });
    }
    if let Some(euid) = expected_euid
        && meta.uid() != euid
    {
        return Err(PrivatePathError::UnexpectedOwner {
            path: path.to_path_buf(),
            actual_uid: meta.uid(),
            expected_uid: euid,
        });
    }
    let sym = fs::symlink_metadata(path).map_err(|source| PrivatePathError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if sym.file_type().is_symlink() || sym.dev() != meta.dev() || sym.ino() != meta.ino() {
        return Err(PrivatePathError::SymlinkOrChanged {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Verifies that an opened file descriptor's metadata represents a regular file owned by the
/// current effective UID with no group/world access bits (`(mode & 0o077) == 0`), and that `path`
/// is not a symlink and still refers to the same inode.
///
/// # Errors
/// Returns [`PrivatePathError`] if the file is not regular, has unsafe permissions, is owned by
/// another UID, is a symlink or swapped inode, or cannot be inspected.
pub fn verify_private_file_metadata(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<(), PrivatePathError> {
    verify_private_file_metadata_with_euid(path, meta, current_euid())
}

#[cfg(test)]
mod tests {
    use super::{
        PrivatePathError, current_euid, verify_or_create_private_dir,
        verify_or_create_private_dir_with_euid, verify_private_file_metadata,
        verify_private_file_metadata_with_euid,
    };
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "skiff-fs-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            fs::create_dir_all(&dir).expect("create test root");
            fs::set_permissions(&dir, Permissions::from_mode(0o700)).expect("chmod test root");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejects_empty_path() {
        let err = verify_or_create_private_dir(Path::new("")).unwrap_err();
        assert!(matches!(err, PrivatePathError::EmptyPath));
    }

    #[test]
    fn creates_and_verifies_nested_private_directory() {
        let root = TestDir::new("create");
        let nested = root.path().join("a/b/private");
        verify_or_create_private_dir(&nested).expect("create private dir");

        let meta = fs::symlink_metadata(&nested).expect("stat created dir");
        assert!(meta.is_dir());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o077, 0);
        if let Some(euid) = current_euid() {
            assert_eq!(meta.uid(), euid);
        }
    }

    #[test]
    fn post_create_enforces_owner_uid_check() {
        let root = TestDir::new("post-create-uid");
        let nested = root.path().join("fresh");
        let actual_uid = fs::symlink_metadata(root.path()).expect("stat").uid();
        let wrong_uid = actual_uid.wrapping_add(1);

        let err = verify_or_create_private_dir_with_euid(&nested, Some(wrong_uid)).unwrap_err();
        assert!(matches!(
            err,
            PrivatePathError::UnexpectedOwner {
                actual_uid: a,
                expected_uid: e,
                ..
            } if a == actual_uid && e == wrong_uid
        ));
    }

    #[test]
    fn rejects_unsafe_directory_modes_without_mutating_existing_permissions() {
        let root = TestDir::new("dir-mode");
        for bad_mode in [0o755, 0o750, 0o705, 0o770, 0o777] {
            let dir = root.path().join(format!("mode-{bad_mode:03o}"));
            fs::create_dir(&dir).expect("mkdir");
            fs::set_permissions(&dir, Permissions::from_mode(bad_mode)).expect("chmod");

            let err = verify_or_create_private_dir(&dir).unwrap_err();
            assert!(matches!(
                err,
                PrivatePathError::UnsafePermissions {
                    mode,
                    expected: 0o700,
                    ..
                } if mode == bad_mode
            ));
            assert!(err.to_string().contains("group/world-accessible"));
            // Must not mutate pre-existing directory permissions.
            assert_eq!(
                fs::symlink_metadata(&dir)
                    .expect("stat")
                    .permissions()
                    .mode()
                    & 0o777,
                bad_mode
            );
        }
    }

    #[test]
    fn rejects_live_symlink_dangling_symlink_and_regular_file_for_dir() {
        let root = TestDir::new("dir-types");

        let real_dir = root.path().join("real");
        fs::create_dir(&real_dir).expect("mkdir");
        fs::set_permissions(&real_dir, Permissions::from_mode(0o700)).expect("chmod");

        let live_link = root.path().join("live-link");
        symlink(&real_dir, &live_link).expect("symlink");
        assert!(matches!(
            verify_or_create_private_dir(&live_link),
            Err(PrivatePathError::NotADirectory { .. })
        ));

        let dangling_link = root.path().join("dangling-link");
        symlink(root.path().join("does-not-exist"), &dangling_link).expect("dangling symlink");
        assert!(matches!(
            verify_or_create_private_dir(&dangling_link),
            Err(PrivatePathError::NotADirectory { .. })
        ));

        let regular = root.path().join("regular-file");
        fs::write(&regular, b"hello").expect("write");
        fs::set_permissions(&regular, Permissions::from_mode(0o700)).expect("chmod");
        assert!(matches!(
            verify_or_create_private_dir(&regular),
            Err(PrivatePathError::NotADirectory { .. })
        ));
    }

    #[test]
    fn enforces_owner_uid_on_existing_dir_and_allows_none_fallback() {
        let root = TestDir::new("dir-uid");
        let dir = root.path().join("owned");
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).expect("chmod");
        let actual_uid = fs::symlink_metadata(&dir).expect("stat").uid();
        let wrong_uid = actual_uid.wrapping_add(1);

        assert!(verify_or_create_private_dir_with_euid(&dir, Some(actual_uid)).is_ok());
        assert!(verify_or_create_private_dir_with_euid(&dir, None).is_ok());
        let err = verify_or_create_private_dir_with_euid(&dir, Some(wrong_uid)).unwrap_err();
        assert!(matches!(
            err,
            PrivatePathError::UnexpectedOwner {
                actual_uid: a,
                expected_uid: e,
                ..
            } if a == actual_uid && e == wrong_uid
        ));
    }

    #[test]
    fn rejects_foreign_owned_root_dir_when_non_root() {
        if let Some(euid) = current_euid()
            && euid != 0
            && let Ok(meta) = fs::symlink_metadata("/root")
            && meta.is_dir()
            && meta.uid() == 0
            && (meta.permissions().mode() & 0o777) == 0o700
        {
            let err = verify_or_create_private_dir(Path::new("/root")).unwrap_err();
            assert!(matches!(
                err,
                PrivatePathError::UnexpectedOwner {
                    actual_uid: 0,
                    expected_uid,
                    ..
                } if expected_uid == euid
            ));
        }
    }

    #[test]
    fn verifies_private_file_metadata_mode_uid_type_and_symlink() {
        let root = TestDir::new("file-meta");

        // Directory is rejected as non-regular file.
        let dir_meta = fs::metadata(root.path()).expect("dir meta");
        assert!(matches!(
            verify_private_file_metadata(root.path(), &dir_meta),
            Err(PrivatePathError::NotARegularFile { .. })
        ));

        // Regular file with 0600 passes.
        let secret = root.path().join("token");
        fs::write(&secret, b"secret-token").expect("write");
        fs::set_permissions(&secret, Permissions::from_mode(0o600)).expect("chmod");
        let file = fs::File::open(&secret).expect("open");
        let meta = file.metadata().expect("meta");
        verify_private_file_metadata(&secret, &meta).expect("valid 0600 file");

        // Owner UID mismatch is rejected, None fallback passes.
        let actual_uid = meta.uid();
        let wrong_uid = actual_uid.wrapping_add(1);
        assert!(matches!(
            verify_private_file_metadata_with_euid(&secret, &meta, Some(wrong_uid)),
            Err(PrivatePathError::UnexpectedOwner {
                actual_uid: a,
                expected_uid: e,
                ..
            }) if a == actual_uid && e == wrong_uid
        ));
        assert!(verify_private_file_metadata_with_euid(&secret, &meta, None).is_ok());

        // Symlink pointing to the 0600 file is rejected.
        let link = root.path().join("token-link");
        symlink(&secret, &link).expect("symlink");
        assert!(matches!(
            verify_private_file_metadata(&link, &meta),
            Err(PrivatePathError::SymlinkOrChanged { .. })
        ));

        // Swapped inode between open and lstat is rejected.
        let other = root.path().join("other");
        fs::write(&other, b"other-token").expect("write");
        fs::set_permissions(&other, Permissions::from_mode(0o600)).expect("chmod");
        assert!(matches!(
            verify_private_file_metadata(&other, &meta),
            Err(PrivatePathError::SymlinkOrChanged { .. })
        ));

        // Group/world-accessible file is rejected.
        fs::set_permissions(&secret, Permissions::from_mode(0o640)).expect("chmod 640");
        let bad_meta = fs::File::open(&secret)
            .expect("open")
            .metadata()
            .expect("meta");
        assert!(matches!(
            verify_private_file_metadata(&secret, &bad_meta),
            Err(PrivatePathError::UnsafePermissions {
                mode: 0o640,
                expected: 0o600,
                ..
            })
        ));
    }
}
