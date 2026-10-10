//! Linux descriptor-relative storage for workspace-private service state.
//!
//! A handle retains the validated workspace, `.conman`, and
//! `gateway-private` directory descriptors. Every leaf operation is relative
//! to the latter, so replacing an ancestor path cannot redirect journal reads
//! or writes.

#![allow(unsafe_code)]

use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
    sync::Arc,
};

const PRIVATE_DIRECTORY: &str = "gateway-private";
const APP_PRIVATE_DIRECTORY: &str = ".conman";
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;

/// Failure to access workspace-private state without weakening its guarantees.
#[derive(Debug, thiserror::Error)]
pub enum PrivateStateError {
    #[error("workspace-private state is unavailable")]
    Unavailable,
    #[error("workspace-private directory is invalid")]
    UnsafeDirectory,
    #[error("workspace-private file is invalid")]
    UnsafeFile,
    #[error("workspace-private file name is invalid")]
    InvalidName,
    #[error("workspace-private file exceeds its size limit")]
    TooLarge,
    #[error("workspace-private operation was interrupted by a test fault")]
    InjectedFailure,
    #[error("workspace-private filesystem operation failed")]
    Io(#[source] io::Error),
}

/// The durable stages exposed for deterministic journal fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicWriteStage {
    TempCreated,
    ContentsWritten,
    FileSynced,
    Renamed,
}

#[derive(Debug)]
struct PrivateStateInner {
    _workspace: File,
    _app_private: File,
    directory: File,
    durability_available: bool,
}

/// Retained descriptors for one validated workspace `gateway-private` folder.
#[derive(Clone, Debug)]
pub struct GatewayPrivateState(Arc<PrivateStateInner>);

impl GatewayPrivateState {
    /// Open a workspace without following path symlinks, creating private
    /// `.conman/gateway-private` children when absent.
    ///
    /// The workspace must be an existing euid-owned directory; its ordinary
    /// workspace permissions are preserved. Both private children must be
    /// euid-owned mode-0700 directories. Every path component is traversed
    /// with `openat` and `O_NOFOLLOW`.
    pub fn open(workspace: &Path) -> Result<Self, PrivateStateError> {
        let workspace = open_directory_path(workspace)?;
        validate_workspace(&workspace).map_err(|_| PrivateStateError::UnsafeDirectory)?;

        let app_private = open_or_create_private_child(&workspace, APP_PRIVATE_DIRECTORY)?;
        let workspace_durable = sync_directory(&workspace)?;

        let directory = open_or_create_private_child(&app_private, PRIVATE_DIRECTORY)?;
        let app_private_child_durable = sync_directory(&app_private)?;
        let directory_durable = sync_directory(&directory)?;

        Ok(Self(Arc::new(PrivateStateInner {
            _workspace: workspace,
            _app_private: app_private,
            directory,
            durability_available: workspace_durable
                && app_private_child_durable
                && directory_durable,
        })))
    }

    /// Whether directory fsync is supported for durable journal replacement.
    /// Reads remain available when false so callers can inspect recovery state.
    #[must_use]
    pub fn durability_available(&self) -> bool {
        self.0.durability_available
    }

    /// Read a bounded regular file, returning `None` only when the leaf is absent.
    pub fn read_file(
        &self,
        name: &str,
        max_len: usize,
    ) -> Result<Option<Vec<u8>>, PrivateStateError> {
        let Some(mut file) = self.open_leaf(name)? else {
            return Ok(None);
        };
        let before = file.metadata().map_err(PrivateStateError::Io)?;
        validate_file(&before).map_err(|_| PrivateStateError::UnsafeFile)?;
        if before.len() > max_len as u64 {
            return Err(PrivateStateError::TooLarge);
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(max_len.saturating_add(1) as u64)
            .read_to_end(&mut bytes)
            .map_err(PrivateStateError::Io)?;
        if bytes.len() > max_len {
            return Err(PrivateStateError::TooLarge);
        }
        let after = file.metadata().map_err(PrivateStateError::Io)?;
        validate_file(&after).map_err(|_| PrivateStateError::UnsafeFile)?;
        if after.len() != bytes.len() as u64 {
            return Err(PrivateStateError::UnsafeFile);
        }
        Ok(Some(bytes))
    }

    /// Atomically replace a bounded regular file using an exclusive temp leaf.
    ///
    /// `after_stage` is a fault-injection seam. Returning `true` at a stage
    /// stops the operation at that exact point, preserving crash-recovery
    /// tests for each journal write boundary.
    pub fn atomic_replace_with<F>(
        &self,
        target: &str,
        temporary: &str,
        contents: &[u8],
        max_len: usize,
        mut after_stage: F,
    ) -> Result<(), PrivateStateError>
    where
        F: FnMut(AtomicWriteStage) -> bool,
    {
        validate_leaf(target)?;
        validate_leaf(temporary)?;
        if target == temporary {
            return Err(PrivateStateError::InvalidName);
        }
        if contents.len() > max_len {
            return Err(PrivateStateError::TooLarge);
        }
        if !self.durability_available() {
            return Err(PrivateStateError::Unavailable);
        }
        if let Some(_temporary_file) = self.open_leaf(temporary)? {
            return Err(PrivateStateError::Io(io::Error::from(
                io::ErrorKind::AlreadyExists,
            )));
        }
        // Refuse to replace an unsafe existing target. Rename itself would not
        // follow a symlink, but accepting one here hides tampering from callers.
        if let Some(file) = self.open_leaf(target)? {
            let metadata = file.metadata().map_err(PrivateStateError::Io)?;
            validate_file(&metadata).map_err(|_| PrivateStateError::UnsafeFile)?;
        }

        let name = c_name(temporary)?;
        // SAFETY: `directory` is retained and validated; `name` is a flat
        // leaf; O_EXCL prevents opening an existing file or following a link.
        let fd = unsafe {
            libc::openat(
                self.0.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                PRIVATE_FILE_MODE,
            )
        };
        if fd < 0 {
            return Err(PrivateStateError::Io(io::Error::last_os_error()));
        }
        // SAFETY: openat returned a newly owned file descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        set_mode(&file, PRIVATE_FILE_MODE).map_err(PrivateStateError::Io)?;
        let metadata = file.metadata().map_err(PrivateStateError::Io)?;
        validate_file(&metadata).map_err(|_| PrivateStateError::UnsafeFile)?;
        inject_if_requested(after_stage(AtomicWriteStage::TempCreated))?;

        file.write_all(contents).map_err(PrivateStateError::Io)?;
        inject_if_requested(after_stage(AtomicWriteStage::ContentsWritten))?;
        if !sync_file(&file)? {
            return Err(PrivateStateError::Unavailable);
        }
        inject_if_requested(after_stage(AtomicWriteStage::FileSynced))?;
        let temporary_metadata = file.metadata().map_err(PrivateStateError::Io)?;

        let from = c_name(temporary)?;
        let to = c_name(target)?;
        // SAFETY: both names are validated flat leaves beneath the same
        // retained directory descriptor; renameat does not follow either leaf.
        if unsafe {
            libc::renameat(
                self.0.directory.as_raw_fd(),
                from.as_ptr(),
                self.0.directory.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(PrivateStateError::Io(io::Error::last_os_error()));
        }
        let Some(target_file) = self.open_leaf(target)? else {
            return Err(PrivateStateError::UnsafeFile);
        };
        let target_metadata = target_file.metadata().map_err(PrivateStateError::Io)?;
        if !same_file_identity(&temporary_metadata, &target_metadata) {
            return Err(PrivateStateError::UnsafeFile);
        }
        drop(target_file);
        drop(file);
        inject_if_requested(after_stage(AtomicWriteStage::Renamed))?;
        if sync_directory(&self.0.directory)? {
            Ok(())
        } else {
            Err(PrivateStateError::Unavailable)
        }
    }

    /// Remove a validated regular leaf and sync its directory entry.
    /// Returns `false` only when the leaf is absent.
    pub fn remove_file(&self, name: &str) -> Result<bool, PrivateStateError> {
        self.remove_file_with(name, || false)
    }

    /// Remove a validated regular leaf, with a fault-injection seam after
    /// unlink succeeds and before syncing the directory entry.
    ///
    /// Returning `true` injects a failure at the unlink/fsync durability
    /// boundary. The leaf is already gone when this returns the injected
    /// failure, matching a process or filesystem failure before directory
    /// metadata reaches durable storage.
    pub fn remove_file_with<F>(
        &self,
        name: &str,
        after_unlink: F,
    ) -> Result<bool, PrivateStateError>
    where
        F: FnOnce() -> bool,
    {
        let Some(file) = self.open_leaf(name)? else {
            return Ok(false);
        };
        let metadata = file.metadata().map_err(PrivateStateError::Io)?;
        validate_file(&metadata).map_err(|_| PrivateStateError::UnsafeFile)?;
        if !self.durability_available() {
            return Err(PrivateStateError::Unavailable);
        }
        drop(file);
        let name = c_name(name)?;
        // SAFETY: the validated leaf is relative to the retained private fd.
        if unsafe { libc::unlinkat(self.0.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(PrivateStateError::Io(error));
        }
        inject_if_requested(after_unlink())?;
        if !sync_directory(&self.0.directory)? {
            return Err(PrivateStateError::Unavailable);
        }
        Ok(true)
    }

    fn open_leaf(&self, name: &str) -> Result<Option<File>, PrivateStateError> {
        let name = c_name(name)?;
        // SAFETY: the directory descriptor is retained; the leaf is flat;
        // O_NOFOLLOW and O_NONBLOCK prevent link traversal and FIFO hangs.
        let fd = unsafe {
            libc::openat(
                self.0.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            if error.raw_os_error() == Some(libc::ELOOP) {
                return Err(PrivateStateError::UnsafeFile);
            }
            return Err(PrivateStateError::Io(error));
        }
        // SAFETY: openat returned one newly owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata().map_err(PrivateStateError::Io)?;
        validate_file(&metadata).map_err(|_| PrivateStateError::UnsafeFile)?;
        Ok(Some(file))
    }
}

fn inject_if_requested(injected: bool) -> Result<(), PrivateStateError> {
    if injected {
        Err(PrivateStateError::InjectedFailure)
    } else {
        Ok(())
    }
}

fn validate_leaf(name: &str) -> Result<(), PrivateStateError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(PrivateStateError::InvalidName);
    }
    Ok(())
}

fn c_name(name: &str) -> Result<CString, PrivateStateError> {
    validate_leaf(name)?;
    CString::new(name).map_err(|_| PrivateStateError::InvalidName)
}

fn open_directory_path(path: &Path) -> Result<File, PrivateStateError> {
    if !path.is_absolute() {
        return Err(PrivateStateError::UnsafeDirectory);
    }
    let mut current = File::open("/").map_err(PrivateStateError::Io)?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(value) => {
                let name = CString::new(value.as_bytes())
                    .map_err(|_| PrivateStateError::UnsafeDirectory)?;
                // SAFETY: `current` is an opened directory and the component
                // has no slash or NUL. O_NOFOLLOW rejects symlink components.
                let fd = unsafe {
                    libc::openat(
                        current.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::ELOOP) {
                        return Err(PrivateStateError::UnsafeDirectory);
                    }
                    return Err(PrivateStateError::Io(error));
                }
                // SAFETY: openat returned one newly-owned directory fd.
                current = unsafe { File::from_raw_fd(fd) };
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(PrivateStateError::UnsafeDirectory);
            }
        }
    }
    Ok(current)
}

fn openat_directory(parent: &File, name: &str) -> io::Result<File> {
    let name = CString::new(name).expect("fixed directory leaf has no NUL");
    // SAFETY: `parent` is an opened directory and `name` is a fixed leaf.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a newly owned directory descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_or_create_private_child(parent: &File, name: &str) -> Result<File, PrivateStateError> {
    let name_c = c_name(name)?;
    // SAFETY: `parent` is an opened directory and `name_c` is one flat leaf.
    let mkdir_result =
        unsafe { libc::mkdirat(parent.as_raw_fd(), name_c.as_ptr(), PRIVATE_DIRECTORY_MODE) };
    let created = if mkdir_result == 0 {
        true
    } else {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            false
        } else if safely_missing_leaf(parent, name)? {
            return Err(PrivateStateError::Unavailable);
        } else {
            return Err(PrivateStateError::UnsafeDirectory);
        }
    };

    let directory =
        openat_directory(parent, name).map_err(|_| PrivateStateError::UnsafeDirectory)?;
    if created {
        set_mode(&directory, PRIVATE_DIRECTORY_MODE)
            .map_err(|_| PrivateStateError::UnsafeDirectory)?;
    }
    validate_directory(&directory).map_err(|_| PrivateStateError::UnsafeDirectory)?;
    Ok(directory)
}

fn safely_missing_leaf(parent: &File, name: &str) -> Result<bool, PrivateStateError> {
    let name = c_name(name)?;
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `parent` is an open directory descriptor, `name` is one leaf,
    // and `metadata` points to writable storage for `fstatat`.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(true)
    } else {
        Err(PrivateStateError::UnsafeDirectory)
    }
}

fn sync_directory(directory: &File) -> Result<bool, PrivateStateError> {
    sync_handle(directory)
}

fn sync_file(file: &File) -> Result<bool, PrivateStateError> {
    sync_handle(file)
}

fn sync_handle(file: &File) -> Result<bool, PrivateStateError> {
    match file.sync_all() {
        Ok(()) => Ok(true),
        Err(error)
            if error.raw_os_error() == Some(libc::EINVAL)
                || error.raw_os_error() == Some(libc::ENOTSUP) =>
        {
            Ok(false)
        }
        Err(error) => Err(PrivateStateError::Io(error)),
    }
}

fn validate_directory(file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != PRIVATE_DIRECTORY_MODE
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe directory",
        ));
    }
    Ok(())
}

fn validate_workspace(file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe workspace",
        ));
    }
    Ok(())
}

fn validate_file(metadata: &std::fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != PRIVATE_FILE_MODE
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe file",
        ));
    }
    Ok(())
}

fn same_file_identity(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn set_mode(file: &File, mode: u32) -> io::Result<()> {
    // SAFETY: fchmod only changes mode bits on the already-opened descriptor.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct PrivateWorkspace(tempfile::TempDir);

    impl PrivateWorkspace {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("tempdir");
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .expect("private workspace mode");
            Self(directory)
        }

        fn path(&self) -> &Path {
            self.0.path()
        }

        fn private_path(&self) -> std::path::PathBuf {
            self.path()
                .join(APP_PRIVATE_DIRECTORY)
                .join(PRIVATE_DIRECTORY)
        }
    }

    #[test]
    fn read_write_replace_remove_are_private_and_bounded() {
        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        assert_eq!(state.read_file("journal.json", 32).unwrap(), None);
        state
            .atomic_replace_with("journal.json", "journal.tmp", b"first", 32, |_| false)
            .unwrap();
        assert_eq!(
            state.read_file("journal.json", 32).unwrap(),
            Some(b"first".to_vec())
        );
        let reopened = GatewayPrivateState::open(workspace.path()).expect("reopen private state");
        assert_eq!(
            reopened.read_file("journal.json", 32).unwrap(),
            Some(b"first".to_vec())
        );
        assert!(matches!(
            reopened.read_file("journal.json", 4),
            Err(PrivateStateError::TooLarge)
        ));
        state
            .atomic_replace_with("journal.json", "journal.tmp", b"second", 32, |_| false)
            .unwrap();
        assert_eq!(
            state.read_file("journal.json", 32).unwrap(),
            Some(b"second".to_vec())
        );
        assert!(state.remove_file("journal.json").unwrap());
        assert!(!state.remove_file("journal.json").unwrap());
    }

    #[test]
    fn retained_private_directory_fd_survives_child_path_replacement() {
        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        let directory = workspace.private_path();
        let moved = workspace.path().join("retained-directory");
        let alternate = workspace.path().join("alternate-directory");
        std::fs::create_dir(&alternate).unwrap();
        std::fs::set_permissions(&alternate, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::rename(&directory, &moved).unwrap();
        symlink(&alternate, &directory).unwrap();

        state
            .atomic_replace_with("journal.json", "journal.tmp", b"pinned", 32, |_| false)
            .unwrap();
        assert_eq!(
            state.read_file("journal.json", 32).unwrap(),
            Some(b"pinned".to_vec())
        );
        assert!(moved.join("journal.json").exists());
        assert!(!alternate.join("journal.json").exists());
    }

    #[test]
    fn accepts_ordinary_workspace_modes_without_changing_them() {
        let workspace = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(workspace.path(), std::fs::Permissions::from_mode(0o755))
            .expect("ordinary workspace mode");
        let _state = GatewayPrivateState::open(workspace.path()).expect("0755 workspace accepted");
        assert_eq!(
            std::fs::metadata(workspace.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );

        std::fs::set_permissions(workspace.path(), std::fs::Permissions::from_mode(0o2775))
            .expect("shared workspace mode");
        let _state = GatewayPrivateState::open(workspace.path()).expect("2775 workspace accepted");
        assert_eq!(
            std::fs::metadata(workspace.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o2775
        );

        let link_workspace = PrivateWorkspace::new();
        let link = link_workspace.path().with_extension("link");
        symlink(link_workspace.path(), &link).unwrap();
        assert!(GatewayPrivateState::open(&link).is_err());
    }

    #[test]
    fn rejects_symlink_hardlink_and_unsafe_existing_child() {
        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        let directory = workspace.private_path();
        let target = workspace.path().join("outside");
        std::fs::write(&target, b"secret").unwrap();
        symlink(&target, directory.join("link.json")).unwrap();
        assert!(state.read_file("link.json", 32).is_err());

        let hard = directory.join("hard.json");
        std::fs::write(&hard, b"secret").unwrap();
        std::fs::set_permissions(&hard, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&hard, workspace.path().join("hardlink")).unwrap();
        assert!(state.read_file("hard.json", 32).is_err());

        let bad_workspace = PrivateWorkspace::new();
        symlink(
            workspace.path(),
            bad_workspace.path().join(APP_PRIVATE_DIRECTORY),
        )
        .unwrap();
        assert!(matches!(
            GatewayPrivateState::open(bad_workspace.path()),
            Err(PrivateStateError::UnsafeDirectory)
        ));

        let bad_mode = PrivateWorkspace::new();
        std::fs::create_dir(bad_mode.path().join(APP_PRIVATE_DIRECTORY)).unwrap();
        std::fs::set_permissions(
            bad_mode.path().join(APP_PRIVATE_DIRECTORY),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(matches!(
            GatewayPrivateState::open(bad_mode.path()),
            Err(PrivateStateError::UnsafeDirectory)
        ));

        let bad_gateway = PrivateWorkspace::new();
        let app_private = bad_gateway.path().join(APP_PRIVATE_DIRECTORY);
        std::fs::create_dir(&app_private).unwrap();
        std::fs::set_permissions(&app_private, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(workspace.path(), app_private.join(PRIVATE_DIRECTORY)).unwrap();
        assert!(matches!(
            GatewayPrivateState::open(bad_gateway.path()),
            Err(PrivateStateError::UnsafeDirectory)
        ));

        let bad_owner = PrivateWorkspace::new();
        let app_private = bad_owner.path().join(APP_PRIVATE_DIRECTORY);
        std::fs::create_dir(&app_private).unwrap();
        let foreign = unsafe { libc::geteuid() }.saturating_add(1);
        let app_private_c = CString::new(app_private.as_os_str().as_bytes()).unwrap();
        // SAFETY: this is a private child in the disposable test directory.
        if unsafe { libc::chown(app_private_c.as_ptr(), foreign, foreign) } == 0 {
            assert!(matches!(
                GatewayPrivateState::open(bad_owner.path()),
                Err(PrivateStateError::UnsafeDirectory)
            ));
        }

        let foreign_workspace = PrivateWorkspace::new();
        let foreign = unsafe { libc::geteuid() }.saturating_add(1);
        let workspace_c = CString::new(foreign_workspace.path().as_os_str().as_bytes()).unwrap();
        // SAFETY: this is the disposable workspace root used only by this test.
        if unsafe { libc::chown(workspace_c.as_ptr(), foreign, foreign) } == 0 {
            assert!(matches!(
                GatewayPrivateState::open(foreign_workspace.path()),
                Err(PrivateStateError::UnsafeDirectory)
            ));
        }
    }

    #[test]
    fn rejects_wrong_mode_and_foreign_owner_when_privileges_allow() {
        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        let directory = workspace.private_path();
        std::fs::write(directory.join("mode.json"), b"private").unwrap();
        std::fs::set_permissions(
            directory.join("mode.json"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        assert!(matches!(
            state.read_file("mode.json", 32),
            Err(PrivateStateError::UnsafeFile)
        ));

        // Exercise ownership checks where the runner permits chown.
        let foreign = unsafe { libc::geteuid() }.saturating_add(1);
        let child = CString::new(directory.as_os_str().as_bytes()).unwrap();
        // SAFETY: this path points into the unique disposable test temp dir.
        if unsafe { libc::chown(child.as_ptr(), foreign, foreign) } == 0 {
            assert!(matches!(
                GatewayPrivateState::open(workspace.path()),
                Err(PrivateStateError::UnsafeDirectory)
            ));
        }

        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        let foreign_file = workspace
            .path()
            .join(APP_PRIVATE_DIRECTORY)
            .join(PRIVATE_DIRECTORY)
            .join("foreign.json");
        std::fs::write(&foreign_file, b"private").unwrap();
        std::fs::set_permissions(&foreign_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let foreign = unsafe { libc::geteuid() }.saturating_add(1);
        let foreign_file_c = CString::new(foreign_file.as_os_str().as_bytes()).unwrap();
        // SAFETY: this is another file in the disposable test temp directory.
        if unsafe { libc::chown(foreign_file_c.as_ptr(), foreign, foreign) } == 0 {
            assert!(matches!(
                state.read_file("foreign.json", 32),
                Err(PrivateStateError::UnsafeFile)
            ));
        }
    }

    #[test]
    fn refuses_existing_temp_leaf_and_injected_stage_is_recoverable() {
        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        let directory = workspace.private_path();
        let outside = workspace.path().join("outside");
        std::fs::write(&outside, b"unmodified").unwrap();
        symlink(&outside, directory.join("state.tmp")).unwrap();
        assert!(
            state
                .atomic_replace_with("state.json", "state.tmp", b"new", 32, |_| false)
                .is_err()
        );
        assert_eq!(std::fs::read(outside).unwrap(), b"unmodified");

        state.remove_file("state.tmp").unwrap_err();
        std::fs::remove_file(directory.join("state.tmp")).unwrap();
        let hard_temp = directory.join("hard.tmp");
        std::fs::write(&hard_temp, b"linked temp").unwrap();
        std::fs::set_permissions(&hard_temp, std::fs::Permissions::from_mode(0o600)).unwrap();
        let hard_outside = workspace.path().join("hard-outside");
        std::fs::hard_link(&hard_temp, &hard_outside).unwrap();
        assert!(matches!(
            state.atomic_replace_with("state.json", "hard.tmp", b"new", 32, |_| false),
            Err(PrivateStateError::UnsafeFile)
        ));
        assert_eq!(std::fs::read(&hard_outside).unwrap(), b"linked temp");
        std::fs::remove_file(hard_temp).unwrap();
        std::fs::remove_file(hard_outside).unwrap();
        let result = state.atomic_replace_with("state.json", "state.tmp", b"new", 32, |stage| {
            stage == AtomicWriteStage::FileSynced
        });
        assert!(matches!(result, Err(PrivateStateError::InjectedFailure)));
        assert_eq!(state.read_file("state.json", 32).unwrap(), None);
        assert_eq!(
            state.read_file("state.tmp", 32).unwrap(),
            Some(b"new".to_vec())
        );
    }

    #[test]
    fn detects_temp_leaf_replacement_before_rename_without_touching_target() {
        let workspace = PrivateWorkspace::new();
        let state = GatewayPrivateState::open(workspace.path()).expect("open private state");
        let directory = workspace.private_path();
        let outside = workspace.path().join("outside");
        std::fs::write(&outside, b"untouched").unwrap();
        let result =
            state.atomic_replace_with("state.json", "state.tmp", b"new contents", 32, |stage| {
                if stage == AtomicWriteStage::FileSynced {
                    std::fs::remove_file(directory.join("state.tmp")).unwrap();
                    symlink(&outside, directory.join("state.tmp")).unwrap();
                }
                false
            });
        assert!(matches!(result, Err(PrivateStateError::UnsafeFile)));
        assert_eq!(std::fs::read(outside).unwrap(), b"untouched");
        assert!(state.read_file("state.json", 32).is_err());
    }

    #[cfg(unix)]
    use std::os::unix::fs::symlink;
}
