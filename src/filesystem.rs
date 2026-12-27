//! Linux descriptor-relative I/O and atomic no-replace publication.
//! Mutations require an owned parent directory without group/other write access.
use crate::crypto::random_seed;
use anyhow::{Context, Result, ensure};
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, open, openat, renameat_with, statat, unlinkat,
};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{File, Metadata, Permissions},
    io::{Read, Seek, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub struct Source {
    file: File,
    directory: File,
    parent: PathBuf,
    leaf: OsString,
    initial: Metadata,
}

fn parent_handle(path: &Path) -> Result<(PathBuf, File, OsString)> {
    let text = path.to_str().context("file paths must be UTF-8")?;
    // Path::file_name silently normalizes a trailing slash or "/.".
    ensure!(
        !text.ends_with('/') && !text.ends_with("/."),
        "expected a file path, not a directory path"
    );
    let leaf = path
        .file_name()
        .context("path must name a file")?
        .to_os_string();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .context("cannot resolve parent directory")?;
    ensure!(
        parent.to_str().is_some(),
        "resolved parent path must be UTF-8"
    );
    let fd = open(
        &parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .context("cannot open parent directory")?;
    Ok((parent, File::from(fd), leaf))
}

fn writable_parent(directory: &File) -> Result<()> {
    let metadata = directory.metadata()?;
    ensure!(
        metadata.uid() == rustix::process::geteuid().as_raw(),
        "mutations require a parent directory owned by the current user"
    );
    ensure!(
        metadata.mode() & 0o022 == 0,
        "mutations require a parent directory without group/other write access"
    );
    Ok(())
}

fn stamp(metadata: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

impl Source {
    pub fn open(path: &Path) -> Result<Self> {
        let (parent, directory, leaf) = parent_handle(path)?;
        let fd = openat(
            &directory,
            &leaf,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .context("cannot open regular file (symlinks are refused)")?;
        let file = File::from(fd);
        let initial = file.metadata()?;
        ensure!(initial.is_file(), "only regular files are supported");
        Ok(Self {
            file,
            directory,
            parent,
            leaf,
            initial,
        })
    }

    /// Size observed when the regular file was opened.
    pub fn byte_len(&self) -> u64 {
        self.initial.len()
    }

    pub fn name(&self) -> Result<&str> {
        self.leaf.to_str().context("filename is not UTF-8")
    }
    pub fn path(&self) -> PathBuf {
        self.parent.join(&self.leaf)
    }

    pub fn check_stable(&self) -> Result<()> {
        ensure!(
            stamp(&self.file.metadata()?) == stamp(&self.initial),
            "source changed during operation"
        );
        let entry = statat(&self.directory, &self.leaf, AtFlags::SYMLINK_NOFOLLOW)
            .context("source directory entry changed during operation")?;
        ensure!(
            entry.st_ino == self.initial.ino() && entry.st_dev == self.initial.dev(),
            "source directory entry was replaced during operation"
        );
        Ok(())
    }

    pub fn digest(&mut self) -> Result<[u8; 32]> {
        self.file.rewind()?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        let mut total = 0u64;
        loop {
            let count = match self.file.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result.context("cannot read file contents")?,
            };
            if count == 0 {
                break;
            }
            total += count as u64;
            ensure!(total <= self.initial.len(), "source grew during hashing");
            hash.update(&buffer[..count]);
        }
        ensure!(total == self.initial.len(), "incomplete content read");
        self.check_stable()?;
        Ok(hash.finalize().into())
    }

    pub fn read_bounded(mut self, limit: usize, secret: bool) -> Result<Vec<u8>> {
        if secret {
            ensure!(
                self.initial.uid() == rustix::process::geteuid().as_raw()
                    && self.initial.mode() & 0o077 == 0,
                "secret key must be owned by you and have no group/other permissions (chmod 600)"
            );
        }
        ensure!(
            self.initial.len() <= limit as u64,
            "input exceeds {limit}-byte limit"
        );
        let mut bytes = Vec::new();
        (&mut self.file)
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= limit, "input exceeds {limit}-byte limit");
        ensure!(
            bytes.len() as u64 == self.initial.len(),
            "incomplete input read"
        );
        self.check_stable()?;
        Ok(bytes)
    }

    pub fn plan_rename(&self, target: &str) -> Result<PathBuf> {
        ensure!(
            !target.is_empty()
                && target.len() <= 255
                && target != "."
                && target != ".."
                && !target.contains(['/', '\\', '\0']),
            "invalid destination filename"
        );
        writable_parent(&self.directory)?;
        self.check_stable()?;
        let destination = self.parent.join(target);
        // Reject overly long resolved paths even if descriptor-relative syscalls could succeed.
        ensure!(
            destination.as_os_str().len() < 4096,
            "destination path exceeds Linux PATH_MAX"
        );
        match statat(&self.directory, target, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            Ok(_) => anyhow::bail!("destination already exists"),
            Err(e) => return Err(e).context("cannot inspect destination"),
        }
        Ok(destination)
    }

    pub fn rename(self, target: &str, dry_run: bool) -> Result<PathBuf> {
        let destination = self.plan_rename(target)?;
        if !dry_run {
            renameat_with(&self.directory, &self.leaf, &self.directory, target, RenameFlags::NOREPLACE)
                .context("atomic rename failed; destination may exist or filesystem may lack RENAME_NOREPLACE")?;
            // Once rename succeeds, do not report a generic failure that encourages retrying it.
            if let Err(error) = self.directory.sync_all() {
                eprintln!(
                    "nomen: rename completed, but directory durability could not be confirmed: {error}"
                );
            }
        }
        Ok(destination)
    }
}

pub fn private_directory(path: &Path) -> Result<PathBuf> {
    ensure!(path.to_str().is_some(), "store path must be UTF-8");
    let path = path
        .canonicalize()
        .context("store directory must already exist")?;
    ensure!(path.to_str().is_some(), "store path must be UTF-8");
    let directory = File::from(open(
        &path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?);
    writable_parent(&directory)?;
    Ok(path)
}

/// Resolve/preflight an output without creating anything. Publication still uses NOREPLACE.
pub fn new_output_path(path: &Path) -> Result<PathBuf> {
    let (parent, directory, leaf) = parent_handle(path)?;
    writable_parent(&directory)?;
    ensure!(leaf.len() <= 255, "output filename exceeds 255 bytes");
    let resolved = parent.join(&leaf);
    ensure!(
        resolved.as_os_str().len() < 4096,
        "output path exceeds Linux PATH_MAX"
    );
    match statat(&directory, &leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(resolved),
        Ok(_) => anyhow::bail!("output destination already exists"),
        Err(error) => Err(error).context("cannot inspect output destination"),
    }
}

/// Publish a fully written private file atomically; never replace any destination.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let path = new_output_path(path)?;
    let (_, directory, leaf) = parent_handle(&path)?;
    writable_parent(&directory)?;
    let random = random_seed()?;
    let temp_name = format!(".nomen-{}.tmp", hex(&random[..16]));
    let fd = openat(
        &directory,
        &temp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .context("cannot create temporary output")?;
    let mut file = File::from(fd);
    let result = (|| -> Result<()> {
        // An unusually restrictive umask must not create an unusable secret/output.
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes).context("cannot write output")?;
        file.sync_all().context("cannot flush output")?;
        renameat_with(
            &directory,
            &temp_name,
            &directory,
            &leaf,
            RenameFlags::NOREPLACE,
        )
        .context("cannot publish output; destination may already exist")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(&directory, &temp_name, AtFlags::empty());
    }
    if result.is_ok()
        && let Err(error) = directory.sync_all()
    {
        eprintln!(
            "nomen: output published, but directory durability could not be confirmed: {error}"
        );
    }
    result
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
