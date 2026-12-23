// SPDX-License-Identifier: Apache-2.0
//! Платформенная часть std::fs для AID. Абсолютный и относительный
//! пути начинаются от единственной ссылки из стартового сообщения.
#![forbid(unsafe_code)]

use crate::ffi::OsString;
use crate::fmt;
use crate::fs::TryLockError;
use crate::io::{self, BorrowedCursor, ErrorKind, IoSlice, IoSliceMut, SeekFrom};
use crate::path::{Component, Path, PathBuf};
use crate::sync::{Arc, Mutex, MutexGuard};
pub use crate::sys::fs::common::{Dir, ExtraHomeDirs, ExtraMediaDirs};
use crate::sys::{aid::root, time::SystemTime, unsupported};
use aid_abi::file::{self, Kind, Status};
use aidfs_client::{Failure, Info, Open, Reference};

fn error(e: Failure) -> io::Error {
    use aid_abi::Error as Transport;
    let kind = match e {
        Failure::Service(s) => match s {
            Status::Invalid | Status::Range => ErrorKind::InvalidInput,
            Status::Denied => ErrorKind::PermissionDenied,
            Status::Missing => ErrorKind::NotFound,
            Status::Exists => ErrorKind::AlreadyExists,
            Status::Limit => ErrorKind::StorageFull,
            Status::NotDirectory => ErrorKind::NotADirectory,
            Status::IsDirectory => ErrorKind::IsADirectory,
            Status::NotEmpty => ErrorKind::DirectoryNotEmpty,
            Status::Closed => ErrorKind::BrokenPipe,
            Status::Busy => ErrorKind::ResourceBusy,
            Status::Unsupported => ErrorKind::Unsupported,
            Status::Corrupt => ErrorKind::InvalidData,
            Status::Io => ErrorKind::Other,
        },
        Failure::Transport(Transport::AccessDenied) => ErrorKind::PermissionDenied,
        Failure::Transport(Transport::PeerClosed | Transport::InvalidHandle) => {
            ErrorKind::BrokenPipe
        }
        Failure::Transport(Transport::WouldBlock) => ErrorKind::WouldBlock,
        Failure::Transport(Transport::TimedOut) => ErrorKind::TimedOut,
        Failure::Transport(Transport::NoMemory | Transport::NoResources) => ErrorKind::OutOfMemory,
        Failure::BadReply => ErrorKind::InvalidData,
        _ => ErrorKind::Other,
    };
    kind.into()
}

// Path::components отбрасывает завершающие разделители и «/.».
// У обычного файла это не должно превращать запрос каталога в запись.
fn directory_only(p: &Path) -> bool {
    let path = p.as_os_str().as_encoded_bytes();
    path.ends_with(b"/") || path.ends_with(b"/.")
}

fn relative(p: &Path) -> io::Result<String> {
    if p.as_os_str().is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    let mut name = String::new();
    let mut depth = 0;
    for part in p.components() {
        match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(s) => {
                let text = s.to_str().ok_or(ErrorKind::InvalidInput)?;
                file::name(text.as_bytes()).map_err(|_| ErrorKind::InvalidInput)?;
                depth += 1;
                if depth > 64 {
                    return Err(ErrorKind::InvalidInput.into());
                }
                if !name.is_empty() {
                    name.push('/');
                }
                name.push_str(text);
            }
            _ => return Err(ErrorKind::PermissionDenied.into()),
        }
    }
    Ok(name)
}

fn reference(name: &str, mask: u32) -> io::Result<Reference> {
    let handle = root()?;
    if name.is_empty() {
        handle.restrict(mask)
    } else {
        handle.resolve(name, mask)
    }
    .map_err(error)
}

fn parent(name: &str, mask: u32) -> io::Result<(Open, &str)> {
    if name.is_empty() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let (path, leaf) = name.rsplit_once('/').unwrap_or(("", name));
    let dir = if path.is_empty() {
        root()?.open()
    } else {
        reference(path, mask)?.open()
    }
    .map_err(error)?;
    Ok((dir, leaf))
}

#[derive(Clone, Debug)]
pub struct FileAttr {
    info: Info,
    readonly: bool,
}
impl FileAttr {
    fn new(info: Info) -> io::Result<Self> {
        // У протокола нет битов POSIX. Отражаем разрешение записи
        // в выданной области, сохраняя различие между отказом и ошибкой IPC.
        let readonly = match root()?.restrict(file::WRITE) {
            Ok(_) => false,
            Err(Failure::Service(Status::Denied)) => true,
            Err(other) => return Err(error(other)),
        };
        Ok(Self { info, readonly })
    }
    pub fn size(&self) -> u64 {
        self.info.size
    }
    pub fn perm(&self) -> FilePermissions {
        FilePermissions(self.readonly)
    }
    pub fn file_type(&self) -> FileType {
        FileType(self.info.kind == Kind::Directory)
    }
    pub fn modified(&self) -> io::Result<SystemTime> {
        unsupported()
    }
    pub fn created(&self) -> io::Result<SystemTime> {
        unsupported()
    }
    pub fn accessed(&self) -> io::Result<SystemTime> {
        unsupported()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileType(bool);
impl FileType {
    pub fn is_dir(&self) -> bool {
        self.0
    }
    pub fn is_file(&self) -> bool {
        !self.0
    }
    pub fn is_symlink(&self) -> bool {
        false
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilePermissions(bool);
impl FilePermissions {
    pub fn readonly(&self) -> bool {
        self.0
    }
    pub fn set_readonly(&mut self, readonly: bool) {
        self.0 = readonly;
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FileTimes;
impl FileTimes {
    pub fn set_accessed(&mut self, _: SystemTime) {}
    pub fn set_modified(&mut self, _: SystemTime) {}
}

#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    create: bool,
    create_new: bool,
    truncate: bool,
    pub(super) nofollow: bool,
}
impl OpenOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn read(&mut self, v: bool) {
        self.read = v;
    }
    pub fn write(&mut self, v: bool) {
        self.write = v;
    }
    pub fn append(&mut self, v: bool) {
        self.append = v;
    }
    pub fn create(&mut self, v: bool) {
        self.create = v;
    }
    pub fn create_new(&mut self, v: bool) {
        self.create_new = v;
    }
    pub fn truncate(&mut self, v: bool) {
        self.truncate = v;
    }
    pub fn nofollow(&mut self, v: bool) {
        self.nofollow = v;
    }
    fn rights(&self) -> io::Result<u32> {
        if (!self.write
            && !self.append
            && (!self.read || self.create || self.create_new || self.truncate))
            || self.append && self.truncate && !self.create_new
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut r = file::META_READ;
        if self.read {
            r |= file::READ;
        }
        if self.write || self.append {
            r |= file::WRITE | file::RESIZE;
        }
        if self.append {
            r |= file::APPEND;
        }
        Ok(r)
    }
}

struct Description {
    channel: Open,
    pos: u64,
}
#[derive(Clone)]
pub struct File {
    inner: Arc<Mutex<Description>>,
    append: bool,
    readable: bool,
    writable: bool,
}
impl fmt::Debug for File {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            .field("read", &self.readable)
            .field("write", &self.writable)
            .field("append", &self.append)
            .finish_non_exhaustive()
    }
}

impl File {
    pub fn open(path: &Path, opts: &OpenOptions) -> io::Result<Self> {
        let name = relative(path)?;
        if name.is_empty() {
            return Err(ErrorKind::IsADirectory.into());
        }
        if directory_only(path) {
            stat(path)?;
            return Err(ErrorKind::IsADirectory.into());
        }
        let rights = opts.rights()?;
        let (mut dir, base) = parent(
            &name,
            file::LOOKUP
                | rights
                | if opts.create || opts.create_new {
                    file::CREATE
                } else {
                    0
                },
        )?;
        let file_ref = if opts.create_new {
            dir.create(base, Kind::File, rights)
        } else {
            match dir.lookup(base, rights) {
                Err(Failure::Service(Status::Missing)) if opts.create => {
                    match dir.create(base, Kind::File, rights) {
                        Err(Failure::Service(Status::Exists)) => dir.lookup(base, rights),
                        other => other,
                    }
                }
                r => r,
            }
        }
        .map_err(error)?;
        drop(dir);
        let mut channel = file_ref.open().map_err(error)?;
        if channel.info().map_err(error)?.kind == Kind::Directory {
            return Err(ErrorKind::IsADirectory.into());
        }
        if opts.truncate && !opts.create_new {
            channel.resize(0).map_err(error)?;
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(Description { channel, pos: 0 })),
            append: opts.append,
            readable: opts.read,
            writable: opts.write || opts.append,
        })
    }

    fn state(&self) -> io::Result<MutexGuard<'_, Description>> {
        self.inner.lock().map_err(|_| ErrorKind::Other.into())
    }
    pub fn duplicate(&self) -> io::Result<File> {
        Ok(self.clone())
    }
    pub fn file_attr(&self) -> io::Result<FileAttr> {
        FileAttr::new(self.state()?.channel.info().map_err(error)?)
    }
    pub fn read(&self, out: &mut [u8]) -> io::Result<usize> {
        if !self.readable {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if out.is_empty() {
            return Ok(0);
        }
        let mut s = self.state()?;
        let offset = s.pos;
        let size = out.len().min(file::INLINE);
        let read = s.channel.read_at(offset, &mut out[..size]).map_err(error)?;
        s.pos = offset
            .checked_add(read as u64)
            .ok_or(ErrorKind::InvalidInput)?;
        Ok(read)
    }
    pub fn read_buf(&self, mut cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        let mut buf = [0; 1024];
        let size = cursor.capacity().min(buf.len());
        let n = self.read(&mut buf[..size])?;
        cursor.append(&buf[..n]);
        Ok(())
    }
    pub fn is_read_vectored(&self) -> bool {
        false
    }
    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        match bufs.iter_mut().find(|b| !b.is_empty()) {
            Some(b) => self.read(b),
            None => self.read(&mut []),
        }
    }
    pub fn is_write_vectored(&self) -> bool {
        false
    }
    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match bufs.iter().find(|b| !b.is_empty()) {
            Some(b) => self.write(b),
            None => self.write(&[]),
        }
    }
    pub fn write(&self, data: &[u8]) -> io::Result<usize> {
        if !self.writable {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if data.is_empty() {
            return Ok(0);
        }
        let data = &data[..data.len().min(file::INLINE)];
        let mut s = self.state()?;
        let pos = if self.append {
            s.channel.append(data).map_err(error)?
        } else {
            let offset = s.pos;
            s.channel.write_at(offset, data).map_err(error)?;
            offset
        };
        s.pos = pos
            .checked_add(data.len() as u64)
            .ok_or(ErrorKind::InvalidInput)?;
        Ok(data.len())
    }
    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64> {
        let mut s = self.state()?;
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(delta) => s.pos.checked_add_signed(delta),
            SeekFrom::End(delta) => s
                .channel
                .info()
                .map_err(error)?
                .size
                .checked_add_signed(delta),
        }
        .ok_or(ErrorKind::InvalidInput)?;
        s.pos = next;
        Ok(next)
    }
    pub fn tell(&self) -> io::Result<u64> {
        Ok(self.state()?.pos)
    }
    pub fn truncate(&self, n: u64) -> io::Result<()> {
        if !self.writable {
            return Err(ErrorKind::PermissionDenied.into());
        }
        self.state()?.channel.resize(n).map_err(error)
    }
    pub fn size(&self) -> Option<io::Result<u64>> {
        Some(self.file_attr().map(|m| m.size()))
    }
    pub fn fsync(&self) -> io::Result<()> {
        self.state()?.channel.sync().map_err(error)
    }
    pub fn datasync(&self) -> io::Result<()> {
        self.fsync()
    }
    pub fn flush(&self) -> io::Result<()> {
        Ok(())
    }
    pub fn lock(&self) -> io::Result<()> {
        unsupported()
    }
    pub fn lock_shared(&self) -> io::Result<()> {
        unsupported()
    }
    pub fn try_lock(&self) -> Result<(), TryLockError> {
        Err(TryLockError::Error(ErrorKind::Unsupported.into()))
    }
    pub fn try_lock_shared(&self) -> Result<(), TryLockError> {
        self.try_lock()
    }
    pub fn unlock(&self) -> io::Result<()> {
        unsupported()
    }
    pub fn set_permissions(&self, _: FilePermissions) -> io::Result<()> {
        unsupported()
    }
    pub fn set_times(&self, _: FileTimes) -> io::Result<()> {
        unsupported()
    }
}

#[derive(Debug)]
pub struct DirBuilder;
impl DirBuilder {
    pub fn new() -> Self {
        Self
    }
    pub fn mkdir(&self, path: &Path) -> io::Result<()> {
        let path = relative(path)?;
        if path.is_empty() {
            return Err(ErrorKind::AlreadyExists.into());
        }
        let (mut dir, name) = parent(&path, file::CREATE | file::META_READ)?;
        dir.create(name, Kind::Directory, file::META_READ)
            .map(drop)
            .map_err(error)
    }
}

pub struct ReadDir {
    channel: Open,
    path: PathBuf,
    cursor: u64,
    exhausted: bool,
}

impl fmt::Debug for ReadDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ReadDir").field(&self.path).finish()
    }
}

impl ReadDir {
    pub fn dir(&self) -> io::Result<Dir> {
        Dir::open_for_traversal(&self.path)
    }
}
impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.exhausted {
            return None;
        }
        self.exhausted = true;
        let mut buf = [0; file::NAME];
        let (cursor, kind, name) = match self.channel.enumerate(self.cursor, &mut buf) {
            Err(e) => return Some(Err(error(e))),
            Ok(None) => return None,
            Ok(Some(entry)) => entry,
        };
        if cursor <= self.cursor || file::name(name.as_bytes()).is_err() {
            return Some(Err(ErrorKind::InvalidData.into()));
        }
        self.cursor = cursor;
        self.exhausted = false;
        Some(Ok(DirEntry {
            path: self.path.join(name),
            name: name.into(),
            kind: FileType(kind == Kind::Directory),
        }))
    }
}
pub struct DirEntry {
    path: PathBuf,
    name: OsString,
    kind: FileType,
}
impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }
    pub fn file_name(&self) -> OsString {
        self.name.clone()
    }
    pub fn file_type(&self) -> io::Result<FileType> {
        Ok(self.kind)
    }
    pub fn metadata(&self) -> io::Result<FileAttr> {
        stat(&self.path)
    }
}

pub fn readdir(path: &Path) -> io::Result<ReadDir> {
    let name = relative(path)?;
    let dir = reference(&name, file::ENUMERATE | file::META_READ)?;
    if dir.info().map_err(error)?.kind != Kind::Directory {
        return Err(ErrorKind::NotADirectory.into());
    }
    Ok(ReadDir {
        channel: dir.open().map_err(error)?,
        path: path.into(),
        cursor: 0,
        exhausted: false,
    })
}
pub fn stat(path: &Path) -> io::Result<FileAttr> {
    let r = reference(&relative(path)?, file::META_READ)?;
    let info = r.info().map_err(error)?;
    if directory_only(path) && info.kind != Kind::Directory {
        return Err(ErrorKind::NotADirectory.into());
    }
    FileAttr::new(info)
}
pub fn lstat(path: &Path) -> io::Result<FileAttr> {
    stat(path)
}
pub fn exists(path: &Path) -> io::Result<bool> {
    match stat(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
pub fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    stat(path)?;
    Ok(Path::new("/").join(relative(path)?))
}
fn remove(path: &Path, directory: bool) -> io::Result<()> {
    let with_slash = directory_only(path);
    let path = relative(path)?;
    let (mut dir, name) = parent(&path, file::LOOKUP | file::META_READ | file::REMOVE)?;
    let attr = dir
        .lookup(name, file::META_READ)
        .map_err(error)?
        .info()
        .map_err(error)?;
    if with_slash && attr.kind != Kind::Directory {
        return Err(ErrorKind::NotADirectory.into());
    }
    if directory != (attr.kind == Kind::Directory) {
        return Err(if directory {
            ErrorKind::NotADirectory
        } else {
            ErrorKind::IsADirectory
        }
        .into());
    }
    dir.remove(name).map_err(error)
}
pub fn unlink(path: &Path) -> io::Result<()> {
    remove(path, false)
}
pub fn rmdir(path: &Path) -> io::Result<()> {
    remove(path, true)
}
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let a = relative(from)?;
    let b = relative(to)?;
    if a.is_empty() || b.is_empty() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    if (directory_only(from) || directory_only(to)) && !stat(from)?.file_type().is_dir() {
        return Err(ErrorKind::NotADirectory.into());
    }
    let split = |s: &str| s.rfind('/');
    let ai = split(&a).map_or(0, |i| i + 1);
    let bi = split(&b).map_or(0, |i| i + 1);
    if a[..ai] != b[..bi] {
        return Err(ErrorKind::CrossesDevices.into());
    }
    let (mut d, old) = parent(&a, file::RENAME)?;
    d.rename(old, &b[bi..]).map_err(error)
}
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    rename(from, to)
}
pub fn remove_dir_all(path: &Path) -> io::Result<()> {
    if !stat(path)?.file_type().is_dir() {
        return Err(ErrorKind::NotADirectory.into());
    }
    if relative(path)?.is_empty() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut list = vec![(path.to_owned(), false)];
    while let Some((p, visited)) = list.pop() {
        if visited {
            rmdir(&p)?;
            continue;
        }
        let children = readdir(&p)?;
        list.push((p, true));
        for child in children {
            let child = child?;
            if child.kind.is_dir() {
                list.push((child.path, false));
            } else {
                unlink(&child.path)?;
            }
        }
    }
    Ok(())
}
pub fn copy(from: &Path, to: &Path) -> io::Result<u64> {
    let mut input = crate::fs::File::open(from)?;
    let mut output = crate::fs::File::create(to)?;
    io::copy(&mut input, &mut output)
}
pub fn readlink(_: &Path) -> io::Result<PathBuf> {
    unsupported()
}
pub fn symlink(_: &Path, _: &Path) -> io::Result<()> {
    unsupported()
}
pub fn link(_: &Path, _: &Path) -> io::Result<()> {
    unsupported()
}
pub fn set_perm(_: &Path, _: FilePermissions) -> io::Result<()> {
    unsupported()
}
pub fn set_perm_nofollow(_: &Path, _: FilePermissions) -> io::Result<()> {
    unsupported()
}
pub fn set_times(_: &Path, _: FileTimes) -> io::Result<()> {
    unsupported()
}
pub fn set_times_nofollow(_: &Path, _: FileTimes) -> io::Result<()> {
    unsupported()
}
