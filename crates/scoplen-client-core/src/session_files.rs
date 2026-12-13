// SPDX-License-Identifier: Apache-2.0

//! Bounded SFTP file access on the authenticated connection of a live terminal.

use std::ffi::OsStr;
use std::future::Future;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use scoplen_ssh::{
    SftpAttributes, SftpChannelError, SftpError, SftpPacket, SftpSession, SftpTransferProgress,
};
use serde::Serialize;
use specta::Type;
use tokio::fs::File;
use tokio::sync::watch;
use uuid::Uuid;

use crate::connection::{SshConnection, SshConnectionError};

pub(crate) mod directory_copy;
pub(crate) mod directory_sync;
pub(crate) mod downloads;
mod preview;
pub(crate) mod uploads;
pub(crate) use downloads::{
    DownloadCheckpoint, DownloadExecution, DownloadInput, continue_download, prepare_download,
};
pub(crate) use preview::preview_file;
pub use preview::{RemoteTextPreview, RemoteTextPreviewIssue};
pub(crate) use uploads::{UploadCheckpoint, UploadExecution, UploadInput, transfer_upload};

const MAX_REMOTE_PATH: usize = 4096;
const MAX_DIRECTORY_ENTRIES: usize = 1024;
const MAX_DIRECTORY_BYTES: usize = 1024 * 1024;
const MAX_DIRECTORY_BATCHES: usize = 256;
const MAX_DISPLAY_CHARS: usize = 128;
const SFTP_PIPELINE: usize = 4;
const READ_CHUNK: u32 = 32 * 1024;
const WRITE_CHUNK: u32 = 32 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
const EXCLUSIVE_WRITE_OPEN: u32 = 2 | 8 | 32; // SFTP v3 WRITE | CREAT | EXCL.
const SFTP_BROWSE_START_TIMEOUT: Duration = Duration::from_secs(10);
const SFTP_STEP_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(20);
const REGULAR_FILE: u32 = 0o100000;
const DIRECTORY: u32 = 0o040000;
const FILE_TYPE_MASK: u32 = 0o170000;

/// One remote name keeps its original bytes apart from display text.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFileEntry {
    /// Bounded display text; the original name remains in `path`.
    pub name: String,
    /// Opaque remote bytes used for subsequent file requests.
    pub path: Vec<u8>,
    /// Entry type reported by the remote server.
    pub kind: RemoteFileKind,
    /// Decimal text preserves the full SFTP 64-bit size in JavaScript.
    pub size_bytes: Option<String>,
}

/// File types supported by the first session Files surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum RemoteFileKind {
    /// A regular file eligible for download.
    File,
    /// A directory eligible for browsing.
    Directory,
    /// An unrecognized type, including symbolic links.
    Other,
}

/// One bounded listing from the current authenticated SSH connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirectory {
    /// Entries safe to render or submit using their opaque paths.
    pub entries: Vec<RemoteFileEntry>,
}

/// Data transfer is complete only after a separate file publication step succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SessionFileTransferPhase {
    /// Contiguous bytes are moving through the temporary local or remote file.
    Transferring,
    /// All bytes moved; final verification and save are still pending.
    Finalizing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FileTransferProgress {
    pub transferred: u64,
    pub total: Option<u64>,
    pub phase: SessionFileTransferPhase,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum TransferControl {
    Run,
    Pause,
    Cancel,
}

async fn transfer_controlled<T>(
    control: &mut watch::Receiver<TransferControl>,
    work: impl Future<Output = Result<T, FileAccessError>>,
) -> Result<T, FileAccessError> {
    tokio::pin!(work);
    loop {
        if *control.borrow() == TransferControl::Cancel {
            return Err(FileAccessError::Cancelled);
        }
        tokio::select! {
            biased;
            result = &mut work => return result,
            changed = control.changed() => {
                if changed.is_err() { return Err(FileAccessError::Cancelled); }
            }
        }
    }
}

struct TransferReporter<'a, F> {
    notify: &'a mut F,
    last_emit: Option<Instant>,
    last_transferred: Option<u64>,
}

impl<'a, F: FnMut(FileTransferProgress)> TransferReporter<'a, F> {
    fn new(notify: &'a mut F) -> Self {
        Self { notify, last_emit: None, last_transferred: None }
    }

    fn transferring(&mut self, progress: SftpTransferProgress) {
        let now = Instant::now();
        let complete = progress.total.is_some_and(|total| progress.transferred == total);
        let due = self
            .last_emit
            .is_none_or(|last| now.saturating_duration_since(last) >= PROGRESS_INTERVAL);
        if self.last_transferred != Some(progress.transferred) && (due || complete) {
            (self.notify)(FileTransferProgress {
                transferred: progress.transferred,
                total: progress.total,
                phase: SessionFileTransferPhase::Transferring,
            });
            self.last_transferred = Some(progress.transferred);
            self.last_emit = Some(now);
        }
    }

    fn finalizing(&mut self, transferred: u64, total: u64) {
        (self.notify)(FileTransferProgress {
            transferred,
            total: Some(total),
            phase: SessionFileTransferPhase::Finalizing,
        });
    }

    fn checkpoint(&mut self, transferred: u64, total: u64) {
        (self.notify)(FileTransferProgress {
            transferred,
            total: Some(total),
            phase: SessionFileTransferPhase::Transferring,
        });
        self.last_transferred = Some(transferred);
        self.last_emit = Some(Instant::now());
    }
}

/// The result of one native, terminal-owned upload intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SessionUploadStatus {
    /// The server acknowledged publication of the complete file.
    Saved,
    /// The person cancelled before publication began.
    Cancelled,
    /// Safe replacement is unavailable for an existing target.
    Unsupported,
    /// The target changed after preflight; no replacement was attempted.
    Conflict,
    /// Publication began, but the final acknowledgement was lost.
    Unknown,
    /// Upload failed before publication or received an explicit refusal.
    Failed,
}

/// The result of one native, terminal-owned download intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SessionDownloadStatus {
    /// The complete file replaced the selected local destination.
    Saved,
    /// The person cancelled before the local commit began.
    Cancelled,
    /// The selected local destination changed before publication.
    Conflict,
    /// The local commit began, but its result was lost.
    Unknown,
    /// The transfer or local commit failed with a known result.
    Failed,
}

/// A download is saved only after its local rename returns successfully.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SessionDownloadResult {
    /// Whether the local destination was saved, untouched, or has an unknown final state.
    pub status: SessionDownloadStatus,
    /// A bounded operational detail; the interface uses localized status text.
    pub message: Option<String>,
}

impl SessionDownloadResult {
    pub(crate) fn new(status: SessionDownloadStatus, message: Option<String>) -> Self {
        Self { status, message }
    }
}

/// The outcome of one terminal-owned remote file change.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum SessionFileMutationStatus {
    /// The server acknowledged the change.
    Saved,
    /// The person cancelled before the request was sent.
    Cancelled,
    /// The selected entry type cannot be changed by this action.
    Unsupported,
    /// The source or destination changed before the request was sent.
    Conflict,
    /// The request might have run, but its acknowledgement was lost.
    Unknown,
    /// The server refused the change or preparation failed.
    Failed,
}

/// A file change never retries an unknown remote result automatically.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SessionFileMutationResult {
    /// The acknowledged or uncertain outcome.
    pub status: SessionFileMutationStatus,
    /// A bounded operational detail for diagnostics.
    pub message: Option<String>,
}

impl SessionFileMutationResult {
    pub(crate) fn new(status: SessionFileMutationStatus, message: Option<String>) -> Self {
        Self { status, message }
    }

    pub(crate) fn from_error(error: FileAccessError) -> Self {
        let status = match error {
            FileAccessError::Cancelled => SessionFileMutationStatus::Cancelled,
            FileAccessError::Conflict => SessionFileMutationStatus::Conflict,
            FileAccessError::UnsupportedEntry => SessionFileMutationStatus::Unsupported,
            FileAccessError::PublicationUnknown => SessionFileMutationStatus::Unknown,
            _ => SessionFileMutationStatus::Failed,
        };
        Self::new(status, Some(error.to_string()))
    }
}

/// A path-bounded action on one immediate child of the visible directory.
#[derive(Clone)]
pub(crate) enum RemoteMutation {
    CreateDirectory { directory: Vec<u8>, target: Vec<u8> },
    RenameEntry { directory: Vec<u8>, source: Vec<u8>, target: Vec<u8> },
    DeleteEntry { directory: Vec<u8>, source: Vec<u8> },
}

impl RemoteMutation {
    pub(crate) fn create_directory(
        directory: Vec<u8>,
        name: &str,
    ) -> Result<Self, FileAccessError> {
        validate_path(&directory)?;
        let target = child_path(&directory, name.as_bytes())?;
        Ok(Self::CreateDirectory { directory, target })
    }

    pub(crate) fn rename_entry(
        directory: Vec<u8>,
        entry: Vec<u8>,
        new_name: &str,
    ) -> Result<Self, FileAccessError> {
        validate_child(&directory, &entry)?;
        let target = child_path(&directory, new_name.as_bytes())?;
        if target == entry {
            return Err(FileAccessError::Conflict);
        }
        Ok(Self::RenameEntry { directory, source: entry, target })
    }

    pub(crate) fn delete_entry(
        directory: Vec<u8>,
        entry: Vec<u8>,
    ) -> Result<Self, FileAccessError> {
        validate_child(&directory, &entry)?;
        Ok(Self::DeleteEntry { directory, source: entry })
    }

    fn directory(&self) -> &[u8] {
        match self {
            Self::CreateDirectory { directory, .. }
            | Self::RenameEntry { directory, .. }
            | Self::DeleteEntry { directory, .. } => directory,
        }
    }

    fn source(&self) -> Option<&[u8]> {
        match self {
            Self::CreateDirectory { .. } => None,
            Self::RenameEntry { source, .. } | Self::DeleteEntry { source, .. } => Some(source),
        }
    }

    fn target(&self) -> Option<&[u8]> {
        match self {
            Self::CreateDirectory { target, .. } | Self::RenameEntry { target, .. } => Some(target),
            Self::DeleteEntry { .. } => None,
        }
    }

    pub(crate) fn display_name(&self) -> Option<String> {
        self.source().map(|source| {
            display_name(source.rsplit(|byte| *byte == b'/').next().unwrap_or_default())
        })
    }
}

pub(crate) struct MutationPreflight {
    pub(crate) directory_attributes: SftpAttributes,
    pub(crate) source_attributes: Option<SftpAttributes>,
    pub source_kind: Option<RemoteFileKind>,
}

/// A lost publish acknowledgement must never be presented as a retryable failure.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SessionUploadResult {
    /// Whether the target was saved, untouched, or has an unknown final state.
    pub status: SessionUploadStatus,
    /// A bounded operational detail; the interface uses localized status text.
    pub message: Option<String>,
    /// A private remote staging file might remain after interrupted cleanup.
    pub staging_may_remain: bool,
}

impl SessionUploadResult {
    pub(crate) fn new(
        status: SessionUploadStatus,
        message: Option<String>,
        staging_may_remain: bool,
    ) -> Self {
        Self { status, message, staging_may_remain }
    }
}

/// State retained across worker loss so the caller can distinguish uncertain publication.
#[derive(Default)]
pub(crate) struct UploadState {
    pub effect_started: AtomicBool,
    pub staging_may_remain: AtomicBool,
}

pub(crate) struct UploadSource {
    file: File,
    name: Vec<u8>,
    size: u64,
    modified: Option<std::time::SystemTime>,
}

impl UploadSource {
    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) async fn check_current(&self) -> Result<(), FileAccessError> {
        let metadata = self.file.metadata().await.map_err(FileAccessError::LocalSourceIo)?;
        if !metadata.is_file()
            || metadata.len() != self.size
            || self.modified.is_some_and(|time| metadata.modified().ok() != Some(time))
        {
            return Err(FileAccessError::SourceChanged);
        }
        Ok(())
    }

    pub(crate) fn target(&self, directory: &[u8]) -> Result<Vec<u8>, FileAccessError> {
        child_path(directory, &self.name)
    }

    pub(crate) fn display_name(&self) -> String {
        display_name(&self.name)
    }
}

#[derive(Debug)]
pub(crate) struct UploadPreflight {
    pub target_attributes: Option<SftpAttributes>,
    pub replacement_supported: bool,
}

/// Errors at the boundary of one terminal-owned SFTP request.
#[derive(Debug, thiserror::Error)]
pub enum FileAccessError {
    /// The remote path is empty, over limit, or contains a null byte.
    #[error("the selected remote path is invalid or too long")]
    InvalidPath,
    /// The listing exceeded its entry limit.
    #[error("this directory has too many entries to display")]
    TooManyEntries,
    /// The listing exceeded its metadata byte limit.
    #[error("this directory contains too much file metadata to display")]
    TooMuchMetadata,
    /// The remote server did not complete a bounded listing.
    #[error("the remote directory listing did not finish; try again")]
    ListingIncomplete,
    /// The opened handle is not a regular file.
    #[error("the selected remote item is not a regular file")]
    NotRegularFile,
    /// The remote server did not report the opened file's size.
    #[error("the SSH server did not provide a file size for this download")]
    MissingFileSize,
    /// The bytes or size changed during transfer.
    #[error("the remote file changed while it was being downloaded; try again")]
    FileChanged,
    /// Preview requires a complete file within its fixed byte limit.
    #[error("this file is too large to preview; download it instead")]
    PreviewTooLarge,
    /// Preview accepts only strict UTF-8 without non-text control characters.
    #[error("this file is not supported UTF-8 text; download it instead")]
    PreviewNotText,
    /// The remote server returned a non-success SFTP status.
    #[error("the SSH server refused the file operation (status {0})")]
    RemoteStatus(u32),
    /// The SFTP response type did not match the request.
    #[error("the SSH server returned an unexpected file response")]
    UnexpectedResponse,
    /// The native picker returned a location that cannot hold a file.
    #[error("the selected local destination is invalid")]
    InvalidDestination,
    /// The selected path is not a regular local file.
    #[error("choose one regular local file to upload")]
    InvalidSource,
    /// Reading the chosen local source failed.
    #[error("the selected local file could not be read: {0}")]
    LocalSourceIo(std::io::Error),
    /// The opened local source changed before publication.
    #[error("the selected local file changed during upload; choose it again")]
    SourceChanged,
    /// The remote server did not confirm private ordinary staging.
    #[error("the SSH server did not create a private regular upload staging file")]
    UnsafeStaging,
    /// A transfer was cancelled before publication.
    #[error("the file operation was cancelled")]
    Cancelled,
    /// The remote target changed during upload.
    #[error("the remote target changed; refresh Files before trying again")]
    Conflict,
    /// An existing target cannot be replaced atomically on this server.
    #[error("this SSH server cannot safely replace the existing remote file")]
    ReplacementUnsupported,
    /// The remote entry is a link or another unsupported file type.
    #[error("only ordinary files and directories can be changed")]
    UnsupportedEntry,
    /// The remote effect may have happened, but its response was lost.
    #[error("the remote file result is unknown; refresh the directory before deciding what to do")]
    PublicationUnknown,
    /// The owning terminal transport ended before local commit.
    #[error("this connection ended before the file could be saved")]
    ConnectionEnded,
    /// An SFTP step or transfer did not progress by its deadline.
    #[error("the SSH file operation stopped responding; try again")]
    Timeout,
    /// The SFTP channel did not finish starting before a directory read.
    #[error("the SSH file service did not respond during startup")]
    BrowseStartTimeout,
    /// The SFTP channel or its handshake was refused or failed.
    #[error("the SSH file service could not start: {0}")]
    BrowseStart(#[source] SftpChannelError),
    /// A local filesystem step failed.
    #[error("the local file could not be saved: {0}")]
    LocalIo(#[from] std::io::Error),
    /// The authenticated SSH connection was unavailable.
    #[error("{0}")]
    Connection(#[from] SshConnectionError),
    /// SFTP channel or transfer processing failed.
    #[error("the file transfer failed: {0}")]
    Sftp(#[from] SftpChannelError),
    /// The local SFTP request could not be encoded.
    #[error("the SSH file request is invalid: {0}")]
    Request(#[from] SftpError),
}

pub(crate) fn validate_path(path: &[u8]) -> Result<&[u8], FileAccessError> {
    if path.is_empty() || path.len() > MAX_REMOTE_PATH || path.contains(&0) {
        return Err(FileAccessError::InvalidPath);
    }
    Ok(path)
}

pub(crate) fn display_name(name: &[u8]) -> String {
    display_bytes(name, MAX_DISPLAY_CHARS)
}

pub(crate) fn display_remote_path(path: &[u8]) -> String {
    display_bytes(path, MAX_REMOTE_PATH)
}

fn display_bytes(name: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(name);
    let mut chars = text.chars();
    let mut shown = String::new();
    for character in chars.by_ref().take(limit) {
        shown.push(
            if character.is_control()
                || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                '\u{fffd}'
            } else {
                character
            },
        );
    }
    if chars.next().is_some() {
        shown.push('…');
    }
    shown
}

fn child_path(parent: &[u8], name: &[u8]) -> Result<Vec<u8>, FileAccessError> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0)
    {
        return Err(FileAccessError::InvalidPath);
    }
    let mut path = Vec::with_capacity(parent.len() + name.len() + 1);
    path.extend_from_slice(parent);
    if !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    validate_path(&path)?;
    Ok(path)
}

fn validate_child(directory: &[u8], entry: &[u8]) -> Result<(), FileAccessError> {
    validate_path(directory)?;
    validate_path(entry)?;
    let name = entry.rsplit(|byte| *byte == b'/').next().ok_or(FileAccessError::InvalidPath)?;
    if child_path(directory, name)? != entry {
        return Err(FileAccessError::InvalidPath);
    }
    Ok(())
}

fn kind(attributes: &SftpAttributes) -> RemoteFileKind {
    match attributes.permissions.map(|permissions| permissions & FILE_TYPE_MASK) {
        Some(REGULAR_FILE) => RemoteFileKind::File,
        Some(DIRECTORY) => RemoteFileKind::Directory,
        _ => RemoteFileKind::Other,
    }
}

pub(crate) fn is_regular_upload_target(attributes: &SftpAttributes) -> bool {
    kind(attributes) == RemoteFileKind::File
}

async fn response(
    session: &mut SftpSession,
    request: SftpPacket,
) -> Result<SftpPacket, FileAccessError> {
    let response = tokio::time::timeout(SFTP_STEP_TIMEOUT, async {
        session.send_request(&request).await?;
        session.read_response().await
    })
    .await
    .map_err(|_| FileAccessError::Timeout)??;
    match response {
        SftpPacket::Status { code, .. } if code != 0 => Err(FileAccessError::RemoteStatus(code)),
        other => Ok(other),
    }
}

async fn close_handle(session: &mut SftpSession, handle: Vec<u8>) -> Result<(), FileAccessError> {
    let request = session.client_mut().close(handle)?;
    match response(session, request).await? {
        SftpPacket::Status { code: 0, .. } => Ok(()),
        _ => Err(FileAccessError::UnexpectedResponse),
    }
}

async fn transfer_with_stall_limit<T>(
    transfer: impl Future<Output = Result<T, SftpChannelError>>,
    started: Instant,
    last_progress: &AtomicU64,
    limit: Duration,
) -> Result<T, FileAccessError> {
    let watchdog = async {
        loop {
            tokio::time::sleep(limit.min(Duration::from_secs(1))).await;
            let elapsed = started.elapsed().as_millis();
            if elapsed.saturating_sub(u128::from(last_progress.load(Ordering::Relaxed)))
                >= limit.as_millis()
            {
                break;
            }
        }
    };
    tokio::select! {
        result = transfer => Ok(result?),
        _ = watchdog => Err(FileAccessError::Timeout),
    }
}

fn upload_name(name: &OsStr) -> Result<Vec<u8>, FileAccessError> {
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt as _;
        name.as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let bytes = name.to_str().ok_or(FileAccessError::InvalidSource)?.as_bytes().to_vec();
    if bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
    {
        return Err(FileAccessError::InvalidSource);
    }
    Ok(bytes)
}

/// Retain one ordinary source handle without following a final Unix link or Windows reparse point.
/// Ancestors are resolved normally; retaining the handle does not exclude later writes.
pub(crate) async fn open_upload_source(path: &Path) -> Result<UploadSource, FileAccessError> {
    let name = upload_name(path.file_name().ok_or(FileAccessError::InvalidSource)?)?;
    let initial =
        tokio::fs::symlink_metadata(path).await.map_err(FileAccessError::LocalSourceIo)?;
    if !initial.is_file() {
        return Err(FileAccessError::InvalidSource);
    }
    open_upload_source_after_preflight(path, name).await
}

/// Admit the current editor save while retaining ordinary upload handle semantics.
pub(crate) async fn open_editor_upload_source(
    path: &Path,
) -> Result<UploadSource, FileAccessError> {
    let mut source = open_upload_source(path).await?;
    validate_editor_text(&mut source.file).await?;
    source.check_current().await?;
    Ok(source)
}

async fn validate_editor_text(file: &mut File) -> Result<(), FileAccessError> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    if file.metadata().await?.len() > preview::MAX_PREVIEW_BYTES as u64 {
        return Err(FileAccessError::PreviewTooLarge);
    }
    file.seek(std::io::SeekFrom::Start(0)).await?;
    let mut bytes = Vec::new();
    (&mut *file).take(preview::MAX_PREVIEW_BYTES as u64 + 1).read_to_end(&mut bytes).await?;
    preview::text(bytes)?;
    file.seek(std::io::SeekFrom::Start(0)).await?;
    Ok(())
}

async fn open_upload_source_after_preflight(
    path: &Path,
    name: Vec<u8>,
) -> Result<UploadSource, FileAccessError> {
    #[cfg(any(unix, windows))]
    let file = {
        let path = path.to_path_buf();
        let opened = tokio::task::spawn_blocking(move || {
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt as _;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            options.open(path)
        })
        .await
        .map_err(|_| FileAccessError::InvalidSource)?
        .map_err(FileAccessError::LocalSourceIo)?;
        File::from_std(opened)
    };
    #[cfg(not(any(unix, windows)))]
    let file = File::open(path).await.map_err(FileAccessError::LocalSourceIo)?;
    let metadata = file.metadata().await.map_err(FileAccessError::LocalSourceIo)?;
    if !metadata.is_file() {
        return Err(FileAccessError::InvalidSource);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(FileAccessError::InvalidSource);
        }
    }
    Ok(UploadSource { file, name, size: metadata.len(), modified: metadata.modified().ok() })
}

async fn inspect_target(
    session: &mut SftpSession,
    target: &[u8],
) -> Result<Option<SftpAttributes>, FileAccessError> {
    let request = session.client_mut().lstat(target.to_vec())?;
    match response(session, request).await {
        Ok(SftpPacket::Attrs { attrs, .. }) => Ok(Some(attrs)),
        Err(FileAccessError::RemoteStatus(2)) => Ok(None),
        Ok(_) => Err(FileAccessError::UnexpectedResponse),
        Err(error) => Err(error),
    }
}

fn supports_extension(session: &SftpSession, name: &[u8]) -> bool {
    session.extensions().iter().any(|extension| extension.name == name && extension.data == b"1")
}

fn unchanged_target(
    preflight: &UploadPreflight,
    current: Option<SftpAttributes>,
) -> Result<(), FileAccessError> {
    if current == preflight.target_attributes { Ok(()) } else { Err(FileAccessError::Conflict) }
}

/// Inspect the exact target path before asking for native overwrite confirmation.
pub(crate) async fn preflight_upload(
    connection: &SshConnection,
    target: &[u8],
) -> Result<UploadPreflight, FileAccessError> {
    validate_path(target)?;
    let mut session = tokio::time::timeout(
        SFTP_STEP_TIMEOUT,
        SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE),
    )
    .await
    .map_err(|_| FileAccessError::Timeout)??;
    let replacement_supported = supports_extension(&session, b"posix-rename@openssh.com");
    let target_attributes = inspect_target(&mut session, target).await?;
    Ok(UploadPreflight { target_attributes, replacement_supported })
}

async fn inspect_mutation(
    session: &mut SftpSession,
    mutation: &RemoteMutation,
) -> Result<MutationPreflight, FileAccessError> {
    let directory_attributes =
        inspect_target(session, mutation.directory()).await?.ok_or(FileAccessError::Conflict)?;
    if kind(&directory_attributes) != RemoteFileKind::Directory {
        return Err(FileAccessError::UnsupportedEntry);
    }
    let source_attributes = if let Some(source) = mutation.source() {
        let attributes = inspect_target(session, source).await?.ok_or(FileAccessError::Conflict)?;
        if kind(&attributes) == RemoteFileKind::Other {
            return Err(FileAccessError::UnsupportedEntry);
        }
        Some(attributes)
    } else {
        None
    };
    if let Some(target) = mutation.target()
        && inspect_target(session, target).await?.is_some()
    {
        return Err(FileAccessError::Conflict);
    }
    let source_kind = source_attributes.as_ref().map(kind);
    Ok(MutationPreflight { directory_attributes, source_attributes, source_kind })
}

/// Check the exact parent, child and destination before a native confirmation.
pub(crate) async fn preflight_mutation(
    connection: &SshConnection,
    mutation: &RemoteMutation,
) -> Result<MutationPreflight, FileAccessError> {
    let mut session = tokio::time::timeout(
        SFTP_STEP_TIMEOUT,
        SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE),
    )
    .await
    .map_err(|_| FileAccessError::Timeout)??;
    inspect_mutation(&mut session, mutation).await
}

async fn dispatch_mutation<F>(
    connection: &SshConnection,
    mutation: &RemoteMutation,
    preflight: &MutationPreflight,
    cancel: &mut watch::Receiver<bool>,
    authorize_effect: F,
) -> Result<(), FileAccessError>
where
    F: FnOnce() -> Result<(), FileAccessError>,
{
    let mut session = until_cancelled(cancel, async {
        tokio::time::timeout(
            SFTP_STEP_TIMEOUT,
            SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE),
        )
        .await
        .map_err(|_| FileAccessError::Timeout)?
        .map_err(FileAccessError::Sftp)
    })
    .await?;
    let current = until_cancelled(cancel, inspect_mutation(&mut session, mutation)).await?;
    if current.directory_attributes != preflight.directory_attributes
        || current.source_attributes != preflight.source_attributes
    {
        return Err(FileAccessError::Conflict);
    }
    let request = match mutation {
        RemoteMutation::CreateDirectory { target, .. } => session.client_mut().mkdir(
            target.clone(),
            SftpAttributes { permissions: Some(0o777), ..SftpAttributes::default() },
        )?,
        RemoteMutation::RenameEntry { source, target, .. } => {
            session.client_mut().rename(source.clone(), target.clone())?
        }
        RemoteMutation::DeleteEntry { source, .. } => match preflight.source_kind {
            Some(RemoteFileKind::File) => session.client_mut().remove(source.clone())?,
            Some(RemoteFileKind::Directory) => session.client_mut().rmdir(source.clone())?,
            _ => return Err(FileAccessError::UnsupportedEntry),
        },
    };
    authorize_effect()?;
    // Dispatch and acknowledgement are inseparable from the remote point of view.
    tokio::time::timeout(SFTP_STEP_TIMEOUT, session.send_request(&request))
        .await
        .map_err(|_| FileAccessError::PublicationUnknown)?
        .map_err(|_| FileAccessError::PublicationUnknown)?;
    let acknowledgement = tokio::time::timeout(SFTP_STEP_TIMEOUT, session.read_response())
        .await
        .map_err(|_| FileAccessError::PublicationUnknown)?
        .map_err(|_| FileAccessError::PublicationUnknown)?;
    match acknowledgement {
        SftpPacket::Status { code: 0, .. } => Ok(()),
        SftpPacket::Status { code: 2 | 11, .. } => Err(FileAccessError::Conflict),
        SftpPacket::Status { code, .. } => Err(FileAccessError::RemoteStatus(code)),
        _ => Err(FileAccessError::PublicationUnknown),
    }
}

/// Change one immediate remote child on the authenticated terminal connection.
pub(crate) async fn mutate_entry<F>(
    connection: &SshConnection,
    mutation: RemoteMutation,
    preflight: MutationPreflight,
    mut cancel: watch::Receiver<bool>,
    authorize_effect: F,
) -> SessionFileMutationResult
where
    F: FnOnce() -> Result<(), FileAccessError>,
{
    match dispatch_mutation(connection, &mutation, &preflight, &mut cancel, authorize_effect).await
    {
        Ok(()) => SessionFileMutationResult::new(SessionFileMutationStatus::Saved, None),
        Err(error) => SessionFileMutationResult::from_error(error),
    }
}

async fn until_cancelled<T>(
    cancel: &mut watch::Receiver<bool>,
    work: impl Future<Output = Result<T, FileAccessError>>,
) -> Result<T, FileAccessError> {
    if *cancel.borrow() {
        return Err(FileAccessError::Cancelled);
    }
    tokio::select! {
        biased;
        result = work => result,
        _ = cancel.changed() => Err(FileAccessError::Cancelled),
    }
}

async fn cleanup_staging(connection: &SshConnection, path: &[u8]) -> bool {
    let cleanup = async {
        let mut session =
            SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE).await?;
        let request = session.client_mut().remove(path.to_vec())?;
        match response(&mut session, request).await {
            Ok(SftpPacket::Status { code: 0, .. }) | Err(FileAccessError::RemoteStatus(2)) => {
                Ok(())
            }
            Ok(_) => Err(FileAccessError::UnexpectedResponse),
            Err(error) => Err(error),
        }
    };
    matches!(tokio::time::timeout(CLEANUP_TIMEOUT, cleanup).await, Ok(Ok(())))
}

fn confirm_staging_open(
    response: Result<SftpPacket, FileAccessError>,
    candidate: Vec<u8>,
    owned: &mut Option<Vec<u8>>,
    state: &UploadState,
) -> Result<Vec<u8>, FileAccessError> {
    match response {
        Ok(SftpPacket::Handle { handle, .. }) => {
            *owned = Some(candidate);
            Ok(handle)
        }
        Err(error @ FileAccessError::RemoteStatus(_)) => {
            state.staging_may_remain.store(false, Ordering::SeqCst);
            Err(error)
        }
        Ok(_) => Err(FileAccessError::UnexpectedResponse),
        Err(error) => Err(error),
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_staged<F, P>(
    connection: &SshConnection,
    source: &mut UploadSource,
    directory: &[u8],
    target: &[u8],
    preflight: &UploadPreflight,
    cancel: &mut watch::Receiver<bool>,
    state: &UploadState,
    staged_path: &mut Option<Vec<u8>>,
    progress: &mut P,
    authorize_publish: F,
) -> Result<(), FileAccessError>
where
    F: FnOnce() -> Result<(), FileAccessError>,
    P: FnMut(FileTransferProgress),
{
    let mut session = until_cancelled(cancel, async {
        tokio::time::timeout(
            SFTP_STEP_TIMEOUT,
            SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE),
        )
        .await
        .map_err(|_| FileAccessError::Timeout)?
        .map_err(FileAccessError::Sftp)
    })
    .await?;
    if preflight.target_attributes.is_some()
        && !supports_extension(&session, b"posix-rename@openssh.com")
    {
        return Err(FileAccessError::ReplacementUnsupported);
    }
    let before = until_cancelled(cancel, inspect_target(&mut session, target)).await?;
    unchanged_target(preflight, before)?;
    let staging =
        child_path(directory, format!(".scoplen-upload-{}.part", Uuid::now_v7()).as_bytes())?;
    let request = session.client_mut().open(
        staging.clone(),
        EXCLUSIVE_WRITE_OPEN,
        SftpAttributes { permissions: Some(0o600), ..SftpAttributes::default() },
    )?;
    state.staging_may_remain.store(true, Ordering::SeqCst);
    let handle = confirm_staging_open(
        until_cancelled(cancel, response(&mut session, request)).await,
        staging,
        staged_path,
        state,
    )?;
    let request = session.client_mut().fstat(handle.clone())?;
    match until_cancelled(cancel, response(&mut session, request)).await? {
        SftpPacket::Attrs { attrs, .. }
            if kind(&attrs) == RemoteFileKind::File
                && attrs.permissions.is_some_and(|mode| mode & 0o077 == 0) => {}
        _ => return Err(FileAccessError::UnsafeStaging),
    }
    let started = Instant::now();
    let last_progress = AtomicU64::new(0);
    let mut reporter = TransferReporter::new(progress);
    let transfer = session.upload_from(
        &handle,
        0,
        source.size,
        WRITE_CHUNK,
        SFTP_PIPELINE,
        &mut source.file,
        |update| {
            last_progress.store(
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            reporter.transferring(update);
        },
    );
    let transferred = until_cancelled(
        cancel,
        transfer_with_stall_limit(transfer, started, &last_progress, UPLOAD_STALL_TIMEOUT),
    )
    .await?;
    if transferred != source.size {
        return Err(FileAccessError::SourceChanged);
    }
    reporter.finalizing(transferred, source.size);
    let local = source.file.metadata().await.map_err(FileAccessError::LocalSourceIo)?;
    if local.len() != source.size
        || source.modified.is_some_and(|time| local.modified().ok() != Some(time))
    {
        return Err(FileAccessError::SourceChanged);
    }
    let request = session.client_mut().fstat(handle.clone())?;
    match until_cancelled(cancel, response(&mut session, request)).await? {
        SftpPacket::Attrs { attrs, .. } if attrs.size == Some(source.size) => {}
        SftpPacket::Attrs { .. } => return Err(FileAccessError::SourceChanged),
        _ => return Err(FileAccessError::UnexpectedResponse),
    }
    if supports_extension(&session, b"fsync@openssh.com") {
        let request = session.client_mut().fsync(handle.clone())?;
        match until_cancelled(cancel, response(&mut session, request)).await? {
            SftpPacket::Status { code: 0, .. } => {}
            _ => return Err(FileAccessError::UnexpectedResponse),
        }
    }
    until_cancelled(cancel, close_handle(&mut session, handle)).await?;
    let after = until_cancelled(cancel, inspect_target(&mut session, target)).await?;
    unchanged_target(preflight, after)?;
    let staging = staged_path.as_ref().ok_or(FileAccessError::UnexpectedResponse)?.clone();
    let request = if preflight.target_attributes.is_some() {
        session.client_mut().posix_rename(staging, target.to_vec())?
    } else {
        session.client_mut().rename(staging, target.to_vec())?
    };
    authorize_publish()?;
    // Once dispatch begins, a lost response cannot distinguish saved from unsaved.
    tokio::time::timeout(SFTP_STEP_TIMEOUT, session.send_request(&request))
        .await
        .map_err(|_| FileAccessError::PublicationUnknown)?
        .map_err(|_| FileAccessError::PublicationUnknown)?;
    let acknowledgement = tokio::time::timeout(SFTP_STEP_TIMEOUT, session.read_response())
        .await
        .map_err(|_| FileAccessError::PublicationUnknown)?
        .map_err(|_| FileAccessError::PublicationUnknown)?;
    match acknowledgement {
        SftpPacket::Status { code: 0, .. } => {
            state.staging_may_remain.store(false, Ordering::SeqCst);
            Ok(())
        }
        SftpPacket::Status { code, .. } => Err(FileAccessError::RemoteStatus(code)),
        _ => Err(FileAccessError::PublicationUnknown),
    }
}

/// Upload one opened local file through private staging and publish only after owner authorization.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_file<F, P>(
    connection: &SshConnection,
    mut source: UploadSource,
    directory: Vec<u8>,
    target: Vec<u8>,
    preflight: UploadPreflight,
    mut cancel: watch::Receiver<bool>,
    state: Arc<UploadState>,
    mut progress: P,
    authorize_publish: F,
) -> SessionUploadResult
where
    F: FnOnce() -> Result<(), FileAccessError>,
    P: FnMut(FileTransferProgress),
{
    let mut staged_path = None;
    let result = upload_staged(
        connection,
        &mut source,
        &directory,
        &target,
        &preflight,
        &mut cancel,
        &state,
        &mut staged_path,
        &mut progress,
        authorize_publish,
    )
    .await;
    if result.is_ok() {
        return SessionUploadResult::new(SessionUploadStatus::Saved, None, false);
    }
    let error = result.expect_err("successful upload returned above");
    finish_upload_error(error, staged_path, &state, |path| async move {
        cleanup_staging(connection, &path).await
    })
    .await
}

async fn finish_upload_error<C, Fut>(
    error: FileAccessError,
    owned_staging: Option<Vec<u8>>,
    state: &UploadState,
    cleanup: C,
) -> SessionUploadResult
where
    C: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = bool>,
{
    if matches!(error, FileAccessError::PublicationUnknown) {
        return SessionUploadResult::new(
            SessionUploadStatus::Unknown,
            Some(error.to_string()),
            state.staging_may_remain.load(Ordering::SeqCst),
        );
    }
    if let Some(path) = owned_staging
        && cleanup(path).await
    {
        state.staging_may_remain.store(false, Ordering::SeqCst);
    }
    let status = match error {
        FileAccessError::Cancelled => SessionUploadStatus::Cancelled,
        FileAccessError::Conflict => SessionUploadStatus::Conflict,
        FileAccessError::ReplacementUnsupported => SessionUploadStatus::Unsupported,
        _ => SessionUploadStatus::Failed,
    };
    SessionUploadResult::new(
        status,
        Some(error.to_string()),
        state.staging_may_remain.load(Ordering::SeqCst),
    )
}

/// List one remote directory through a fresh SFTP channel on the live connection.
pub async fn list_directory(
    connection: &SshConnection,
    path: Vec<u8>,
) -> Result<RemoteDirectory, FileAccessError> {
    list_directory_with_policy(connection, path, false).await
}

async fn list_directory_with_policy(
    connection: &SshConnection,
    path: Vec<u8>,
    strict: bool,
) -> Result<RemoteDirectory, FileAccessError> {
    validate_path(&path)?;
    let mut session = tokio::time::timeout(
        SFTP_BROWSE_START_TIMEOUT,
        SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE),
    )
    .await
    .map_err(|_| FileAccessError::BrowseStartTimeout)?
    .map_err(FileAccessError::BrowseStart)?;
    let request = session.client_mut().opendir(path.clone())?;
    let handle = match response(&mut session, request).await? {
        SftpPacket::Handle { handle, .. } => handle,
        _ => return Err(FileAccessError::UnexpectedResponse),
    };
    let mut entries = Vec::new();
    let mut metadata_bytes = 0_usize;
    let mut finished = false;
    for _ in 0..MAX_DIRECTORY_BATCHES {
        let request = session.client_mut().readdir(handle.clone())?;
        match response(&mut session, request).await {
            Ok(SftpPacket::Name { entries: batch, .. }) => {
                if entries.len().saturating_add(batch.len()) > MAX_DIRECTORY_ENTRIES {
                    return Err(FileAccessError::TooManyEntries);
                }
                for item in batch {
                    if item.filename == b"." || item.filename == b".." {
                        continue;
                    }
                    let child = child_path(&path, &item.filename);
                    if strict && child.is_err() {
                        return Err(FileAccessError::InvalidPath);
                    }
                    if let Ok(child) = child {
                        let name = display_name(&item.filename);
                        metadata_bytes = metadata_bytes
                            .saturating_add(item.filename.len())
                            .saturating_add(child.len())
                            .saturating_add(name.len())
                            .saturating_add(128);
                        if metadata_bytes > MAX_DIRECTORY_BYTES {
                            return Err(FileAccessError::TooMuchMetadata);
                        }
                        entries.push(RemoteFileEntry {
                            name,
                            path: child,
                            kind: kind(&item.attrs),
                            size_bytes: item.attrs.size.map(|size| size.to_string()),
                        });
                    }
                }
            }
            Err(FileAccessError::RemoteStatus(1)) => {
                finished = true;
                break;
            }
            Ok(_) => return Err(FileAccessError::UnexpectedResponse),
            Err(error) => return Err(error),
        }
    }
    if !finished {
        return Err(FileAccessError::ListingIncomplete);
    }
    close_handle(&mut session, handle).await?;
    entries.sort_by(|left, right| {
        (left.kind != RemoteFileKind::Directory, left.name.to_lowercase())
            .cmp(&(right.kind != RemoteFileKind::Directory, right.name.to_lowercase()))
    });
    Ok(RemoteDirectory { entries })
}

struct TemporaryDownload {
    path: PathBuf,
    file: Option<File>,
    identity: std::fs::File,
    committed: bool,
}

fn check_partial_identity(path: &Path, identity: &std::fs::File) -> Result<(), FileAccessError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(FileAccessError::FileChanged);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(FileAccessError::FileChanged);
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT.
    }
    let current = options.open(path)?;
    if !current.metadata()?.is_file()
        || !scoplen_client_platform::file_identity::same_file(identity, &current)?
    {
        return Err(FileAccessError::FileChanged);
    }
    Ok(())
}

fn remove_owned_partial(path: &Path, identity: &std::fs::File) -> bool {
    if check_partial_identity(path, identity).is_err() {
        return false;
    }
    std::fs::remove_file(path).is_ok()
}

/// The synchronized local file and destination, owned until commit or cleanup.
pub(crate) struct PreparedDownload {
    temporary: TemporaryDownload,
    destination: PathBuf,
}

impl PreparedDownload {
    pub(crate) fn commit(mut self) -> Result<(), FileAccessError> {
        self.commit_retained()
    }

    pub(crate) fn commit_retained(&mut self) -> Result<(), FileAccessError> {
        check_partial_identity(&self.temporary.path, &self.temporary.identity)?;
        std::fs::rename(&self.temporary.path, &self.destination)
            .map_err(FileAccessError::LocalIo)?;
        self.temporary.committed = true;
        Ok(())
    }

    pub(crate) fn discard(mut self) -> bool {
        self.temporary.committed = true;
        remove_owned_partial(&self.temporary.path, &self.temporary.identity)
    }
}

struct CreatedDownload {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl CreatedDownload {
    fn create(path: PathBuf) -> Result<Self, std::io::Error> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(&path)?;
        Ok(Self { path, file: Some(file) })
    }

    fn into_async(self) -> Result<TemporaryDownload, (std::io::Error, bool)> {
        self.into_async_with(std::fs::File::try_clone)
    }

    fn into_async_with(
        mut self,
        clone: impl FnOnce(&std::fs::File) -> Result<std::fs::File, std::io::Error>,
    ) -> Result<TemporaryDownload, (std::io::Error, bool)> {
        let identity = match clone(self.file.as_ref().expect("created file is open")) {
            Ok(identity) => identity,
            Err(error) => {
                let file = self.file.take().expect("created file is open");
                let clean = remove_owned_partial(&self.path, &file);
                return Err((error, !clean));
            }
        };
        let file = File::from_std(self.file.take().expect("created file is open"));
        Ok(TemporaryDownload {
            path: self.path.clone(),
            file: Some(file),
            identity,
            committed: false,
        })
    }
}

impl Drop for CreatedDownload {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            remove_owned_partial(&self.path, &file);
            drop(file);
        }
    }
}

impl Drop for TemporaryDownload {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let Some(file) = self.file.take() else {
            remove_owned_partial(&self.path, &self.identity);
            return;
        };
        match file.try_into_std() {
            Ok(file) => {
                drop(file);
                remove_owned_partial(&self.path, &self.identity);
            }
            Err(file) => {
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    let path = self.path.clone();
                    let Ok(identity) = self.identity.try_clone() else { return };
                    drop(runtime.spawn(async move {
                        drop(file.into_std().await);
                        remove_owned_partial(&path, &identity);
                    }));
                } else {
                    drop(file);
                    remove_owned_partial(&self.path, &self.identity);
                }
            }
        }
    }
}

async fn temporary_download(destination: &Path) -> Result<TemporaryDownload, FileAccessError> {
    temporary_download_with(destination, CreatedDownload::create).await
}

async fn temporary_download_with<F>(
    destination: &Path,
    create: F,
) -> Result<TemporaryDownload, FileAccessError>
where
    F: FnOnce(PathBuf) -> Result<CreatedDownload, std::io::Error> + Send + 'static,
{
    temporary_download_owned_with(destination, create).await.map_err(|(error, _)| error)
}

async fn temporary_download_owned_with<F>(
    destination: &Path,
    create: F,
) -> Result<TemporaryDownload, (FileAccessError, bool)>
where
    F: FnOnce(PathBuf) -> Result<CreatedDownload, std::io::Error> + Send + 'static,
{
    let parent = destination.parent().ok_or((FileAccessError::InvalidDestination, false))?;
    if destination.file_name().is_none() {
        return Err((FileAccessError::InvalidDestination, false));
    }
    let parent = parent.to_path_buf();
    let path = parent.join(format!(".scoplen-download-{}.part", Uuid::now_v7()));
    let created = tokio::task::spawn_blocking(move || {
        if !parent.is_dir() {
            return Err(FileAccessError::InvalidDestination);
        }
        create(path).map_err(FileAccessError::LocalIo)
    })
    .await
    .map_err(|_| {
        (
            FileAccessError::LocalIo(std::io::Error::other(
                "temporary file creation was interrupted",
            )),
            true,
        )
    })?
    .map_err(|error| (error, false))?;
    created.into_async().map_err(|(error, residue)| (FileAccessError::LocalIo(error), residue))
}

/// Download an opened regular file into a private temporary file for its commit owner.
pub(crate) async fn download_file<P>(
    connection: &SshConnection,
    remote_path: Vec<u8>,
    destination: &Path,
    mut progress: P,
) -> Result<PreparedDownload, FileAccessError>
where
    P: FnMut(FileTransferProgress),
{
    validate_path(&remote_path)?;
    let mut session = tokio::time::timeout(
        SFTP_STEP_TIMEOUT,
        SftpSession::open(connection.authenticated_connection()?, SFTP_PIPELINE),
    )
    .await
    .map_err(|_| FileAccessError::Timeout)??;
    let request = session.client_mut().open(remote_path, 1, SftpAttributes::default())?;
    let handle = match response(&mut session, request).await? {
        SftpPacket::Handle { handle, .. } => handle,
        _ => return Err(FileAccessError::UnexpectedResponse),
    };
    let request = session.client_mut().fstat(handle.clone())?;
    let attributes = match response(&mut session, request).await? {
        SftpPacket::Attrs { attrs, .. } => attrs,
        _ => return Err(FileAccessError::UnexpectedResponse),
    };
    if kind(&attributes) != RemoteFileKind::File {
        return Err(FileAccessError::NotRegularFile);
    }
    let size = attributes.size.ok_or(FileAccessError::MissingFileSize)?;
    let mut temporary = temporary_download(destination).await?;
    let started = Instant::now();
    let last_progress = AtomicU64::new(0);
    let mut reporter = TransferReporter::new(&mut progress);
    let transfer = session.download_to(
        &handle,
        0,
        Some(size),
        READ_CHUNK,
        SFTP_PIPELINE,
        temporary.file.as_mut().expect("temporary file is open"),
        |update| {
            last_progress.store(
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            reporter.transferring(update);
        },
    );
    let copied =
        transfer_with_stall_limit(transfer, started, &last_progress, DOWNLOAD_STALL_TIMEOUT)
            .await?;
    if copied != size {
        return Err(FileAccessError::FileChanged);
    }
    reporter.finalizing(copied, size);
    let request = session.client_mut().fstat(handle.clone())?;
    match response(&mut session, request).await? {
        SftpPacket::Attrs { attrs, .. } if attrs.size == Some(size) => {}
        SftpPacket::Attrs { .. } => return Err(FileAccessError::FileChanged),
        _ => return Err(FileAccessError::UnexpectedResponse),
    }
    close_handle(&mut session, handle).await?;
    temporary.file.as_mut().expect("temporary file is open").sync_all().await?;
    temporary.file.take();
    Ok(PreparedDownload { temporary, destination: destination.to_path_buf() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_reporter_throttles_chunks_but_keeps_completion_and_finalization() {
        let mut updates = Vec::new();
        {
            let mut notify = |update| updates.push(update);
            let mut reporter = TransferReporter::new(&mut notify);
            reporter.transferring(SftpTransferProgress {
                offset: 0,
                transferred: 0,
                total: Some(64),
            });
            reporter.last_emit = Some(Instant::now() + Duration::from_secs(60));
            reporter.transferring(SftpTransferProgress {
                offset: 32,
                transferred: 32,
                total: Some(64),
            });
            reporter.transferring(SftpTransferProgress {
                offset: 64,
                transferred: 64,
                total: Some(64),
            });
            reporter.finalizing(64, 64);
        }
        assert_eq!(
            updates,
            [
                FileTransferProgress {
                    transferred: 0,
                    total: Some(64),
                    phase: SessionFileTransferPhase::Transferring,
                },
                FileTransferProgress {
                    transferred: 64,
                    total: Some(64),
                    phase: SessionFileTransferPhase::Transferring,
                },
                FileTransferProgress {
                    transferred: 64,
                    total: Some(64),
                    phase: SessionFileTransferPhase::Finalizing,
                },
            ]
        );
    }

    #[test]
    fn empty_transfer_still_has_a_separate_finalizing_phase() {
        let mut updates = Vec::new();
        {
            let mut notify = |update| updates.push(update);
            let mut reporter = TransferReporter::new(&mut notify);
            reporter.transferring(SftpTransferProgress {
                offset: 0,
                transferred: 0,
                total: Some(0),
            });
            reporter.finalizing(0, 0);
        }
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].phase, SessionFileTransferPhase::Transferring);
        assert_eq!(updates[1].phase, SessionFileTransferPhase::Finalizing);
        assert!(updates.iter().all(|update| update.transferred == 0 && update.total == Some(0)));
    }

    #[test]
    fn rejected_exclusive_open_never_claims_an_existing_staging_name() {
        let state = UploadState::default();
        state.staging_may_remain.store(true, Ordering::SeqCst);
        let mut owned = None;
        let candidate = b"./.scoplen-upload-existing.part".to_vec();
        let error = confirm_staging_open(
            Err(FileAccessError::RemoteStatus(11)),
            candidate.clone(),
            &mut owned,
            &state,
        )
        .unwrap_err();
        assert!(matches!(error, FileAccessError::RemoteStatus(11)));
        assert!(owned.is_none(), "a colliding sentinel must never become removable staging");
        assert!(!state.staging_may_remain.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn refused_exclusive_open_does_not_remove_an_existing_sentinel() {
        let folder = tempfile::tempdir().unwrap();
        let sentinel = folder.path().join(".scoplen-upload-existing.part");
        std::fs::write(&sentinel, b"someone else's file").unwrap();
        let state = UploadState::default();
        state.staging_may_remain.store(true, Ordering::SeqCst);
        let mut owned = None;
        let refused = confirm_staging_open(
            Err(FileAccessError::RemoteStatus(11)),
            b"./.scoplen-upload-existing.part".to_vec(),
            &mut owned,
            &state,
        );
        let called = Arc::new(AtomicBool::new(false));
        let cleanup_called = called.clone();
        let would_remove = sentinel.clone();
        let result =
            finish_upload_error(refused.unwrap_err(), owned, &state, move |_| async move {
                cleanup_called.store(true, Ordering::SeqCst);
                std::fs::remove_file(would_remove).unwrap();
                true
            })
            .await;
        assert_eq!(result.status, SessionUploadStatus::Failed);
        assert!(!result.staging_may_remain);
        assert!(!called.load(Ordering::SeqCst), "REMOVE must never run without an owned Handle");
        assert_eq!(std::fs::read(sentinel).unwrap(), b"someone else's file");
    }

    #[tokio::test]
    async fn cancelled_upload_cleans_only_a_confirmed_staging_file() {
        let state = UploadState::default();
        state.staging_may_remain.store(true, Ordering::SeqCst);
        let mut owned = None;
        let handle = confirm_staging_open(
            Ok(SftpPacket::Handle { id: 1, handle: b"owned".to_vec() }),
            b"./.scoplen-upload-owned.part".to_vec(),
            &mut owned,
            &state,
        )
        .unwrap();
        assert_eq!(handle, b"owned");
        let result =
            finish_upload_error(FileAccessError::Cancelled, owned, &state, |path| async move {
                assert_eq!(path, b"./.scoplen-upload-owned.part");
                true
            })
            .await;
        assert_eq!(result.status, SessionUploadStatus::Cancelled);
        assert!(!result.staging_may_remain);
    }

    #[tokio::test]
    async fn failed_cleanup_reports_possible_remote_staging_residue() {
        let state = UploadState::default();
        state.staging_may_remain.store(true, Ordering::SeqCst);
        let result = finish_upload_error(
            FileAccessError::Cancelled,
            Some(b"./.scoplen-upload-owned.part".to_vec()),
            &state,
            |_| async { false },
        )
        .await;
        assert_eq!(result.status, SessionUploadStatus::Cancelled);
        assert!(result.staging_may_remain);
    }

    #[test]
    fn target_created_after_absent_preflight_cannot_become_overwrite() {
        let preflight = UploadPreflight { target_attributes: None, replacement_supported: true };
        let appeared =
            SftpAttributes { size: Some(8), permissions: Some(0o100600), ..Default::default() };
        assert!(matches!(
            unchanged_target(&preflight, Some(appeared)),
            Err(FileAccessError::Conflict)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_regular_fifo_source_is_rejected_without_waiting_for_a_writer() {
        let folder = tempfile::tempdir().unwrap();
        let fifo = folder.path().join("source.fifo");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let result = tokio::time::timeout(Duration::from_secs(2), open_upload_source(&fifo))
            .await
            .expect("opening a FIFO must not block");
        assert!(matches!(result, Err(FileAccessError::InvalidSource)));
    }

    #[tokio::test]
    async fn directory_is_not_a_local_upload_source() {
        let folder = tempfile::tempdir().unwrap();
        let result = open_upload_source(folder.path()).await;
        assert!(matches!(result, Err(FileAccessError::InvalidSource)));
    }

    #[tokio::test]
    async fn ordinary_upload_source_keeps_its_handle_after_path_replacement() {
        use tokio::io::AsyncReadExt as _;

        let folder = tempfile::tempdir().unwrap();
        let selected = folder.path().join("selected.txt");
        std::fs::write(&selected, b"selected contents").unwrap();
        let mut source = open_upload_source(&selected).await.unwrap();
        assert_eq!(source.name, b"selected.txt");
        assert_eq!(source.size, 17);
        std::fs::rename(&selected, folder.path().join("original.txt")).unwrap();
        std::fs::write(&selected, b"replacement contents").unwrap();

        let mut contents = Vec::new();
        source.file.read_to_end(&mut contents).await.unwrap();
        assert_eq!(contents, b"selected contents");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_symlink_is_not_a_local_upload_source() {
        use std::os::windows::fs::MetadataExt as _;

        let folder = tempfile::tempdir().unwrap();
        let target = folder.path().join("target.txt");
        let selected = folder.path().join("selected.txt");
        std::fs::write(&target, b"unselected contents").unwrap();
        std::os::windows::fs::symlink_file(&target, &selected)
            .expect("this Windows regression requires permission to create file symlinks");
        let metadata = std::fs::symlink_metadata(&selected).unwrap();
        assert!(metadata.file_type().is_symlink());
        assert_ne!(metadata.file_attributes() & 0x400, 0);

        let result = open_upload_source(&selected).await;
        assert!(matches!(result, Err(FileAccessError::InvalidSource)));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn upload_source_replaced_with_symlink_after_preflight_is_rejected() {
        let folder = tempfile::tempdir().unwrap();
        let selected = folder.path().join("selected.txt");
        let target = folder.path().join("unselected.txt");
        std::fs::write(&selected, b"selected contents").unwrap();
        std::fs::write(&target, b"unselected contents").unwrap();
        let name = upload_name(selected.file_name().unwrap()).unwrap();
        let initial = tokio::fs::symlink_metadata(&selected).await.unwrap();
        assert!(initial.is_file(), "the selected source must pass the path preflight");
        std::fs::remove_file(&selected).unwrap();
        std::os::windows::fs::symlink_file(&target, &selected)
            .expect("this Windows regression requires permission to create file symlinks");

        let result = open_upload_source_after_preflight(&selected, name).await;
        assert!(matches!(result, Err(FileAccessError::InvalidSource)));
    }

    #[test]
    fn remote_names_keep_bytes_and_bound_display_text() {
        assert_eq!(child_path(b".", b"\xffname").unwrap(), b"./\xffname");
        assert_eq!(display_name(b"\xff\x1bname"), "��name");
        assert!(child_path(b".", b"../escape").is_err());
        assert!(child_path(b".", b"x/y").is_err());
        assert!(validate_path(&[b'a'; MAX_REMOTE_PATH + 1]).is_err());
        assert!(display_name(&[b'a'; MAX_DISPLAY_CHARS + 3]).ends_with('…'));
    }

    #[test]
    fn remote_mutations_accept_opaque_child_bytes_and_reject_path_escape() {
        let directory = b"./files".to_vec();
        let source = b"./files/\xffname".to_vec();
        assert!(matches!(
            RemoteMutation::delete_entry(directory.clone(), source.clone()).unwrap(),
            RemoteMutation::DeleteEntry { source: kept, .. } if kept == source
        ));
        assert!(matches!(
            RemoteMutation::rename_entry(directory.clone(), source, "renamed").unwrap(),
            RemoteMutation::RenameEntry { target, .. } if target == b"./files/renamed"
        ));
        assert!(
            RemoteMutation::delete_entry(directory.clone(), b"./other/child".to_vec()).is_err()
        );
        assert!(
            RemoteMutation::delete_entry(directory.clone(), b"./files/sub/child".to_vec()).is_err()
        );
        assert!(RemoteMutation::delete_entry(directory.clone(), b"./files/..".to_vec()).is_err());
        assert!(RemoteMutation::create_directory(directory.clone(), "../escape").is_err());
        assert!(RemoteMutation::create_directory(directory.clone(), "a/b").is_err());
        assert!(RemoteMutation::create_directory(directory.clone(), "a\0b").is_err());
        assert!(RemoteMutation::create_directory(directory.clone(), ".").is_err());
        assert!(
            RemoteMutation::rename_entry(directory, b"./files/existing".to_vec(), "existing")
                .is_err()
        );
    }

    #[test]
    fn only_regular_files_and_directories_are_mutable() {
        let file = SftpAttributes { permissions: Some(0o100600), ..Default::default() };
        let directory = SftpAttributes { permissions: Some(0o040700), ..Default::default() };
        let link = SftpAttributes { permissions: Some(0o120777), ..Default::default() };
        assert_eq!(kind(&file), RemoteFileKind::File);
        assert_eq!(kind(&directory), RemoteFileKind::Directory);
        assert_eq!(kind(&link), RemoteFileKind::Other);
    }

    #[tokio::test]
    async fn dropped_download_removes_only_its_temporary_file() {
        let folder = tempfile::tempdir().unwrap();
        let destination = folder.path().join("existing.bin");
        std::fs::write(&destination, b"keep original").unwrap();
        let mut temporary = temporary_download(&destination).await.unwrap();
        let temporary_path = temporary.path.clone();
        use tokio::io::AsyncWriteExt as _;
        temporary.file.as_mut().unwrap().write_all(b"partial").await.unwrap();
        drop(temporary);
        tokio::time::timeout(Duration::from_secs(2), async {
            while temporary_path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), b"keep original");
    }

    #[tokio::test]
    async fn replaced_partial_is_preserved_by_drop_and_refused_by_publication() {
        let folder = tempfile::tempdir().unwrap();
        let destination = folder.path().join("destination.bin");
        std::fs::write(&destination, b"original destination").unwrap();
        let mut temporary = temporary_download(&destination).await.unwrap();
        let path = temporary.path.clone();
        let retained = folder.path().join("retained-original-partial");
        std::fs::rename(&path, &retained).unwrap();
        std::fs::write(&path, b"replacement belongs to someone else").unwrap();
        temporary.file.take();
        assert!(matches!(
            PreparedDownload { temporary, destination: destination.clone() }.commit(),
            Err(FileAccessError::FileChanged)
        ));
        assert_eq!(std::fs::read(destination).unwrap(), b"original destination");
        assert_eq!(std::fs::read(path).unwrap(), b"replacement belongs to someone else");
        assert!(retained.exists());
    }

    #[test]
    fn failed_identity_clone_keeps_the_creation_guard_until_owned_cleanup() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("partial.bin");
        let created = CreatedDownload::create(path.clone()).unwrap();
        let result =
            created.into_async_with(|_| Err(std::io::Error::other("injected clone failure")));
        assert!(matches!(result, Err((_, false))));
        assert!(!path.exists());
    }

    #[test]
    fn failed_identity_clone_preserves_replacement_and_reports_uncertain_cleanup() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("partial.bin");
        let retained = folder.path().join("retained-original-partial");
        let created = CreatedDownload::create(path.clone()).unwrap();
        std::fs::rename(&path, &retained).unwrap();
        std::fs::write(&path, b"replacement belongs to someone else").unwrap();
        let result =
            created.into_async_with(|_| Err(std::io::Error::other("injected clone failure")));
        assert!(matches!(result, Err((_, true))));
        assert_eq!(std::fs::read(path).unwrap(), b"replacement belongs to someone else");
        assert!(retained.exists());
    }

    #[tokio::test]
    async fn prepared_download_owner_preserves_destination_on_failure_and_cleans_staging() {
        use tokio::io::AsyncWriteExt as _;

        let folder = tempfile::tempdir().unwrap();
        let destination = folder.path().join("existing.bin");
        std::fs::write(&destination, b"original").unwrap();
        let mut temporary = temporary_download(&destination).await.unwrap();
        let temporary_path = temporary.path.clone();
        temporary.file.as_mut().unwrap().write_all(b"new").await.unwrap();
        temporary.file.as_mut().unwrap().sync_all().await.unwrap();
        temporary.file.take();
        PreparedDownload { temporary, destination: destination.clone() }.commit().unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        assert!(!temporary_path.exists());

        let blocked = folder.path().join("directory");
        std::fs::create_dir(&blocked).unwrap();
        let mut temporary = temporary_download(&blocked).await.unwrap();
        let temporary_path = temporary.path.clone();
        temporary.file.take();
        assert!(PreparedDownload { temporary, destination: blocked.clone() }.commit().is_err());
        assert!(blocked.is_dir());
        assert!(!temporary_path.exists());
    }

    #[tokio::test]
    async fn cancelled_creation_cleans_the_file_created_by_the_blocking_worker() {
        let folder = tempfile::tempdir().unwrap();
        let destination = folder.path().join("download.bin");
        let (created, started) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let pending = tokio::spawn(async move {
            temporary_download_with(&destination, move |path| {
                let guard = CreatedDownload::create(path)?;
                created.send(guard.path.clone()).unwrap();
                released.recv().unwrap();
                Ok(guard)
            })
            .await
        });
        let path = started.await.unwrap();
        assert!(path.exists());
        pending.abort();
        assert!(pending.await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn stalled_transfer_is_cancelled_at_the_download_deadline() {
        let progress = AtomicU64::new(0);
        let result = transfer_with_stall_limit(
            std::future::pending::<Result<u64, SftpChannelError>>(),
            Instant::now(),
            &progress,
            Duration::from_millis(50),
        )
        .await;
        assert!(matches!(result, Err(FileAccessError::Timeout)));
    }

    #[tokio::test]
    async fn editor_upload_admission_accepts_complete_bounded_text_and_rewinds_the_handle() {
        use tokio::io::AsyncReadExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("working-copy.txt");
        for bytes in [Vec::new(), vec![b'x'; 262_144]] {
            tokio::fs::write(&path, &bytes).await.unwrap();
            let mut source = open_editor_upload_source(&path).await.unwrap();
            let mut reread = Vec::new();
            source.file.read_to_end(&mut reread).await.unwrap();
            assert_eq!(reread, bytes);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_replacement_stays_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let folder = tempfile::tempdir().unwrap();
        let destination = folder.path().join("existing.bin");
        std::fs::write(&destination, b"original").unwrap();
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut temporary = temporary_download(&destination).await.unwrap();
        assert_eq!(std::fs::metadata(&temporary.path).unwrap().permissions().mode() & 0o077, 0);
        temporary.file.take();
        std::fs::rename(&temporary.path, &destination).unwrap();
        temporary.committed = true;
        assert_eq!(std::fs::read(&destination).unwrap(), b"");
        assert_eq!(std::fs::metadata(destination).unwrap().permissions().mode() & 0o077, 0);
    }
}
