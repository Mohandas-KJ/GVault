//! Safe path normalization, atomic writes, and SMB write-permission verification.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PathValidationError {
    #[error("storage location cannot be empty")]
    Empty,
    #[error("share name cannot be empty (example: \\Games\\VAULT)")]
    MissingShare,
    #[error("path traversal ('..') is not allowed in vault paths")]
    PathTraversal,
    #[error("invalid character '{0}' in share or folder name")]
    InvalidCharacter(char),
    #[error("entered host '{entered}' does not match selected server '{selected}'")]
    HostMismatch { entered: String, selected: String },
}

/// Normalized destination components derived from user input plus selected host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedVaultPath {
    pub host: String,
    pub share: String,
    /// Relative subpath inside the share using backslashes on Windows / forward slashes on Unix (empty if share root).
    pub subpath: String,
    /// Full UNC path on Windows (`\\HOST\Share\sub\path`) or `//HOST/Share/sub/path` on Unix.
    pub full_path: String,
    /// Share root path (`\\HOST\Share` or `//HOST/Share`).
    pub share_root: String,
}

/// Automatically merge the selected host with a user-supplied share/subpath.
///
/// Accepts inputs such as:
/// - `\Games\VAULT`
/// - `Games\VAULT`
/// - `/Games/VAULT`
/// - `\Games`
/// - `\\DELL-INSPIRON\Games\VAULT` (validated to match `host`)
pub fn normalize_vault_path(host: &str, raw_input: &str) -> Result<NormalizedVaultPath, PathValidationError> {
    let clean_host = host.trim().trim_start_matches(['\\', '/']).trim_end_matches(['\\', '/']);
    let trimmed = raw_input.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(PathValidationError::Empty);
    }

    // Detect if the user pasted a full UNC path (\\HOST\Share\... or //HOST/Share/...)
    let remainder = if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        let after_prefix = &trimmed[2..];
        let mut parts = after_prefix.splitn(2, ['\\', '/']);
        let entered_host = parts.next().unwrap_or_default().trim();
        let rest = parts.next().unwrap_or_default();
        if entered_host.is_empty() {
            return Err(PathValidationError::MissingShare);
        }
        if !entered_host.eq_ignore_ascii_case(clean_host) {
            return Err(PathValidationError::HostMismatch {
                entered: entered_host.to_string(),
                selected: clean_host.to_string(),
            });
        }
        rest
    } else {
        trimmed.trim_start_matches(['\\', '/'])
    };

    let segments: Vec<&str> = remainder
        .split(['\\', '/'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if segments.is_empty() {
        return Err(PathValidationError::MissingShare);
    }

    for seg in &segments {
        if *seg == ".." {
            return Err(PathValidationError::PathTraversal);
        }
        if *seg == "." {
            return Err(PathValidationError::InvalidCharacter('.'));
        }
        for ch in seg.chars() {
            if matches!(ch, '<' | '>' | '"' | '|' | '?' | '*' | ':' | '\0') {
                return Err(PathValidationError::InvalidCharacter(ch));
            }
        }
    }

    let share = segments[0].to_string();
    let rest_segments = &segments[1..];

    #[cfg(windows)]
    let (sep, prefix) = ("\\", r"\\");
    #[cfg(not(windows))]
    let (sep, prefix) = ("/", "//");

    let subpath = rest_segments.join(sep);
    let share_root = format!("{}{}{}{}", prefix, clean_host, sep, share);
    let full_path = if subpath.is_empty() {
        share_root.clone()
    } else {
        format!("{}{}{}", share_root, sep, subpath)
    };

    Ok(NormalizedVaultPath {
        host: clean_host.to_string(),
        share,
        subpath,
        full_path,
        share_root,
    })
}

/// Open a file strictly read-only with a sequential-access OS hint.
///
/// On Windows, sets `FILE_FLAG_SEQUENTIAL_SCAN` (`0x0800_0000`) so the SMB2/3
/// redirector (`mrxsmb20.sys`) aggressively prefetches sequential reads across the
/// network — matching `CopyFile2` / `robocopy` behavior with zero `unsafe` code.
pub fn open_sequential_read(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        File::open(path)
    }
}

/// Number of concurrent read-only handles kept open per large pack shard so
/// Windows SMB2/3 keeps multiple read requests in flight simultaneously (matching
/// `CopyFile2` / `robocopy` without `unsafe` overlapped FFI).
pub const PACK_READ_STREAMS: usize = 4;
const PARALLEL_READ_THRESHOLD: usize = 8 * 1024 * 1024; // 8 MiB
const SUB_READ_MAX: usize = 4 * 1024 * 1024; // 4 MiB per OS read call

/// Multi-flight sequential read-only reader for a single `.gvp` pack shard (or chunk file).
pub struct PackShardReader {
    handles: Vec<File>,
    file_len: u64,
}

impl PackShardReader {
    /// Open `path` read-only with `FILE_FLAG_SEQUENTIAL_SCAN`.
    /// Files >= `PARALLEL_READ_THRESHOLD` open `PACK_READ_STREAMS` independent handles
    /// so Windows never serializes concurrent positioned reads inside the kernel.
    pub fn open(path: &Path) -> io::Result<Self> {
        let first = open_sequential_read(path)?;
        let file_len = first.metadata()?.len();
        let mut handles = Vec::with_capacity(PACK_READ_STREAMS);
        handles.push(first);

        if file_len >= PARALLEL_READ_THRESHOLD as u64 {
            for _ in 1..PACK_READ_STREAMS {
                match open_sequential_read(path) {
                    Ok(h) => handles.push(h),
                    Err(_) => break,
                }
            }
        }

        Ok(Self { handles, file_len })
    }

    pub fn len(&self) -> u64 {
        self.file_len
    }

    pub fn is_empty(&self) -> bool {
        self.file_len == 0
    }

    /// Read exactly `dst.len()` bytes starting at `offset` directly into `dst`.
    /// For reads >= `PARALLEL_READ_THRESHOLD`, splits `dst` into disjoint stripes read
    /// concurrently across all open handles — zero copies, zero `unsafe`, zero locks.
    pub fn read_exact_at(&self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(dst.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow")
        })?;
        if end > self.file_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("read past EOF ({} > {})", end, self.file_len),
            ));
        }
        if dst.is_empty() {
            return Ok(());
        }

        let stream_count = self.handles.len();
        if stream_count <= 1 || dst.len() < PARALLEL_READ_THRESHOLD {
            return read_slice_exact_at(&self.handles[0], offset, dst);
        }

        let stripe_len = dst.len().div_ceil(stream_count);
        let handles = &self.handles;

        std::thread::scope(|scope| {
            let mut joins = Vec::with_capacity(stream_count);
            for (i, stripe) in dst.chunks_mut(stripe_len).enumerate() {
                let handle = &handles[i];
                let stripe_offset = offset + (i as u64) * (stripe_len as u64);
                joins.push(scope.spawn(move || read_slice_exact_at(handle, stripe_offset, stripe)));
            }
            let mut first_err: Option<io::Error> = None;
            for j in joins {
                match j.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
                    Err(_) if first_err.is_none() => {
                        first_err = Some(io::Error::other("parallel reader worker panicked"));
                    }
                    _ => {}
                }
            }
            match first_err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }
}

fn read_slice_exact_at(file: &File, mut offset: u64, mut dst: &mut [u8]) -> io::Result<()> {
    while !dst.is_empty() {
        let to_read = dst.len().min(SUB_READ_MAX);
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            file.seek_read(&mut dst[..to_read], offset)?
        };
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            file.read_at(&mut dst[..to_read], offset)?
        };
        #[cfg(not(any(windows, unix)))]
        let n = {
            let mut f = file;
            use std::io::{Read, Seek, SeekFrom};
            let _ = (&mut f, offset);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "positioned read unsupported on this platform",
            ));
        };

        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading pack shard",
            ));
        }
        offset = offset.saturating_add(n as u64);
        dst = &mut dst[n..];
    }
    Ok(())
}

/// Continuous single-handle async overlapped sequential reader (Windows) with clean
/// `PackShardReader` fallback on Linux/Unix.
///
/// On Windows, opens ONE handle with `FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED`
/// and keeps a continuous ring of 8 × 2 MiB (16 MiB) async `ReadFile` requests in flight
/// with **zero stop-and-wait barrier between chunks** and **zero per-chunk thread spawns** —
/// matching `CopyFile2` / `robocopy` behavior while keeping peak RAM strictly bounded.
#[cfg(windows)]
pub mod overlapped {
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const ERROR_HANDLE_EOF: u32 = 38;
    const ERROR_IO_INCOMPLETE: u32 = 996;
    const ERROR_IO_PENDING: u32 = 997;

    const RING_SLOTS: usize = 8;
    const BLOCK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB × 8 = 16 MiB in flight

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: isize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateEventW(
            lp_event_attributes: *const u8,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn ReadFile(
            h_file: isize,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            h_file: isize,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            h_file: isize,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: isize, lp_overlapped: *const Overlapped) -> i32;
        fn GetLastError() -> u32;
    }

    struct IoSlot {
        ov: Box<Overlapped>,
        buf: Vec<u8>,
        in_flight: bool,
        file_offset: u64,
        requested: usize,
        ready: bool,
        valid_len: usize,
        cursor: usize,
    }

    pub struct OverlappedStreamReader {
        file: File,
        raw_handle: isize,
        file_len: u64,
        slots: Vec<IoSlot>,
        head: usize,
        next_submit_offset: u64,
        logical_pos: u64,
    }

    impl OverlappedStreamReader {
        pub fn open(path: &Path) -> io::Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED)
                .open(path)?;
            let file_len = file.metadata()?.len();
            let raw_handle = file.as_raw_handle() as isize;

            let mut slots: Vec<IoSlot> = Vec::with_capacity(RING_SLOTS);
            for _ in 0..RING_SLOTS {
                let h_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
                if h_event == 0 {
                    // Clean up already-created events on failure
                    for s in slots.drain(..) {
                        unsafe { CloseHandle(s.ov.h_event) };
                    }
                    return Err(io::Error::last_os_error());
                }
                slots.push(IoSlot {
                    ov: Box::new(Overlapped {
                        internal: 0,
                        internal_high: 0,
                        offset: 0,
                        offset_high: 0,
                        h_event,
                    }),
                    buf: vec![0u8; BLOCK_SIZE],
                    in_flight: false,
                    file_offset: 0,
                    requested: 0,
                    ready: false,
                    valid_len: 0,
                    cursor: 0,
                });
            }

            let mut reader = Self {
                file,
                raw_handle,
                file_len,
                slots,
                head: 0,
                next_submit_offset: 0,
                logical_pos: 0,
            };
            reader.prime_ring()?;
            Ok(reader)
        }

        pub fn len(&self) -> u64 {
            self.file_len
        }

        pub fn is_empty(&self) -> bool {
            self.file_len == 0
        }

        fn submit_slot(&mut self, slot_idx: usize) -> io::Result<()> {
            if self.next_submit_offset >= self.file_len {
                return Ok(());
            }
            let remaining = self.file_len - self.next_submit_offset;
            let to_read = remaining.min(BLOCK_SIZE as u64) as usize;
            let offset = self.next_submit_offset;

            let slot = &mut self.slots[slot_idx];
            slot.ov.internal = 0;
            slot.ov.internal_high = 0;
            slot.ov.offset = offset as u32;
            slot.ov.offset_high = (offset >> 32) as u32;
            slot.file_offset = offset;
            slot.requested = to_read;
            slot.ready = false;
            slot.valid_len = 0;
            slot.cursor = 0;

            let mut bytes_read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.raw_handle,
                    slot.buf.as_mut_ptr(),
                    to_read as u32,
                    &mut bytes_read,
                    &mut *slot.ov,
                )
            };

            if ok != 0 {
                // Completed synchronously right away
                slot.in_flight = false;
                slot.ready = true;
                slot.valid_len = bytes_read as usize;
                self.next_submit_offset += to_read as u64;
                return Ok(());
            }

            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_IO_PENDING {
                slot.in_flight = true;
                self.next_submit_offset += to_read as u64;
                Ok(())
            } else if err_code == ERROR_HANDLE_EOF {
                slot.in_flight = false;
                slot.ready = true;
                slot.valid_len = 0;
                self.next_submit_offset = self.file_len;
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(err_code as i32))
            }
        }

        fn prime_ring(&mut self) -> io::Result<()> {
            for idx in 0..RING_SLOTS {
                if self.next_submit_offset >= self.file_len {
                    break;
                }
                let idx_order = (self.head + idx) % RING_SLOTS;
                if !self.slots[idx_order].in_flight && !self.slots[idx_order].ready {
                    self.submit_slot(idx_order)?;
                }
            }
            Ok(())
        }

        fn wait_slot(&mut self, slot_idx: usize) -> io::Result<()> {
            let slot = &mut self.slots[slot_idx];
            if slot.ready {
                return Ok(());
            }
            if !slot.in_flight {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in overlapped pack reader",
                ));
            }
            let mut transferred: u32 = 0;
            let ok = unsafe {
                GetOverlappedResult(self.raw_handle, &mut *slot.ov, &mut transferred, 1)
            };
            slot.in_flight = false;
            if ok == 0 {
                let err_code = unsafe { GetLastError() };
                if err_code == ERROR_HANDLE_EOF {
                    slot.ready = true;
                    slot.valid_len = 0;
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(err_code as i32));
            }

            let mut got = transferred as usize;
            // Handle rare short SMB reads inside a file by synchronously finishing the slot tail.
            while got < slot.requested {
                let tail_off = slot.file_offset + got as u64;
                let tail_len = (slot.requested - got) as u32;
                slot.ov.internal = 0;
                slot.ov.internal_high = 0;
                slot.ov.offset = tail_off as u32;
                slot.ov.offset_high = (tail_off >> 32) as u32;
                let mut more: u32 = 0;
                let r = unsafe {
                    ReadFile(
                        self.raw_handle,
                        slot.buf.as_mut_ptr().add(got),
                        tail_len,
                        &mut more,
                        &mut *slot.ov,
                    )
                };
                if r == 0 {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_IO_PENDING {
                        let w = unsafe {
                            GetOverlappedResult(self.raw_handle, &mut *slot.ov, &mut more, 1)
                        };
                        if w == 0 {
                            let wcode = unsafe { GetLastError() };
                            if wcode == ERROR_HANDLE_EOF {
                                break;
                            }
                            return Err(io::Error::from_raw_os_error(wcode as i32));
                        }
                    } else if code == ERROR_HANDLE_EOF {
                        break;
                    } else {
                        return Err(io::Error::from_raw_os_error(code as i32));
                    }
                }
                if more == 0 {
                    break;
                }
                got += more as usize;
            }

            slot.ready = true;
            slot.valid_len = got;
            slot.cursor = 0;
            Ok(())
        }

        fn cancel_and_drain(&mut self) {
            let has_pending = self.slots.iter().any(|s| s.in_flight);
            if has_pending {
                unsafe { CancelIoEx(self.raw_handle, ptr::null()) };
            }
            for slot in &mut self.slots {
                if slot.in_flight {
                    let mut transferred: u32 = 0;
                    unsafe {
                        GetOverlappedResult(self.raw_handle, &mut *slot.ov, &mut transferred, 1);
                    }
                    slot.in_flight = false;
                }
                slot.ready = false;
                slot.valid_len = 0;
                slot.cursor = 0;
            }
        }

        fn reset_to(&mut self, offset: u64) -> io::Result<()> {
            self.cancel_and_drain();
            self.head = 0;
            self.next_submit_offset = offset;
            self.logical_pos = offset;
            self.prime_ring()
        }

        fn skip_bytes(&mut self, mut count: u64) -> io::Result<()> {
            while count > 0 {
                let head = self.head;
                self.wait_slot(head)?;
                let avail = (self.slots[head].valid_len - self.slots[head].cursor) as u64;
                if avail == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while skipping gap in pack shard",
                    ));
                }
                let take = avail.min(count);
                self.slots[head].cursor += take as usize;
                self.logical_pos += take;
                count -= take;

                if self.slots[head].cursor >= self.slots[head].valid_len {
                    self.slots[head].ready = false;
                    self.slots[head].valid_len = 0;
                    self.slots[head].cursor = 0;
                    self.submit_slot(head)?;
                    self.head = (self.head + 1) % RING_SLOTS;
                }
            }
            Ok(())
        }

        /// Read exactly `dst.len()` bytes starting at `offset` from the continuous async ring.
        /// Contiguous reads (`offset == logical_pos`) NEVER drain or stall the ring.
        pub fn read_exact_at(&mut self, offset: u64, mut dst: &mut [u8]) -> io::Result<()> {
            let end = offset.checked_add(dst.len() as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow")
            })?;
            if end > self.file_len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("read past EOF ({} > {})", end, self.file_len),
                ));
            }
            if dst.is_empty() {
                return Ok(());
            }

            if offset != self.logical_pos {
                if offset > self.logical_pos && (offset - self.logical_pos) <= (BLOCK_SIZE * 4) as u64
                {
                    self.skip_bytes(offset - self.logical_pos)?;
                } else {
                    self.reset_to(offset)?;
                }
            }

            while !dst.is_empty() {
                let head = self.head;
                self.wait_slot(head)?;
                let avail = self.slots[head].valid_len - self.slots[head].cursor;
                if avail == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in overlapped pack reader",
                    ));
                }
                let take = avail.min(dst.len());
                let src_start = self.slots[head].cursor;
                dst[..take].copy_from_slice(&self.slots[head].buf[src_start..src_start + take]);
                self.slots[head].cursor += take;
                self.logical_pos += take as u64;
                dst = &mut dst[take..];

                if self.slots[head].cursor >= self.slots[head].valid_len {
                    self.slots[head].ready = false;
                    self.slots[head].valid_len = 0;
                    self.slots[head].cursor = 0;
                    self.submit_slot(head)?;
                    self.head = (self.head + 1) % RING_SLOTS;
                }
            }
            Ok(())
        }
    }

    impl Drop for OverlappedStreamReader {
        fn drop(&mut self) {
            // MANDATORY safety invariant: cancel & drain ALL in-flight kernel I/O
            // before freeing `Box<Overlapped>` or `Vec<u8>` buffers!
            self.cancel_and_drain();
            for slot in &self.slots {
                if slot.ov.h_event != 0 {
                    unsafe { CloseHandle(slot.ov.h_event) };
                }
            }
            // Prevent unused field warning; `self.file` closes the OS handle right after events.
            let _ = &self.file;
        }
    }

    struct WriteIoSlot {
        ov: Box<Overlapped>,
        buf: Vec<u8>,
        /// True while the slot occupies a position in the FIFO in-flight ring `[tail .. head)`.
        in_flight: bool,
        /// True if `WriteFile` already finished synchronously while waiting behind an older slot.
        ready_done: bool,
        file_offset: u64,
        submitted_len: usize,
        fill: usize,
    }

    /// Continuous single-handle async overlapped sequential writer (Windows).
    ///
    /// Keeps up to `RING_SLOTS × BLOCK_SIZE` (8 × 2 MiB = 16 MiB) of `WriteFile` requests
    /// in flight with explicit `OVERLAPPED` offsets and **zero stop-and-wait stall**
    /// between chunks. Exposes a strictly monotonic `completed_offset` watermark so callers
    /// never checkpoint bytes that have not yet been acknowledged by the OS/SMB stack.
    pub struct OverlappedStreamWriter {
        file: File,
        raw_handle: isize,
        slots: Vec<WriteIoSlot>,
        head: usize,
        tail: usize,
        in_flight_count: usize,
        next_submit_offset: u64,
        logical_pos: u64,
        completed_offset: u64,
        failed: bool,
    }

    impl OverlappedStreamWriter {
        /// Open (or create) `path` at `resume_end_offset`, truncating any orphaned bytes
        /// beyond `resume_end_offset` before accepting new sequential writes.
        pub fn open(path: &Path, resume_end_offset: u64) -> io::Result<Self> {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .read(false)
                .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OVERLAPPED)
                .open(path)?;
            // Safely discard any trailing uncheckpointed bytes from a previous interruption.
            file.set_len(resume_end_offset)?;
            let raw_handle = file.as_raw_handle() as isize;

            let mut slots: Vec<WriteIoSlot> = Vec::with_capacity(RING_SLOTS);
            for _ in 0..RING_SLOTS {
                let h_event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
                if h_event == 0 {
                    for s in slots.drain(..) {
                        unsafe { CloseHandle(s.ov.h_event) };
                    }
                    return Err(io::Error::last_os_error());
                }
                slots.push(WriteIoSlot {
                    ov: Box::new(Overlapped {
                        internal: 0,
                        internal_high: 0,
                        offset: 0,
                        offset_high: 0,
                        h_event,
                    }),
                    buf: vec![0u8; BLOCK_SIZE],
                    in_flight: false,
                    ready_done: false,
                    file_offset: 0,
                    submitted_len: 0,
                    fill: 0,
                });
            }

            Ok(Self {
                file,
                raw_handle,
                slots,
                head: 0,
                tail: 0,
                in_flight_count: 0,
                next_submit_offset: resume_end_offset,
                logical_pos: resume_end_offset,
                completed_offset: resume_end_offset,
                failed: false,
            })
        }

        fn finish_short_write_sync(
            raw_handle: isize,
            slot: &mut WriteIoSlot,
            mut written: usize,
        ) -> io::Result<()> {
            while written < slot.submitted_len {
                let tail_off = slot.file_offset + written as u64;
                let tail_len = (slot.submitted_len - written) as u32;
                slot.ov.internal = 0;
                slot.ov.internal_high = 0;
                slot.ov.offset = tail_off as u32;
                slot.ov.offset_high = (tail_off >> 32) as u32;
                let mut more: u32 = 0;
                let ok = unsafe {
                    WriteFile(
                        raw_handle,
                        slot.buf.as_ptr().add(written),
                        tail_len,
                        &mut more,
                        &mut *slot.ov,
                    )
                };
                if ok == 0 {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_IO_PENDING {
                        let w = unsafe {
                            GetOverlappedResult(raw_handle, &mut *slot.ov, &mut more, 1)
                        };
                        if w == 0 {
                            return Err(io::Error::from_raw_os_error(unsafe {
                                GetLastError()
                            } as i32));
                        }
                    } else {
                        return Err(io::Error::from_raw_os_error(code as i32));
                    }
                }
                if more == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short overlapped write stalled with 0 bytes written",
                    ));
                }
                written += more as usize;
            }
            Ok(())
        }

        fn wait_tail(&mut self) -> io::Result<()> {
            if self.in_flight_count == 0 {
                return Ok(());
            }
            let idx = self.tail;
            let raw_handle = self.raw_handle;
            let slot = &mut self.slots[idx];

            if !slot.ready_done {
                let mut transferred: u32 = 0;
                let ok = unsafe {
                    GetOverlappedResult(raw_handle, &mut *slot.ov, &mut transferred, 1)
                };
                if ok == 0 {
                    let err_code = unsafe { GetLastError() };
                    slot.in_flight = false;
                    slot.ready_done = false;
                    slot.fill = 0;
                    self.in_flight_count -= 1;
                    self.tail = (self.tail + 1) % RING_SLOTS;
                    self.failed = true;
                    return Err(io::Error::from_raw_os_error(err_code as i32));
                }
                if (transferred as usize) < slot.submitted_len {
                    if let Err(e) =
                        Self::finish_short_write_sync(raw_handle, slot, transferred as usize)
                    {
                        slot.in_flight = false;
                        slot.ready_done = false;
                        slot.fill = 0;
                        self.in_flight_count -= 1;
                        self.tail = (self.tail + 1) % RING_SLOTS;
                        self.failed = true;
                        return Err(e);
                    }
                }
            }

            let end_off = slot.file_offset + slot.submitted_len as u64;
            slot.in_flight = false;
            slot.ready_done = false;
            slot.fill = 0;
            self.in_flight_count -= 1;
            self.tail = (self.tail + 1) % RING_SLOTS;
            if end_off > self.completed_offset {
                self.completed_offset = end_off;
            }
            Ok(())
        }

        /// Non-blocking FIFO poll of completed in-flight writes.
        /// Advances and returns `completed_offset` without stalling the pipeline.
        pub fn poll_completed_offset(&mut self) -> io::Result<u64> {
            while self.in_flight_count > 0 {
                let idx = self.tail;
                let raw_handle = self.raw_handle;
                let slot = &mut self.slots[idx];

                if !slot.ready_done {
                    let mut transferred: u32 = 0;
                    let ok = unsafe {
                        GetOverlappedResult(raw_handle, &mut *slot.ov, &mut transferred, 0)
                    };
                    if ok == 0 {
                        let code = unsafe { GetLastError() };
                        if code == ERROR_IO_INCOMPLETE {
                            break;
                        }
                        slot.in_flight = false;
                        slot.ready_done = false;
                        slot.fill = 0;
                        self.in_flight_count -= 1;
                        self.tail = (self.tail + 1) % RING_SLOTS;
                        self.failed = true;
                        return Err(io::Error::from_raw_os_error(code as i32));
                    }
                    if (transferred as usize) < slot.submitted_len {
                        if let Err(e) =
                            Self::finish_short_write_sync(raw_handle, slot, transferred as usize)
                        {
                            slot.in_flight = false;
                            slot.ready_done = false;
                            slot.fill = 0;
                            self.in_flight_count -= 1;
                            self.tail = (self.tail + 1) % RING_SLOTS;
                            self.failed = true;
                            return Err(e);
                        }
                    }
                }

                let end_off = slot.file_offset + slot.submitted_len as u64;
                slot.in_flight = false;
                slot.ready_done = false;
                slot.fill = 0;
                self.in_flight_count -= 1;
                self.tail = (self.tail + 1) % RING_SLOTS;
                if end_off > self.completed_offset {
                    self.completed_offset = end_off;
                }
            }
            Ok(self.completed_offset)
        }

        fn submit_head(&mut self) -> io::Result<()> {
            let idx = self.head;
            let len = self.slots[idx].fill;
            if len == 0 {
                return Ok(());
            }
            let offset = self.next_submit_offset;
            let raw_handle = self.raw_handle;
            let slot = &mut self.slots[idx];
            slot.ov.internal = 0;
            slot.ov.internal_high = 0;
            slot.ov.offset = offset as u32;
            slot.ov.offset_high = (offset >> 32) as u32;
            slot.file_offset = offset;
            slot.submitted_len = len;
            slot.ready_done = false;

            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    raw_handle,
                    slot.buf.as_ptr(),
                    len as u32,
                    &mut written,
                    &mut *slot.ov,
                )
            };

            if ok != 0 {
                if (written as usize) < len {
                    if let Err(e) = Self::finish_short_write_sync(raw_handle, slot, written as usize)
                    {
                        self.failed = true;
                        return Err(e);
                    }
                }
                self.next_submit_offset += len as u64;
                if self.in_flight_count == 0 {
                    // Nothing ahead of this slot — retire immediately without occupying the ring.
                    slot.fill = 0;
                    slot.in_flight = false;
                    slot.ready_done = false;
                    self.completed_offset = self.next_submit_offset;
                    self.head = (self.head + 1) % RING_SLOTS;
                    self.tail = self.head;
                } else {
                    // Preserve strict FIFO completion watermark behind older pending slots.
                    slot.in_flight = true;
                    slot.ready_done = true;
                    self.in_flight_count += 1;
                    self.head = (self.head + 1) % RING_SLOTS;
                }
                return Ok(());
            }

            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_IO_PENDING {
                slot.in_flight = true;
                slot.ready_done = false;
                self.in_flight_count += 1;
                self.next_submit_offset += len as u64;
                self.head = (self.head + 1) % RING_SLOTS;
                Ok(())
            } else {
                self.failed = true;
                Err(io::Error::from_raw_os_error(err_code as i32))
            }
        }

        /// Append `src` sequentially into the continuous async write ring.
        /// Never stalls until all `RING_SLOTS` blocks are genuinely in flight.
        pub fn write_all(&mut self, mut src: &[u8]) -> io::Result<()> {
            if self.failed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "overlapped writer previously failed",
                ));
            }
            while !src.is_empty() {
                if self.slots[self.head].in_flight {
                    self.wait_tail()?;
                }
                let idx = self.head;
                let avail = BLOCK_SIZE - self.slots[idx].fill;
                let take = avail.min(src.len());
                let fill = self.slots[idx].fill;
                self.slots[idx].buf[fill..fill + take].copy_from_slice(&src[..take]);
                self.slots[idx].fill += take;
                self.logical_pos += take as u64;
                src = &src[take..];

                if self.slots[idx].fill == BLOCK_SIZE {
                    self.submit_head()?;
                }
            }
            Ok(())
        }

        /// Submit any partial tail buffer and wait until ALL in-flight writes have completed.
        pub fn drain_all(&mut self) -> io::Result<u64> {
            if self.failed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "overlapped writer previously failed",
                ));
            }
            if !self.slots[self.head].in_flight && self.slots[self.head].fill > 0 {
                self.submit_head()?;
            }
            while self.in_flight_count > 0 {
                self.wait_tail()?;
            }
            if self.completed_offset != self.logical_pos {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!(
                        "overlapped writer offset mismatch after drain ({} != {})",
                        self.completed_offset, self.logical_pos
                    ),
                ));
            }
            Ok(self.completed_offset)
        }

        /// Drain all pending writes and issue `FlushFileBuffers` (`sync_all`).
        pub fn sync_all(&mut self) -> io::Result<u64> {
            let off = self.drain_all()?;
            self.file.sync_all()?;
            Ok(off)
        }

        fn cancel_and_drain(&mut self) {
            let has_kernel_pending = self.slots.iter().any(|s| s.in_flight && !s.ready_done);
            if has_kernel_pending {
                unsafe { CancelIoEx(self.raw_handle, ptr::null()) };
            }
            for slot in &mut self.slots {
                if slot.in_flight && !slot.ready_done {
                    let mut transferred: u32 = 0;
                    unsafe {
                        GetOverlappedResult(self.raw_handle, &mut *slot.ov, &mut transferred, 1);
                    }
                }
                slot.in_flight = false;
                slot.ready_done = false;
                slot.fill = 0;
            }
            self.in_flight_count = 0;
        }
    }

    impl Drop for OverlappedStreamWriter {
        fn drop(&mut self) {
            // MANDATORY safety invariant: cancel & drain ALL in-flight kernel writes
            // before freeing `Box<Overlapped>` or `Vec<u8>` buffers!
            self.cancel_and_drain();
            for slot in &self.slots {
                if slot.ov.h_event != 0 {
                    unsafe { CloseHandle(slot.ov.h_event) };
                }
            }
            let _ = &self.file;
        }
    }
}

/// Platform-unified sequential pack reader:
/// - Windows: continuous single-handle `FILE_FLAG_OVERLAPPED` ring (8 × 2 MiB in flight)
/// - Linux/Unix: `PackShardReader` positional striped reader
pub enum SeqPackReader {
    #[cfg(windows)]
    Overlapped(overlapped::OverlappedStreamReader),
    #[cfg(not(windows))]
    Striped(PackShardReader),
}

impl SeqPackReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::Overlapped(overlapped::OverlappedStreamReader::open(path)?))
        }
        #[cfg(not(windows))]
        {
            Ok(Self::Striped(PackShardReader::open(path)?))
        }
    }

    pub fn len(&self) -> u64 {
        match self {
            #[cfg(windows)]
            Self::Overlapped(r) => r.len(),
            #[cfg(not(windows))]
            Self::Striped(r) => r.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn read_exact_at(&mut self, offset: u64, dst: &mut [u8]) -> io::Result<()> {
        match self {
            #[cfg(windows)]
            Self::Overlapped(r) => r.read_exact_at(offset, dst),
            #[cfg(not(windows))]
            Self::Striped(r) => r.read_exact_at(offset, dst),
        }
    }
}

/// Platform-unified sequential pack writer:
/// - Windows: continuous single-handle `FILE_FLAG_OVERLAPPED` ring (8 × 2 MiB in flight)
/// - Linux/Unix: 4 MiB `BufWriter<File>` fallback
pub enum SeqPackWriter {
    #[cfg(windows)]
    Overlapped(overlapped::OverlappedStreamWriter),
    #[cfg(not(windows))]
    Buffered {
        writer: io::BufWriter<File>,
        flushed_offset: u64,
    },
}

impl SeqPackWriter {
    pub fn open(path: &Path, resume_end_offset: u64) -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self::Overlapped(overlapped::OverlappedStreamWriter::open(
                path,
                resume_end_offset,
            )?))
        }
        #[cfg(not(windows))]
        {
            use std::io::{Seek, SeekFrom};
            let mut file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .read(false)
                .open(path)?;
            file.set_len(resume_end_offset)?;
            file.seek(SeekFrom::Start(resume_end_offset))?;
            Ok(Self::Buffered {
                writer: io::BufWriter::with_capacity(4 * 1024 * 1024, file),
                flushed_offset: resume_end_offset,
            })
        }
    }

    pub fn write_all(&mut self, src: &[u8]) -> io::Result<()> {
        match self {
            #[cfg(windows)]
            Self::Overlapped(w) => w.write_all(src),
            #[cfg(not(windows))]
            Self::Buffered { writer, .. } => writer.write_all(src),
        }
    }

    /// Return the highest contiguous byte offset acknowledged by the OS/SMB stack
    /// without stalling the active write ring.
    pub fn poll_completed_offset(&mut self) -> io::Result<u64> {
        match self {
            #[cfg(windows)]
            Self::Overlapped(w) => w.poll_completed_offset(),
            #[cfg(not(windows))]
            Self::Buffered { flushed_offset, .. } => Ok(*flushed_offset),
        }
    }

    /// Flush all buffered and in-flight writes to the OS handle (no fsync yet).
    pub fn drain_all(&mut self) -> io::Result<u64> {
        match self {
            #[cfg(windows)]
            Self::Overlapped(w) => w.drain_all(),
            #[cfg(not(windows))]
            Self::Buffered {
                writer,
                flushed_offset,
            } => {
                use std::io::Seek;
                writer.flush()?;
                *flushed_offset = writer.get_ref().stream_position()?;
                Ok(*flushed_offset)
            }
        }
    }

    /// Drain all buffered/in-flight writes and issue `sync_all()`.
    pub fn sync_all(&mut self) -> io::Result<u64> {
        match self {
            #[cfg(windows)]
            Self::Overlapped(w) => w.sync_all(),
            #[cfg(not(windows))]
            Self::Buffered {
                writer,
                flushed_offset,
            } => {
                use std::io::Seek;
                writer.flush()?;
                writer.get_ref().sync_all()?;
                *flushed_offset = writer.get_ref().stream_position()?;
                Ok(*flushed_offset)
            }
        }
    }
}

/// Write `contents` to a sibling temp file, fsync, and rename into place.
pub fn atomic_write_file(target: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let temp_name = format!(".{}.{}.tmp", file_name, Uuid::new_v4().simple());
    let temp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(temp_name),
        _ => Path::new(&temp_name).to_path_buf(),
    };

    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&temp_path)?;
        f.write_all(contents)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }

    // On Windows, `rename` fails if the target already exists in some cases on older filesystems
    // or SMB shares; handle cleanly by attempting rename and falling back to remove+rename.
    match fs::rename(&temp_path, target) {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(windows)]
            if target.exists() {
                let backup = target.with_extension(format!("bak.{}", Uuid::new_v4().simple()));
                if fs::rename(target, &backup).is_ok() {
                    if let Err(e2) = fs::rename(&temp_path, target) {
                        let _ = fs::rename(&backup, target);
                        let _ = fs::remove_file(&temp_path);
                        return Err(e2);
                    }
                    let _ = fs::remove_file(&backup);
                    return Ok(());
                }
            }
            let _ = fs::remove_file(&temp_path);
            Err(err)
        }
    }
}

/// Verify read/write/delete permissions inside `dir` using a unique probe file.
pub fn verify_directory_writable(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("directory does not exist: {}", dir.display()),
        ));
    }

    let token = Uuid::new_v4().to_string();
    let payload = format!("gvault-write-probe:{}", token);
    let probe_path = dir.join(format!(".gvault_probe_{}.tmp", token));

    let result = (|| -> io::Result<()> {
        {
            let mut file = File::create(&probe_path)?;
            file.write_all(payload.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
        }

        let mut read_back = String::new();
        {
            let mut file = File::open(&probe_path)?;
            file.read_to_string(&mut read_back)?;
        }

        if read_back != payload {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "write probe verification failed: read-back mismatch",
            ));
        }

        Ok(())
    })();

    let remove_res = fs::remove_file(&probe_path);
    result?;
    remove_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_host_with_relative_share_paths() {
        let p1 = normalize_vault_path("DELL-INSPIRON", r"\Games\VAULT").unwrap();
        assert_eq!(p1.host, "DELL-INSPIRON");
        assert_eq!(p1.share, "Games");
        assert_eq!(p1.subpath, "VAULT");
        #[cfg(windows)]
        assert_eq!(p1.full_path, r"\\DELL-INSPIRON\Games\VAULT");

        let p2 = normalize_vault_path("192.168.1.42", "Storage/Backups/VAULT").unwrap();
        assert_eq!(p2.share, "Storage");
        #[cfg(windows)]
        assert_eq!(p2.full_path, r"\\192.168.1.42\Storage\Backups\VAULT");

        let p3 = normalize_vault_path("NAS", r"\Games").unwrap();
        assert_eq!(p3.share, "Games");
        assert!(p3.subpath.is_empty());
        #[cfg(windows)]
        assert_eq!(p3.full_path, r"\\NAS\Games");
    }

    #[test]
    fn accepts_matching_full_unc_and_rejects_mismatch() {
        let ok = normalize_vault_path("DELL-INSPIRON", r"\\dell-inspiron\Games\VAULT").unwrap();
        assert_eq!(ok.share, "Games");

        let err = normalize_vault_path("DELL-INSPIRON", r"\\OTHER-PC\Games\VAULT").unwrap_err();
        assert!(matches!(err, PathValidationError::HostMismatch { .. }));
    }

    #[test]
    fn rejects_traversal_and_invalid_chars() {
        assert!(matches!(
            normalize_vault_path("NAS", r"\Games\..\Secret"),
            Err(PathValidationError::PathTraversal)
        ));
        assert!(matches!(
            normalize_vault_path("NAS", r"\Games\Bad*Name"),
            Err(PathValidationError::InvalidCharacter('*'))
        ));
        assert!(matches!(
            normalize_vault_path("NAS", r"\\"),
            Err(PathValidationError::MissingShare)
        ));
    }

    #[test]
    fn atomic_write_and_write_probe_work() {
        let dir = tempfile::tempdir().unwrap();
        verify_directory_writable(dir.path()).unwrap();

        let target = dir.path().join("nested").join("test.txt");
        atomic_write_file(&target, b"first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");

        atomic_write_file(&target, b"second").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");
    }

    #[test]
    fn parallel_pack_shard_reader_matches_exact_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pack_000001.gvp");

        // 11 MiB non-repeating pattern forces multi-handle striped reads (>= 8 MiB threshold)
        // AND uneven stripe lengths (not divisible by 4).
        let total_len = 11 * 1024 * 1024 + 137;
        let mut expected = Vec::with_capacity(total_len);
        let mut x: u64 = 0x517C_C1B7_2722_0A95;
        for _ in 0..(total_len / 8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            expected.extend_from_slice(&x.to_le_bytes());
        }
        expected.resize(total_len, 0xA5);
        fs::write(&path, &expected).unwrap();

        let reader = PackShardReader::open(&path).unwrap();
        assert_eq!(reader.len(), total_len as u64);

        // Full multi-stripe parallel read
        let mut full = vec![0u8; total_len];
        reader.read_exact_at(0, &mut full).unwrap();
        assert_eq!(full, expected);

        // Sub-slice crossing stripe boundaries
        let offset = 1_234_567u64;
        let slice_len = 9 * 1024 * 1024 + 55;
        let mut sub = vec![0u8; slice_len];
        reader.read_exact_at(offset, &mut sub).unwrap();
        assert_eq!(sub, expected[offset as usize..offset as usize + slice_len]);

        // Past-EOF must fail loudly
        let mut oob = vec![0u8; 64];
        assert!(reader.read_exact_at(total_len as u64 - 16, &mut oob).is_err());
    }

    #[test]
    fn seq_pack_reader_streams_wraps_ring_skips_and_seeks_safely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pack_overlapped.gvp");

        // 23 MiB + odd bytes forces the 8 × 2 MiB (16 MiB) async ring to wrap around completely!
        let total_len = 23 * 1024 * 1024 + 321;
        let mut expected = Vec::with_capacity(total_len);
        let mut x: u64 = 0xD1B5_4A32_D192_ED03;
        for _ in 0..(total_len / 8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            expected.extend_from_slice(&x.to_le_bytes());
        }
        expected.resize(total_len, 0x5A);
        fs::write(&path, &expected).unwrap();

        let mut reader = SeqPackReader::open(&path).unwrap();
        assert_eq!(reader.len(), total_len as u64);

        // 1. Continuous uneven-chunk streaming across the entire 23 MiB file
        let mut rebuilt = Vec::with_capacity(total_len);
        let mut offset = 0usize;
        let chunk_sizes = [1_500_000, 3_333_333, 5_000_000, 2_097_152, 4_194_304];
        let mut ci = 0;
        while offset < total_len {
            let take = chunk_sizes[ci % chunk_sizes.len()].min(total_len - offset);
            ci += 1;
            let mut buf = vec![0u8; take];
            reader.read_exact_at(offset as u64, &mut buf).unwrap();
            rebuilt.extend_from_slice(&buf);
            offset += take;
        }
        assert_eq!(rebuilt, expected);

        // 2. Backward reset + forward small gap skip (inside ring)
        let mut slice1 = vec![0u8; 500_000];
        reader.read_exact_at(100_000, &mut slice1).unwrap();
        assert_eq!(slice1, expected[100_000..600_000]);

        let mut slice2 = vec![0u8; 300_000];
        reader.read_exact_at(2_000_000, &mut slice2).unwrap();
        assert_eq!(slice2, expected[2_000_000..2_300_000]);

        // 3. Past-EOF must fail loudly
        let mut oob = vec![0u8; 128];
        assert!(reader.read_exact_at(total_len as u64 - 10, &mut oob).is_err());

        // 4. Early drop with full async ring in flight (must cancel & drain cleanly)
        let mut early = SeqPackReader::open(&path).unwrap();
        let mut tiny = vec![0u8; 64];
        early.read_exact_at(0, &mut tiny).unwrap();
        assert_eq!(tiny, expected[..64]);
        drop(early);
    }

    #[test]
    fn seq_pack_writer_streams_wraps_ring_resumes_and_drops_safely() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pack_write_overlapped.gvp");

        // 23 MiB + odd bytes forces the 8 × 2 MiB (16 MiB) async write ring to wrap cleanly.
        let total_len = 23 * 1024 * 1024 + 457;
        let mut expected = Vec::with_capacity(total_len);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..(total_len / 8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            expected.extend_from_slice(&x.to_le_bytes());
        }
        expected.resize(total_len, 0x3C);

        // 1. Stream uneven chunks, verifying monotonic `completed_offset` watermark
        let mut writer = SeqPackWriter::open(&path, 0).unwrap();
        let chunk_sizes = [1_500_000, 3_333_333, 5_000_000, 2_097_152, 4_194_304];
        let mut offset = 0usize;
        let mut last_watermark = 0u64;
        let mut ci = 0;
        while offset < total_len {
            let take = chunk_sizes[ci % chunk_sizes.len()].min(total_len - offset);
            ci += 1;
            writer.write_all(&expected[offset..offset + take]).unwrap();
            offset += take;
            let wm = writer.poll_completed_offset().unwrap();
            assert!(wm >= last_watermark);
            assert!(wm <= offset as u64);
            last_watermark = wm;
        }
        let final_off = writer.sync_all().unwrap();
        assert_eq!(final_off, total_len as u64);
        drop(writer);
        assert_eq!(fs::read(&path).unwrap(), expected);

        // 2. Resume truncation test: trim to mid-file, write replacement tail
        let resume_at = 5 * 1024 * 1024 + 123;
        let tail = vec![0xE7u8; 3 * 1024 * 1024 + 77];
        let mut resumed = SeqPackWriter::open(&path, resume_at as u64).unwrap();
        resumed.write_all(&tail).unwrap();
        let new_len = resumed.sync_all().unwrap();
        assert_eq!(new_len, (resume_at + tail.len()) as u64);
        drop(resumed);

        let actual = fs::read(&path).unwrap();
        assert_eq!(actual.len(), resume_at + tail.len());
        assert_eq!(&actual[..resume_at], &expected[..resume_at]);
        assert_eq!(&actual[resume_at..], &tail[..]);

        // 3. Early drop with in-flight async writes (must cancel & drain without UB)
        let mut early = SeqPackWriter::open(&dir.path().join("early_drop.gvp"), 0).unwrap();
        early.write_all(&expected[..10 * 1024 * 1024]).unwrap();
        drop(early);
    }
}
