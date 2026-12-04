#![forbid(clippy::indexing_slicing)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::as_conversions)]
#![forbid(clippy::arithmetic_side_effects)]
#![forbid(clippy::integer_division)]
#![forbid(clippy::expect_used)]
#![forbid(clippy::unreachable)]
#![forbid(clippy::todo)]
#![forbid(clippy::float_cmp)]
#![forbid(unsafe_code)]
use crate::w1types::Rcc;
use crate::{checked_cast, w1utils};

const FILE_HEAD_LEN: usize = 9;

use std::cell::{Cell, RefCell};
use std::cmp::min;
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
///no cm
pub(crate) struct DataDrain {
    ///no cm
    pub(crate) ptr_in_head: usize,
    ///no cm
    pub(crate) ptr_in_body: usize,
    ///no cm
    pub(crate) len_of_head: usize,
    ///no cm
    pub(crate) head: [u8; FILE_HEAD_LEN],
}

/// Interior-mutable tentative cursor used by `&self` read methods.
#[derive(Debug)]
pub(crate) struct WeakDrain(Cell<Option<DataDrain>>);

impl WeakDrain {
    fn new(value: Option<DataDrain>) -> Self {
        Self(Cell::new(value))
    }

    fn get(&self) -> Option<DataDrain> {
        self.0.get()
    }

    fn set(&self, value: Option<DataDrain>) {
        self.0.set(value);
    }

    fn take(&self) -> Option<DataDrain> {
        self.0.take()
    }

    pub(crate) fn is_some(&self) -> bool {
        self.0.get().is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_none(&self) -> bool {
        self.0.get().is_none()
    }
}

impl Clone for WeakDrain {
    fn clone(&self) -> Self {
        Self::new(self.get())
    }
}

impl PartialEq for WeakDrain {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

/// Interior-mutable committed cursor.
#[derive(Debug)]
pub(crate) struct StrongDrain(Cell<DataDrain>);

impl StrongDrain {
    fn new(value: DataDrain) -> Self {
        Self(Cell::new(value))
    }

    fn get(&self) -> DataDrain {
        self.0.get()
    }

    fn set(&self, value: DataDrain) {
        self.0.set(value);
    }
}

impl Clone for StrongDrain {
    fn clone(&self) -> Self {
        Self::new(self.get())
    }
}

impl PartialEq for StrongDrain {
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl PartialEq<DataDrain> for StrongDrain {
    fn eq(&self, other: &DataDrain) -> bool {
        self.get() == *other
    }
}

#[derive(Debug, PartialEq, Clone)]
pub(crate) struct Drain {
    pub(crate) weak: WeakDrain,
    pub(crate) strong: StrongDrain,
}

impl Drain {
    pub fn get(&self) -> Self {
        self.clone()
    }
}

///The WSFileSplitter structure is needed to split the data stream into separate
/// user-defined  files of arbitrary length and to create files from user data
///  for transmission over a TCP-like data stream.
///  In protocols where there is no data splitting and data is not marked.
///  The maximum file size is (2^64) - 9 bytes.
#[derive(Debug, PartialEq, Clone)]
pub struct WSFileSplitter {
    pub(crate) max_len_of_file: Option<usize>,
    /// Outgoing file and its transactional cursor.
    ///
    /// `Drain::strong` is the committed cursor. `Drain::weak` is the tentative
    /// cursor advanced by `file_to_slices` and is moved into `strong` only by
    /// `commit_send` after the transport accepts a real packet.
    pub(crate) send_file: Option<(Drain, Rcc<Box<[u8]>>)>,
    /// Incoming file and its transactional cursor.
    ///
    /// `Drain::strong` is the committed cursor. `Drain::weak` is advanced by
    /// `slices_to_files_as_iter` and is moved into `strong` by `commit_recv`
    /// after the reassembly call succeeds. The body buffer is interior-mutable so
    /// receive reads can keep a `&self` signature.
    pub(crate) recv_data: Option<(Drain, RefCell<Option<Vec<u8>>>)>,
}

impl WSFileSplitter {
    /// Fallback file-size limit used by [`WSFileSplitter::new_for_network`] when
    /// the connection parameters leave `max_len_file` unset.
    pub const DEFAULT_MAX_RECV_FILE_SIZE: usize = 10 * 1024 * 1024;

    /// Creates a splitter for a network connection.
    ///
    /// Unlike [`WSFileSplitter::new`], `None` does not disable the limit: the
    /// connection gets [`Self::DEFAULT_MAX_RECV_FILE_SIZE`] instead. This keeps a
    /// peer from growing reassembly memory without bound.
    pub fn new(max_len_of_file: Option<usize>) -> Result<Self, String> {
        Self::new_hidden(max_len_of_file.or(Some(Self::DEFAULT_MAX_RECV_FILE_SIZE)))
    }

    ///max_len_of_file is a variable that limits the maximum size of incoming and
    /// outgoing files.  This is necessary to prevent systems with
    ///  limited resources from allocating memory for very large files.
    ///  If the limitation is not needed, leave the value as None.
    ///  For network connections, use [`Self::new_for_network`].
    fn new_hidden(max_len_of_file: Option<usize>) -> Result<Self, String> {
        if let Some(x) = max_len_of_file
            && x == 0
        {
            return Err("max_len_of_recv must be greater than zero".to_string());
        }

        Ok(Self {
            max_len_of_file,
            send_file: None,
            recv_data: Some((
                Drain {
                    weak: WeakDrain::new(None),
                    strong: StrongDrain::new(DataDrain::default()),
                },
                RefCell::new(None),
            )),
        })
    }
    /// Move the committed send cursor forward and consume a finished file.
    ///
    /// `file_to_slices` writes only to `Drain::weak`. After the transport accepts a
    /// real packet, this method moves that cursor into `Drain::strong`. If the whole
    /// file was consumed, the outgoing file is removed so `write_new_rc_file` can
    /// accept the next one.
    pub(crate) fn commit_send(&mut self) -> Result<(), String> {
        let complete = {
            let Some((drain, file)) = self.send_file.as_mut() else {
                return Ok(());
            };
            let weak = drain.weak.take().ok_or_else(|| {
                "commit_send: no pending file_to_slices read to commit".to_string()
            })?;
            drain.strong.set(weak);
            let strong = drain.strong.get();
            strong.ptr_in_head == strong.len_of_head && strong.ptr_in_body == file.len()
        };
        if complete {
            self.send_file = None;
        }
        Ok(())
    }

    /// Drop the tentative send cursor without advancing the committed cursor.
    ///
    /// Used after a fake packet, a build error, or a transport error.
    pub(crate) fn abort_send(&self) {
        if let Some((drain, _)) = self.send_file.as_ref() {
            drain.weak.set(None);
        }
    }

    /// Move the tentative receive cursor into the committed cursor.
    ///
    /// `slices_to_files_as_iter` writes only to `Drain::weak`. Call this after it
    /// returns successfully and before the next receive read. An empty read leaves
    /// the committed cursor unchanged.
    pub(crate) fn commit_recv(&self) -> Result<(), String> {
        let Some((drain, _)) = self.recv_data.as_ref() else {
            return Ok(());
        };
        if let Some(weak) = drain.weak.take() {
            drain.strong.set(weak);
        }
        Ok(())
    }

    /// Drop the tentative receive cursor without advancing the committed cursor.
    #[allow(dead_code)]
    pub(crate) fn abort_recv(&self) {
        if let Some((drain, _)) = self.recv_data.as_ref() {
            drain.weak.set(None);
        }
    }

    /// Start a receive read, rejecting a second uncommitted read.
    fn start_recv_snapshot(&self) -> Result<(), String> {
        let Some((drain, _)) = self.recv_data.as_ref() else {
            return Err("slices_to_files_as_iter: recv_data is None".to_string());
        };
        if drain.weak.is_some() {
            return Err(
                "slices_to_files_as_iter: previous read is not committed; call commit_recv"
                    .to_string(),
            );
        }
        let strong = drain.strong.get();
        if Self::cursor_is_active(strong) {
            drain.weak.set(Some(strong));
        }
        Ok(())
    }

    /// Decode the declared body length once the header is complete.
    fn declared_len_from_cursor(cursor: &DataDrain) -> Option<usize> {
        let header_total = cursor.len_of_head.checked_add(1)?;
        if cursor.ptr_in_head < header_total {
            return None;
        }
        let head_end = cursor.len_of_head.checked_add(1)?;
        let head_len_slice = cursor.head.get(1..head_end)?;
        let len_u64 = w1utils::bytes_to_u64(head_len_slice).ok()?;
        checked_cast!(len_u64 => usize, err "declared length conversion to usize failed").ok()
    }

    /// A cursor is complete when the header is decoded and the body is full.
    fn cursor_is_complete(cursor: DataDrain) -> bool {
        let Some(declared_len) = Self::declared_len_from_cursor(&cursor) else {
            return false;
        };
        cursor.ptr_in_body >= declared_len
    }

    /// A cursor is active when it belongs to a started but unfinished file.
    fn cursor_is_active(cursor: DataDrain) -> bool {
        cursor.len_of_head > 0 && !Self::cursor_is_complete(cursor)
    }

    /// Write a new file get a file, Rc<Vec<u8>> Rc is used to minimize the overhead of
    ///  copying data to a new vector. Only one file can be in the WSFileSplitter
    /// structure  at a time. To find out if a file is in the structure, call
    /// remaining_len_of_rc_file(&self).
    pub fn write_new_rc_file(&mut self, rc_file: Rcc<Box<[u8]>>) -> Result<(), String> {
        if self.send_file.is_some() {
            return Err("WSFileSplitter already has an unprocessed file ".to_string());
        }
        if let Some(x) = self.max_len_of_file
            && rc_file.len() > x
        {
            return Err("rc_file length greater than max_len_of_recv".to_string());
        }
        if rc_file.is_empty() {
            return Err("rc_file must be greater than zero".to_string());
        }

        //Calculates how many bytes the file size will fit into
        let cap_head_of_rc = w1utils::len_u64_as_bytes(
            checked_cast!(rc_file.len() => u64, err "rc_file.len() conversion to u64 failed")?,
        );

        let head_len_with_marker = cap_head_of_rc
            .checked_add(1)
            .ok_or("overflow in cap_head_of_rc + 1")?;
        if head_len_with_marker > FILE_HEAD_LEN {
            return Err(
                "file header (u64 as bytes len + 1 byte length) is larger than FILE_HEAD_LEN"
                    .to_string(),
            );
        }

        let mut new_file = DataDrain {
            ptr_in_head: 0,
            ptr_in_body: 0,
            len_of_head: head_len_with_marker,
            head: [0; FILE_HEAD_LEN],
        };
        //The structure of the slice contained in WSFileSplitter is as follows:
        // |-----------------------|---------------------------------------|------------------|
        // | 1 byte length counter |length of user data (from 1 to 8 bytes)|bytes of user data|
        // |-----------------------|---------------------------------------|------------------|

        *new_file.head.get_mut(0).ok_or("invalid head index 0")? =
            checked_cast!(cap_head_of_rc => u8, err "cap_head_of_rc conversion to u8 failed")?;

        let end = 1usize
            .checked_add(cap_head_of_rc)
            .ok_or("overflow in 1 + cap_head_of_rc")?;
        let head_slice = new_file
            .head
            .get_mut(1..end)
            .ok_or("invalid head range for length encoding")?;

        w1utils::u64_to_1_8bytes(
            checked_cast!(rc_file.len() => u64, err "rc_file.len() conversion to u64 failed")?,
            head_slice,
        )?;

        self.send_file = Some((
            Drain {
                weak: WeakDrain::new(None),
                strong: StrongDrain::new(new_file),
            },
            rc_file,
        ));
        Ok(())
    }

    ///file_to_slices accepts multiple slices of varying lengths and copies file data
    /// into them.  IMPORTANT: file_to_slices DOES NOT MARK THE SEQUENCE OF SLICES IN
    /// ANY WAY!  THE ORDER IN WHICH THE SLICES WERE TRANSFERRED
    ///  IS THE ORDER IN WHICH THEY MUST BE RECEIVED IN slices_to_file!.
    ///
    ///Note that slices can be of any length.
    ///  If a slice is shorter than the file or the remaining part of the file,
    ///  the remaining end of the slice will be filled with zeros.
    ///  To calculate the slice length more optimally,
    ///  you can find out the size of the remaining bytes by calling
    /// remaining_len_of_rc_file($self).
    ///
    ///  If the file bytes in the structure have ended, and
    /// remaining_len_of_rc_file($self) == None,  then the structure can accept the
    /// next file in write_new_rc_file(). This function returns -> Option<usize>
    /// because it involves remaining_len_of_rc_file($self) internally, so if
    /// file_to_slices() == None, it means the file is finished.
    ///
    /// The read is transactional: this method snapshots `Drain::strong` into
    /// `Drain::weak` and advances only the weak cursor. Call [`Self::commit_send`]
    /// after the transport accepts a real packet, or [`Self::abort_send`] after a
    /// fake packet or an error. Calling this method again before commit/abort returns
    /// an error; this prevents a double read from silently consuming file bytes twice.
    ///
    /// An `Err` means the send-side bookkeeping is inconsistent. The splitter
    /// must not be reused after such an error.
    ///

    pub fn file_to_slices(&self, slice: &mut [u8]) -> Result<Option<usize>, String> {
        let mut how_much_left = 0;

        if let Some((drain, file)) = &self.send_file {
            if drain.weak.is_some() {
                return Err(
                    "file_to_slices: previous read is not committed; call commit_send or \
                     abort_send"
                        .to_string(),
                );
            }

            let mut cursor = drain.strong.get();
            let slice_after_head = if cursor.ptr_in_head < cursor.len_of_head {
                let remaining_head = cursor
                    .len_of_head
                    .checked_sub(cursor.ptr_in_head)
                    .ok_or("subtraction underflow: ptr_in_head > len_of_head")?;
                let min_len = min(slice.len(), remaining_head);

                let end = cursor
                    .ptr_in_head
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_head + min_len")?;
                let range = cursor.ptr_in_head..end;

                match (slice.get_mut(..min_len), cursor.head.get(range)) {
                    (Some(dest), Some(src)) => dest.copy_from_slice(src),
                    _ => return Err("invalid slice or head range for header copy".to_string()),
                }

                cursor.ptr_in_head = cursor
                    .ptr_in_head
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_head addition")?;
                slice
                    .get_mut(min_len..)
                    .ok_or("invalid slice range after header copy")?
            } else {
                slice
            };

            if cursor.ptr_in_body < file.len() {
                let remaining_body = file
                    .len()
                    .checked_sub(cursor.ptr_in_body)
                    .ok_or("subtraction underflow: ptr_in_body > body length")?;
                let min_len = min(slice_after_head.len(), remaining_body);

                if min_len < slice_after_head.len() {
                    slice_after_head
                        .get_mut(min_len..)
                        .ok_or("invalid slice range for zero fill")?
                        .fill(0);
                }
                let end = cursor
                    .ptr_in_body
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_body + min_len")?;
                let range = cursor.ptr_in_body..end;
                match (slice_after_head.get_mut(..min_len), file.get(range)) {
                    (Some(dest), Some(src)) => dest.copy_from_slice(src),
                    _ => return Err("invalid slice or body range for body copy".to_string()),
                }
                cursor.ptr_in_body = cursor
                    .ptr_in_body
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_body addition")?;
            }

            let head_remaining = cursor.len_of_head.checked_sub(cursor.ptr_in_head).ok_or(
                "impossible state: len_of_head must be greater than or equal to ptr_in_head",
            )?;
            let body_remaining = file.len().checked_sub(cursor.ptr_in_body).ok_or(
                "impossible state: body length must be greater than or equal to ptr_in_body",
            )?;
            how_much_left = head_remaining
                .checked_add(body_remaining)
                .ok_or("usize overflow while calculating the remaining file length")?;
            drain.weak.set(Some(cursor));
        } else {
            slice.fill(0);
        }

        if 0 == how_much_left {
            // The weak cursor is committed by `commit_send`; the file stays present
            // so a fake packet or transport error can still abort the read.
            return Ok(None);
        }

        Ok(Some(how_much_left))
    }

    fn start_proc_file<'a>(&self, slice: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
        /*It's difficult to explain, but I'll try.
        This method is mainly needed when a new file is created,
        since it is assumed that files are transferred in a stream,
        in some external packets, so it is assumed that there
        may be some space between files in the stream
        (necessarily filled with noise), for example,
        a TCP stream. |head file1|file1 body |0,0,0,0,0,0,0, |head file2|file2 body |.
        When no file is active, this method skips all zeros until it finds a
        non-zero byte, checks that the first non-zero byte is in the range 1-8,
        creates the header cursor, and returns the slice after the marker.*/
        let Some((drain, body)) = self.recv_data.as_ref() else {
            return Err("start_proc_file: recv_data is None".to_string());
        };

        let weak = drain.weak.get();
        let strong = drain.strong.get();
        let body_started = body.borrow().is_some();
        let active = match weak {
            Some(cursor) => !Self::cursor_is_complete(cursor),
            None => Self::cursor_is_active(strong) || body_started,
        };

        if !active {
            let Some(index) = slice.iter().position(|&x| x > 0) else {
                return Ok(None);
            };
            let first_nonzero = *slice.get(index).ok_or("invalid index after position")?;
            if first_nonzero > 8 {
                return Err(
                    "error, the first non-zero byte of the file is greater than 8, the length \
                     of u64 must be greater than 0 and less than 9 bytes  "
                        .to_string(),
                );
            }
            let slice = slice
                .get(index..)
                .ok_or("invalid slice range after index")?;
            if slice.is_empty() {
                return Ok(None);
            }

            let len_of_head = checked_cast!(*slice.first().ok_or("empty slice for header length")? => usize, err "slice first element conversion to usize failed")?;
            let cursor = DataDrain {
                len_of_head,
                ptr_in_body: 0,
                ptr_in_head: 1,
                head: [0; FILE_HEAD_LEN],
            };
            // Framing (the marker byte) is committed immediately; the body
            // cursor remains transactional through `Drain::weak`.
            drain.strong.set(cursor);
            drain.weak.set(Some(cursor));
            *body.borrow_mut() = None;

            if 1 == slice.len() {
                return Ok(None);
            }
            return Ok(slice.get(1..));
        }

        if weak.is_none() {
            drain.weak.set(Some(strong));
        }
        if slice.is_empty() {
            return Ok(None);
        }
        Ok(Some(slice))
    }

    ///slices_to_file contains slices: chunks of files that are concatenated into files
    ///  (note that in this context,
    ///  the word "file" refers to a continuous byte array that can be divided
    ///  into any number of chunks of arbitrary length); the method concatenates
    ///  the files from a set of slices and returns them in Ok(files)
    ///
    /// This method collects every completed file into a `Box<[Box<[u8]>]>`.
    /// Use [`Self::slices_to_files_as_iter`] to process files incrementally
    /// without keeping all of them in memory.
    ///
    /// # Error contract
    ///
    /// Any `Err` means the stream position and the partially received file can no
    /// longer be trusted. A network caller must close the connection and drop the
    /// associated connection state instead of continuing with this splitter.
    pub fn slices_to_files(&self, slice: &[u8]) -> Result<Box<[Box<[u8]>]>, String> {
        let mut files = Vec::new();

        self.slices_to_files_as_iter(slice, |file| {
            let mut boxed = Vec::new();
            boxed.try_reserve_exact(file.len()).map_err(|e| {
                format!(
                    "failed to allocate completed file of {} bytes: {e}",
                    file.len()
                )
            })?;
            boxed.extend_from_slice(file);

            files.try_reserve(1).map_err(|e| {
                format!("failed to reserve memory for the completed file list: {e}")
            })?;
            files.push(boxed.into_boxed_slice());
            Ok(())
        })?;
        self.commit_recv()?;

        Ok(files.into_boxed_slice())
    }

    /// Incremental variant of [`Self::slices_to_files`].
    ///
    /// Calls `on_file` for every completed file in stream order. The slice
    /// passed to the callback is valid only for the duration of the callback;
    /// it points into the completed file buffer and must not be stored.
    ///
    /// An error returned by `on_file` is propagated unchanged. The completed
    /// file has already been removed from the splitter, so the caller must
    /// consider the stream position untrusted and drop the splitter unless it
    /// has an explicit resynchronization strategy.
    ///
    /// The read is transactional: this method snapshot-advances `Drain::weak` and
    /// leaves it pending. Call [`Self::commit_recv`] after a successful return, or
    /// [`Self::abort_recv`] if the bytes will be replayed. A second call before
    /// commit/abort returns an error; this prevents a double read.
    ///
    /// # Error contract
    ///
    /// Any `Err` means the stream position and the partially received file can no
    /// longer be trusted. A network caller must close the connection and drop the
    /// associated connection state instead of continuing with this splitter.
    pub fn slices_to_files_as_iter<F>(&self, slice: &[u8], mut on_file: F) -> Result<(), String>
    where
        F: FnMut(&mut Vec<u8>) -> Result<(), String>,
    {
        let mut slice = slice;
        let mut old_slice_len = slice.len();
        self.start_recv_snapshot()?;

        loop {
            let next_slice = self.start_proc_file(slice)?;
            slice = if let Some(slic) = next_slice {
                slic
            } else {
                return Ok(());
            };

            let Some((drain, body_cell)) = self.recv_data.as_ref() else {
                return Err(
                    "impossible state: recv_data is None while processing a file".to_string(),
                );
            };
            let mut cursor = drain
                .weak
                .get()
                .ok_or("impossible state: recv read snapshot was not created")?;

            let declared_len = if let Some(len) = Self::declared_len_from_cursor(&cursor) {
                len
            } else {
                let header_total = cursor
                    .len_of_head
                    .checked_add(1)
                    .ok_or("overflow in len_of_head + 1")?;
                let available = header_total
                    .checked_sub(cursor.ptr_in_head)
                    .ok_or("subtraction underflow: (len_of_head + 1) < ptr_in_head")?;
                let min_len = min(slice.len(), available);
                let head_start = cursor.ptr_in_head;
                let head_end = head_start
                    .checked_add(min_len)
                    .ok_or("overflow in head_start + min_len")?;
                let head_slice = cursor
                    .head
                    .get_mut(head_start..head_end)
                    .ok_or("invalid head range for copy")?;
                let src_slice = slice
                    .get(..min_len)
                    .ok_or("invalid source slice range for head copy")?;
                head_slice.copy_from_slice(src_slice);
                cursor.ptr_in_head = head_end;
                drain.weak.set(Some(cursor));
                slice = slice
                    .get(min_len..)
                    .ok_or("invalid slice range after head copy")?;

                if cursor.ptr_in_head < header_total {
                    return Ok(());
                }
                Self::declared_len_from_cursor(&cursor)
                    .ok_or("impossible state: header is complete but length is not decoded")?
            };

            if declared_len == 0 {
                return Err(
                    "An error occurred, the file size == 0 which is impossible, it's likely the \
                     file has been corrupted"
                        .to_string(),
                );
            }
            if let Some(max_len) = self.max_len_of_file
                && declared_len > max_len
            {
                return Err(
                    "The size of the received file exceeds the maximum max_len_of_file."
                        .to_string(),
                );
            }
            let max_vec_len = checked_cast!(
                isize::MAX => usize,
                err "isize::MAX conversion to usize failed"
            )?;
            if declared_len > max_vec_len {
                return Err(
                    "The declared file size is too large to be represented by Vec.".to_string(),
                );
            }

            let completed = {
                let mut body = body_cell.borrow_mut();
                let file_recv = body.get_or_insert_with(Vec::new);
                let available = declared_len
                    .checked_sub(cursor.ptr_in_body)
                    .ok_or("subtraction underflow: declared_len < ptr_in_body")?;
                let min_len = min(slice.len(), available);
                let dest_start = cursor.ptr_in_body;
                let dest_end = dest_start
                    .checked_add(min_len)
                    .ok_or("overflow in dest_start + min_len")?;

                if dest_end > file_recv.len() {
                    let additional = dest_end
                        .checked_sub(file_recv.len())
                        .ok_or("overflow while growing the received file buffer")?;
                    file_recv
                        .try_reserve(additional)
                        .map_err(|e| format!("failed to grow buffer for the received file: {e}"))?;
                    file_recv.resize(dest_end, 0);
                }
                let dest_slice = file_recv
                    .get_mut(dest_start..dest_end)
                    .ok_or("invalid destination range for body copy")?;
                let src_slice = slice
                    .get(..min_len)
                    .ok_or("invalid source slice range for body copy")?;
                dest_slice.copy_from_slice(src_slice);
                cursor.ptr_in_body = dest_end;
                drain.weak.set(Some(cursor));
                slice = slice
                    .get(min_len..)
                    .ok_or("invalid slice range after body copy")?;

                if cursor.ptr_in_body == declared_len {
                    Some(
                        body.take()
                            .ok_or("impossible state: completed file has no body buffer")?,
                    )
                } else {
                    None
                }
            };

            if let Some(mut completed_file) = completed {
                on_file(&mut completed_file)?;
            }

            if slice.is_empty() {
                break;
            }
            if old_slice_len == slice.len() {
                return Err(
                    "algorithm error: slice length did not decrease during file reassembly"
                        .to_string(),
                );
            }
            old_slice_len = slice.len();
        }
        Ok(())
    }
    ///Returns the full length of the received file,
    /// returns ONLY the length of the payload
    /// if the file header is not fully transmitted, returns None
    pub fn len_of_recv_file(&self) -> Option<usize> {
        let (drain, _) = self.recv_data.as_ref()?;
        let cursor = drain.weak.get().unwrap_or_else(|| drain.strong.get());
        if !Self::cursor_is_active(cursor) {
            return None;
        }
        Self::declared_len_from_cursor(&cursor)
    }

    ///full len of sending file
    pub fn len_of_send_file(&self) -> Option<usize> {
        self.send_file.as_ref().map(|rfile| rfile.1.len())
    }
    ///returns True if there is a started file in the structure
    pub fn i_have_some_recv(&self) -> bool {
        let Some((drain, body)) = self.recv_data.as_ref() else {
            return false;
        };
        let cursor = drain.weak.get().unwrap_or_else(|| drain.strong.get());
        Self::cursor_is_active(cursor) || body.borrow().is_some()
    }
    ///returns True if there is a started file in the structure
    pub fn i_have_some_send(&self) -> bool {
        self.send_file.is_some()
    }
    ///Returns the remaining length of the file send by the structure.
    ///
    ///the remaining length in bytes will be returned.
    pub fn remaining_len_of_send_file(&self) -> Result<Option<usize>, String> {
        let Some((drain, file)) = self.send_file.as_ref() else {
            return Ok(None);
        };
        if drain.weak.is_some() {
            return Err(
                "remaining_len_of_send_file: uncommitted file_to_slices read; call \
                 commit_send or abort_send"
                    .to_string(),
            );
        }

        let strong = drain.strong.get();
        let head_remaining = strong
            .len_of_head
            .checked_sub(strong.ptr_in_head)
            .ok_or("impossible state: len_of_head must be greater than or equal to ptr_in_head")?;
        let body_remaining = file
            .len()
            .checked_sub(strong.ptr_in_body)
            .ok_or("impossible state: body length must be greater than or equal to ptr_in_body")?;

        head_remaining
            .checked_add(body_remaining)
            .map(Some)
            .ok_or_else(|| "usize overflow while calculating the remaining file length".to_string())
    }
    ///Returns the remaining length of the file received by the structure.
    ///
    ///Note: if the file header was not transferred completely and
    /// the length field is incomplete, the method will return None;
    /// if the header was transferred completely,
    /// then the remaining length will be returned.
    pub fn remaining_len_of_recv_file(&self) -> Result<Option<usize>, String> {
        let Some((drain, _)) = self.recv_data.as_ref() else {
            return Ok(None);
        };
        if drain.weak.is_some() {
            return Err(
                "remaining_len_of_recv_file: uncommitted slices_to_files read; call \
                 commit_recv"
                    .to_string(),
            );
        }
        let cursor = drain.strong.get();
        if !Self::cursor_is_active(cursor) {
            return Ok(None);
        }
        let Some(declared_len) = Self::declared_len_from_cursor(&cursor) else {
            return Ok(None);
        };
        declared_len
            .checked_sub(cursor.ptr_in_body)
            .map(Some)
            .ok_or_else(|| {
                "impossible condition: ptr_in_body is greater than the declared file length"
                    .to_string()
            })
    }
}
