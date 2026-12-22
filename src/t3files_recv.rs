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

use std::cmp::min;

use crate::checked_cast;
use crate::t3files_m::{DataDrain, Drain, FILE_HEAD_LEN, RecvState, WSFileSplitter};
use crate::w1utils;

impl RecvState {
    /// Start a transaction by moving the committed body into the working slot.
    ///
    /// The `Vec` is moved, never cloned. The committed cursor/body remain
    /// untouched until [`Self::commit_read`].
    pub(crate) fn begin_read(&self) -> Result<(), String> {
        if self.drain.weak.is_some() {
            return Err(
                "slices_to_files_as_iter: previous read is not committed; call commit_recv"
                    .to_string(),
            );
        }
        let mut bodies = self
            .bodies
            .try_borrow_mut()
            .map_err(|_| "slices_to_files_as_iter: receive body is already borrowed".to_string())?;
        if bodies.working.is_some() {
            return Err(
                "slices_to_files_as_iter: previous read has uncommitted working body; \
                 call commit_recv or abort_recv"
                    .to_string(),
            );
        }
        bodies.working = bodies.committed.take();
        let strong = self.drain.strong.get();
        if WSFileSplitter::cursor_is_active(strong) {
            self.drain.weak.set(Some(strong));
        } else {
            self.drain.weak.set(None);
        }
        Ok(())
    }

    /// Commit the tentative cursor and working body as the new committed state.
    pub(crate) fn commit_read(&self) -> Result<(), String> {
        let mut bodies = self
            .bodies
            .try_borrow_mut()
            .map_err(|_| "commit_recv: receive body is already borrowed".to_string())?;
        if let Some(weak) = self.drain.weak.take() {
            self.drain.strong.set(weak);
        }
        bodies.committed = bodies.working.take();
        Ok(())
    }

    /// Drop tentative cursor/body and restore the committed body.
    ///
    /// The working buffer normally starts as the moved committed buffer (so no
    /// bytes are cloned), then grows by appending. Rolling back therefore keeps
    /// the committed prefix and truncates away only the tentative suffix.
    pub(crate) fn abort_read(&self) -> Result<(), String> {
        let strong = self.drain.strong.get();
        let active = WSFileSplitter::cursor_is_active(strong);
        let mut bodies = self
            .bodies
            .try_borrow_mut()
            .map_err(|_| "abort_recv: receive body is already borrowed".to_string())?;
        if let Some(mut working) = bodies.working.take() {
            if active && bodies.committed.is_none() {
                let prefix_len = strong.ptr_in_body;
                if prefix_len > 0 && working.len() < prefix_len {
                    bodies.working = Some(working);
                    return Err(
                        "abort_recv: committed receive body was consumed by a callback and cannot be restored"
                            .to_string(),
                    );
                }
                working.truncate(prefix_len);
                if prefix_len > 0 {
                    bodies.committed = Some(working);
                }
            }
        } else if active && strong.ptr_in_body > 0 && bodies.committed.is_none() {
            return Err(
                "abort_recv: committed receive body was consumed by a callback and cannot be restored"
                    .to_string(),
            );
        }
        self.drain.weak.set(None);
        Ok(())
    }

    /// Retain the committed prefix of a completed file for rollback.
    ///
    /// This runs after the callback returns and only truncates the existing
    /// buffer (no copy/allocation). If the callback moved the bytes out with
    /// `mem::take`, the prefix is gone and rollback cannot restore it.
    pub(crate) fn preserve_committed_prefix(&self, mut completed_file: Vec<u8>) {
        let strong = self.drain.strong.get();
        if !WSFileSplitter::cursor_is_active(strong) {
            return;
        }
        let Ok(mut bodies) = self.bodies.try_borrow_mut() else {
            return;
        };
        if bodies.committed.is_some() {
            return;
        }
        let prefix_len = strong.ptr_in_body;
        if prefix_len == 0 || completed_file.len() < prefix_len {
            return;
        }
        completed_file.truncate(prefix_len);
        bodies.committed = Some(completed_file);
    }

    pub(crate) fn has_any_body(&self) -> bool {
        match self.bodies.try_borrow() {
            Ok(bodies) => bodies.committed.is_some() || bodies.working.is_some(),
            Err(_) => false,
        }
    }
}

enum RecvStep {
    NeedMoreInput,
    Continue,
    CompletedFile(Vec<u8>),
}

impl WSFileSplitter {
    /// Move the tentative receive cursor/body into the committed state.
    ///
    /// `slices_to_files_as_iter` advances only `Drain::weak` and the working
    /// body. Call this after it returns successfully and before the next receive
    /// read. An empty read leaves the committed state unchanged.
    pub(crate) fn commit_recv(&self) -> Result<(), String> {
        let Some(state) = self.recv_data.as_ref() else {
            return Ok(());
        };
        state.commit_read()
    }

    /// Drop tentative receive state without advancing the committed cursor/body.
    #[allow(dead_code)]
    pub(crate) fn abort_recv(&self) -> Result<(), String> {
        let Some(state) = self.recv_data.as_ref() else {
            return Ok(());
        };
        state.abort_read()
    }

    /// Start a receive read, rejecting a second uncommitted read.
    fn start_recv_snapshot(&self) -> Result<(), String> {
        let Some(state) = self.recv_data.as_ref() else {
            return Err("slices_to_files_as_iter: recv_data is None".to_string());
        };
        state.begin_read()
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

    fn start_proc_file<'a>(&self, slice: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
        /*It's difficult to explain, but I'll try.
        This method is mainly needed when a new file is created,
        since it is assumed that files are transferred in a stream,
        in some external packets, so it is assumed that there
        may be some space between files in the stream
        (necessarily filled with zeros), for example,
        a TCP stream. |head file1|file1 body |0,0,0,0,0,0,0, |head file2|file2 body |.
        When no file is active, this method skips all zeros until it finds a
        non-zero byte, checks that the first non-zero byte is in the range 1-8,
        creates the header cursor, and returns the slice after the marker.*/
        let Some(state) = self.recv_data.as_ref() else {
            return Err("start_proc_file: recv_data is None".to_string());
        };
        let drain = &state.drain;
        let weak = drain.weak.get();
        let strong = drain.strong.get();
        let body_started = state
            .bodies
            .try_borrow()
            .map_err(|_| "start_proc_file: receive body is already borrowed".to_string())?
            .working
            .is_some();
        let active = match weak {
            Some(cursor) => !Self::cursor_is_complete(cursor),
            None => Self::cursor_is_active(strong) || body_started,
        };
        if !active {
            return self.start_new_recv_file(slice, drain);
        }
        if weak.is_none() {
            drain.weak.set(Some(strong));
        }
        if slice.is_empty() {
            return Ok(None);
        }
        Ok(Some(slice))
    }

    fn start_new_recv_file<'a>(
        &self,
        slice: &'a [u8],
        drain: &Drain,
    ) -> Result<Option<&'a [u8]>, String> {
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
        let len_of_head = checked_cast!(
            *slice.first().ok_or("empty slice for header length")? => usize,
            err "slice first element conversion to usize failed"
        )?;
        let cursor = DataDrain {
            len_of_head,
            ptr_in_body: 0,
            ptr_in_head: 1,
            head: [0; FILE_HEAD_LEN],
        };
        // Framing is tentative until commit_recv. The marker cursor lives in
        // weak while the committed cursor remains untouched.
        let Some(state) = self.recv_data.as_ref() else {
            return Err("start_proc_file: recv_data is None".to_string());
        };
        let mut bodies = state
            .bodies
            .try_borrow_mut()
            .map_err(|_| "start_proc_file: receive body is already borrowed".to_string())?;
        drain.weak.set(Some(cursor));
        bodies.working = None;
        if 1 == slice.len() {
            return Ok(None);
        }
        Ok(slice.get(1..))
    }

    fn read_declared_len(
        &self,
        slice: &mut &[u8],
        drain: &Drain,
        cursor: &mut DataDrain,
    ) -> Result<Option<usize>, String> {
        if let Some(len) = Self::declared_len_from_cursor(cursor) {
            return Ok(Some(len));
        }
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
        let src_slice = (*slice)
            .get(..min_len)
            .ok_or("invalid source slice range for head copy")?;
        head_slice.copy_from_slice(src_slice);
        cursor.ptr_in_head = head_end;
        drain.weak.set(Some(*cursor));
        *slice = (*slice)
            .get(min_len..)
            .ok_or("invalid slice range after head copy")?;
        if cursor.ptr_in_head < header_total {
            return Ok(None);
        }
        Self::declared_len_from_cursor(cursor)
            .map(Some)
            .ok_or_else(|| {
                "impossible state: header is complete but length is not decoded".to_string()
            })
    }

    fn validate_recv_length(&self, declared_len: usize) -> Result<(), String> {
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
                "The size of the received file exceeds the maximum max_len_of_file.".to_string(),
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
        Ok(())
    }

    fn copy_recv_body(
        &self,
        state: &RecvState,
        slice: &mut &[u8],
        cursor: &mut DataDrain,
        declared_len: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut bodies = state
            .bodies
            .try_borrow_mut()
            .map_err(|_| "slices_to_files_as_iter: receive body is already borrowed".to_string())?;
        let body = &mut bodies.working;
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
        let src_slice = (*slice)
            .get(..min_len)
            .ok_or("invalid source slice range for body copy")?;
        dest_slice.copy_from_slice(src_slice);
        cursor.ptr_in_body = dest_end;
        state.drain.weak.set(Some(*cursor));
        *slice = (*slice)
            .get(min_len..)
            .ok_or("invalid slice range after body copy")?;
        if cursor.ptr_in_body == declared_len {
            return body
                .take()
                .map(Some)
                .ok_or_else(|| "impossible state: completed file has no body buffer".to_string());
        }
        Ok(None)
    }

    fn advance_recv_file(&self, slice: &mut &[u8]) -> Result<RecvStep, String> {
        let Some(state) = self.recv_data.as_ref() else {
            return Err("impossible state: recv_data is None while processing a file".to_string());
        };
        let mut cursor = state
            .drain
            .weak
            .get()
            .ok_or("impossible state: recv read snapshot was not created")?;
        let declared_len = match self.read_declared_len(slice, &state.drain, &mut cursor)? {
            Some(len) => len,
            None => return Ok(RecvStep::NeedMoreInput),
        };
        self.validate_recv_length(declared_len)?;
        match self.copy_recv_body(state, slice, &mut cursor, declared_len)? {
            Some(file) => Ok(RecvStep::CompletedFile(file)),
            None => Ok(RecvStep::Continue),
        }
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
            files.try_reserve(1).map_err(|e| {
                format!("failed to reserve memory for the completed file list: {e}")
            })?;
            files.push(std::mem::take(file).into_boxed_slice());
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
    /// file has already been removed from the tentative working body, so the
    /// caller must consider the stream position untrusted and drop the splitter
    /// unless it has an explicit resynchronization strategy. In particular, the
    /// callback may already have produced side effects; `abort_recv` cannot undo
    /// those side effects.
    ///
    /// The read is transactional: this method advances only `Drain::weak` and the
    /// working body, leaving both pending. `commit_recv` moves them into committed
    /// state, or `abort_recv` drops them if the bytes will be replayed. A second
    /// call before commit/abort returns an error; this prevents a double read.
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
            let Some(next_slice) = self.start_proc_file(slice)? else {
                return Ok(());
            };
            slice = next_slice;
            match self.advance_recv_file(&mut slice)? {
                RecvStep::NeedMoreInput => return Ok(()),
                RecvStep::Continue => {},
                RecvStep::CompletedFile(mut completed_file) => {
                    let callback_result = on_file(&mut completed_file);
                    if let Some(state) = self.recv_data.as_ref() {
                        state.preserve_committed_prefix(completed_file);
                    }
                    callback_result?;
                },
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
        let state = self.recv_data.as_ref()?;
        let cursor = state
            .drain
            .weak
            .get()
            .unwrap_or_else(|| state.drain.strong.get());
        if !Self::cursor_is_active(cursor) {
            return None;
        }
        Self::declared_len_from_cursor(&cursor)
    }

    ///returns True if there is a started file in the structure
    pub fn i_have_some_recv(&self) -> bool {
        let Some(state) = self.recv_data.as_ref() else {
            return false;
        };
        let cursor = state
            .drain
            .weak
            .get()
            .unwrap_or_else(|| state.drain.strong.get());
        Self::cursor_is_active(cursor) || state.has_any_body()
    }

    ///Returns the remaining length of the file received by the structure.
    ///
    ///Note: if the file header was not transferred completely and
    /// the length field is incomplete, the method will return None;
    /// if the header was transferred completely,
    /// then the remaining length will be returned.
    pub fn remaining_len_of_recv_file(&self) -> Result<Option<usize>, String> {
        let Some(state) = self.recv_data.as_ref() else {
            return Ok(None);
        };
        if state.drain.weak.is_some() {
            return Err(
                "remaining_len_of_recv_file: uncommitted slices_to_files read; call \
                 commit_recv"
                    .to_string(),
            );
        }
        let cursor = state.drain.strong.get();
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
