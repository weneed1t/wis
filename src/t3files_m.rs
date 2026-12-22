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
use crate::w1rcc::Rcc;
use crate::{checked_cast, w1utils};

pub(crate) const FILE_HEAD_LEN: usize = 9;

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

    pub(crate) fn get(&self) -> Option<DataDrain> {
        self.0.get()
    }

    pub(crate) fn set(&self, value: Option<DataDrain>) {
        self.0.set(value);
    }

    pub(crate) fn take(&self) -> Option<DataDrain> {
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

    pub(crate) fn get(&self) -> DataDrain {
        self.0.get()
    }

    pub(crate) fn set(&self, value: DataDrain) {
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

/// Committed and tentative file bodies for one receive transaction.
///
/// The buffers are moved between the slots with `mem::take`, so a read never
/// copies or duplicates the file contents.
#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub(crate) struct RecvBodyState {
    pub(crate) committed: Option<Vec<u8>>,
    pub(crate) working: Option<Vec<u8>>,
}

/// Transactional receive state: committed cursor/body plus tentative working data.
#[derive(Debug, PartialEq, Clone)]
pub(crate) struct RecvState {
    pub(crate) drain: Drain,
    pub(crate) bodies: RefCell<RecvBodyState>,
}

impl RecvState {
    pub(crate) fn new() -> Self {
        Self {
            drain: Drain {
                weak: WeakDrain::new(None),
                strong: StrongDrain::new(DataDrain::default()),
            },
            bodies: RefCell::new(RecvBodyState::default()),
        }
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
    /// Incoming file and its transactional cursor/body state.
    ///
    /// `Drain::strong` and `RecvBodyState::committed` are the committed state.
    /// `slices_to_files_as_iter` advances only `Drain::weak` and
    /// `RecvBodyState::working`; `commit_recv` moves both into committed state,
    /// and `abort_recv` drops only the tentative state.
    pub(crate) recv_data: Option<RecvState>,
}

impl WSFileSplitter {
    /// Fallback file-size limit used by [`WSFileSplitter::new`] when the
    /// connection parameters leave `max_len_file` unset.
    pub const DEFAULT_MAX_RECV_FILE_SIZE: usize = 10 * 1024 * 1024;

    /// Creates a splitter for a network connection.
    ///
    /// `None` does not disable the limit: the splitter uses
    /// [`Self::DEFAULT_MAX_RECV_FILE_SIZE`] instead. This keeps a peer from growing
    /// reassembly memory without bound.
    pub fn new(max_len_of_file: Option<usize>) -> Result<Self, String> {
        Self::new_hidden(max_len_of_file.or(Some(Self::DEFAULT_MAX_RECV_FILE_SIZE)))
    }

    /// Exact-value constructor used by [`Self::new`].
    ///
    /// `max_len_of_file` is a variable that limits the maximum size of incoming and
    /// outgoing files. This is necessary to prevent systems with limited resources
    /// from allocating memory for very large files.
    ///
    /// The value is taken literally: `Some(x)` enforces the limit `x`, while `None`
    /// disables the limit entirely. The public [`WSFileSplitter::new`] never passes
    /// `None`, because it substitutes [`Self::DEFAULT_MAX_RECV_FILE_SIZE`] before
    /// calling this constructor; only this private helper can disable the limit.
    ///
    /// # Errors
    ///
    /// Returns an error when the limit is `Some(0)`.
    fn new_hidden(max_len_of_file: Option<usize>) -> Result<Self, String> {
        if let Some(x) = max_len_of_file
            && x == 0
        {
            return Err("max_len_of_recv must be greater than zero".to_string());
        }

        Ok(Self {
            max_len_of_file,
            send_file: None,
            recv_data: Some(RecvState::new()),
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

    /// Queues one outgoing file for splitting.
    ///
    /// `Rcc<Box<[u8]>>` is used to avoid copying the file body. Only one file can be
    /// active in a `WSFileSplitter` at a time; use `remaining_len_of_send_file` to
    /// check whether the previous file is still pending. Empty files and files larger
    /// than the configured limit are rejected.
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

    /// Copies the next bytes of the active outgoing file into `slice`.
    ///
    /// Returns `Ok(Some(remaining))` while file bytes remain, or `Ok(None)` when the
    /// file has just been completed. If `slice` is longer than the remaining file, the
    /// unused tail is filled with zeros. Use `remaining_len_of_send_file` to size the
    /// slice before calling.
    ///
    /// The read is transactional: this method snapshots `Drain::strong` into
    /// `Drain::weak` and advances only the weak cursor. The connection commits the read
    /// after the transport accepts a real packet, or aborts it after a fake packet or an
    /// error. Calling this method again before commit/abort returns an error; this
    /// prevents a double read from silently consuming file bytes twice.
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

    ///full len of sending file
    pub fn len_of_send_file(&self) -> Option<usize> {
        self.send_file.as_ref().map(|rfile| rfile.1.len())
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
}
