#![deny(clippy::indexing_slicing)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::as_conversions)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(clippy::integer_division)]
//#![deny(clippy::expect_used)]
#![deny(clippy::unreachable)]
#![deny(clippy::todo)]
#![deny(clippy::float_cmp)]
#![forbid(unsafe_code)]
use crate::w1types::Rcc;
use crate::{checked_cast, w1utils};

const FILE_HEAD_LEN: usize = 9;

use std::cmp::min;

#[derive(Debug, PartialEq, Clone)]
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
#[derive(Debug, PartialEq, Clone)]
pub(crate) struct Drain {
    pub(crate) weak: Option<DataDrain>,
    pub(crate) strong: DataDrain,
    pub(crate) head: [u8; FILE_HEAD_LEN],
}

///The WSFileSplitter structure is needed to split the data stream into separate
/// user-defined  files of arbitrary length and to create files from user data
///  for transmission over a TCP-like data stream.
///  In protocols where there is no data splitting and data is not marked.
///  The maximum file size is (2^64) - 9 bytes.
#[derive(Debug, PartialEq, Clone)]
pub struct WSFileSplitter {
    pub(crate) max_len_of_file: Option<usize>,
    pub(crate) send_file: Option<(DataDrain, Rcc<Box<[u8]>>)>,
    pub(crate) recv_data: Option<(DataDrain, Option<Vec<u8>>)>,
    /// Declared size of the file currently being received. It is known once
    /// the header is complete, while `recv_data.1` grows only as bytes arrive.
    pub(crate) recv_body_len: Option<usize>,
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
            recv_data: None,
            recv_body_len: None,
        })
    }
    /// Clone only the send side for a transactional send.
    ///
    /// The returned splitter has an empty receive side. The outgoing file is shared
    /// through `Rcc`, so file bytes are not copied. This is used by `send_data` to
    /// build a packet without touching the connection's real receive state.
    pub(crate) fn fork_send(&self) -> Self {
        Self {
            max_len_of_file: self.max_len_of_file,
            send_file: self.send_file.clone(),
            recv_data: None,
            recv_body_len: None,
        }
    }

    /// Commit the advanced send side from a staging splitter.
    ///
    /// The receive side of `self` is untouched. The staging splitter is left without
    /// an outgoing file.
    pub(crate) fn commit_send_from(&mut self, staging: &mut Self) {
        self.send_file = staging.send_file.take();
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

        self.send_file = Some((new_file, rc_file));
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
    /// An `Err` means the send-side bookkeeping is inconsistent. The splitter
    /// must not be reused after such an error.
    pub fn file_to_slices(&mut self, slice: &mut [u8]) -> Result<Option<usize>, String> {
        let mut how_much_left = 0;

        if let Some(rfile) = &mut self.send_file {
            let slice_after_head = if rfile.0.ptr_in_head < rfile.0.len_of_head {
                let remaining_head = rfile
                    .0
                    .len_of_head
                    .checked_sub(rfile.0.ptr_in_head)
                    .ok_or("subtraction underflow: ptr_in_head > len_of_head")?;
                let min_len = min(slice.len(), remaining_head);

                let end = rfile
                    .0
                    .ptr_in_head
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_head + min_len")?;
                let range = rfile.0.ptr_in_head..end;

                match (slice.get_mut(..min_len), rfile.0.head.get(range)) {
                    (Some(dest), Some(src)) => dest.copy_from_slice(src),
                    _ => return Err("invalid slice or head range for header copy".to_string()),
                }

                rfile.0.ptr_in_head = rfile
                    .0
                    .ptr_in_head
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_head addition")?;
                slice
                    .get_mut(min_len..)
                    .ok_or("invalid slice range after header copy")?
            } else {
                slice
            };

            if rfile.0.ptr_in_body < rfile.1.len() {
                let remaining_body = rfile
                    .1
                    .len()
                    .checked_sub(rfile.0.ptr_in_body)
                    .ok_or("subtraction underflow: ptr_in_body > body length")?;
                let min_len = min(slice_after_head.len(), remaining_body);

                if min_len < slice_after_head.len() {
                    slice_after_head
                        .get_mut(min_len..)
                        .ok_or("invalid slice range for zero fill")?
                        .fill(0);
                }
                let end = rfile
                    .0
                    .ptr_in_body
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_body + min_len")?;
                let range = rfile.0.ptr_in_body..end;
                match (slice_after_head.get_mut(..min_len), rfile.1.get(range)) {
                    (Some(dest), Some(src)) => dest.copy_from_slice(src),
                    _ => return Err("invalid slice or body range for body copy".to_string()),
                }
                rfile.0.ptr_in_body = rfile
                    .0
                    .ptr_in_body
                    .checked_add(min_len)
                    .ok_or("overflow in ptr_in_body addition")?;
            }

            let head_remaining = rfile.0.len_of_head.checked_sub(rfile.0.ptr_in_head).ok_or(
                "impossible state: len_of_head must be greater than or equal to ptr_in_head",
            )?;
            let body_remaining = rfile.1.len().checked_sub(rfile.0.ptr_in_body).ok_or(
                "impossible state: body length must be greater than or equal to ptr_in_body",
            )?;
            how_much_left = head_remaining
                .checked_add(body_remaining)
                .ok_or("usize overflow while calculating the remaining file length")?;
        } else {
            slice.fill(0);
        }

        if 0 == how_much_left {
            self.send_file = None;
            return Ok(None);
        }

        Ok(Some(how_much_left))
    }

    fn start_proc_file<'a>(&mut self, slice: &'a [u8]) -> Result<Option<&'a [u8]>, String> {
        /*It's difficult to explain, but I'll try.
        This method is mainly needed when a new file is created,
        since it is assumed that files are transferred in a stream,
        in some external packets, so it is assumed that there
        may be some space between files in the stream
        (necessarily filled with noise), for example,
        a TCP stream. |head file1|file1 body |0,0,0,0,0,0,0, |head file2|file2 body |.
        If recv_data:Option is not currently open in the structure,
        this method skips all zeros until it finds a non-zero byte,
        then checks that the first non-zero byte is in the range 1-8,
        sets the header size in recv_data: Option HEAD,
        1 byte of header length + (1-8 bytes of file body length).
        and returns a slice with the truncated initial part
        that it has already copied so as not to truncate it in the future.*/
        let slice = if self.recv_data.is_none() {
            if let Some(index) = slice.iter().position(|&x| x > 0) {
                let first_nonzero = *slice.get(index).ok_or("invalid index after position")?;
                if first_nonzero > 8 {
                    return Err(
                        "error, the first non-zero byte of the file is greater than 8, the length \
                         of u64 must be greater than 0 and less than 9 bytes  "
                            .to_string(),
                    );
                }
                slice
                    .get(index..)
                    .ok_or("invalid slice range after index")?
            } else {
                return Ok(None);
            }
        } else {
            slice
        };

        if slice.is_empty() {
            return Ok(None);
        }

        if self.recv_data.is_none() {
            let len_of_head = checked_cast!(*slice.first().ok_or("empty slice for header length")? => usize, err "slice first element conversion to usize failed")?;

            self.recv_data = Some((
                DataDrain {
                    len_of_head,
                    ptr_in_body: 0,
                    ptr_in_head: 1,
                    head: [0; FILE_HEAD_LEN],
                },
                None,
            ));
            self.recv_body_len = None;

            if 1 == slice.len() {
                Ok(None)
            } else {
                Ok(slice.get(1..))
            }
        } else {
            Ok(Some(slice))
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
    pub fn slices_to_files(&mut self, slice: &[u8]) -> Result<Box<[Box<[u8]>]>, String> {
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
    /// # Error contract
    ///
    /// Any `Err` means the stream position and the partially received file can no
    /// longer be trusted. A network caller must close the connection and drop the
    /// associated connection state instead of continuing with this splitter.
    pub fn slices_to_files_as_iter<F>(&mut self, slice: &[u8], mut on_file: F) -> Result<(), String>
    where
        F: FnMut(&mut Vec<u8>) -> Result<(), String>,
    {
        let mut slice = slice;
        let mut old_slice_len = slice.len();

        loop {
            slice = if let Some(slic) = self.start_proc_file(slice)? {
                slic
            } else {
                return Ok(());
            };
            // Declared body size is known after the header is complete. The
            // actual Vec grows only as bytes arrive, so a malicious header
            // cannot force a large upfront allocation.
            let mut declared_body_len = self.recv_body_len;
            // IF(if the file is full and completely filled) IF(is there a head )
            if if let Some(recv_me) = &mut self.recv_data {
                // (1 byte of len) + (1-8bytes of u64)

                let len_of_head_plus_one = recv_me
                    .0
                    .len_of_head
                    .checked_add(1)
                    .ok_or("overflow in len_of_head + 1")?;
                //head treatment
                let head_is_non_full = if len_of_head_plus_one > recv_me.0.ptr_in_head {
                    //find the minimum that is shorter than the length
                    //of the slice or the length of the unfilled space in the head
                    let available = recv_me
                        .0
                        .len_of_head
                        .checked_add(1)
                        .ok_or("overflow in len_of_head + 1")?
                        .checked_sub(recv_me.0.ptr_in_head)
                        .ok_or("subtraction underflow: (len_of_head + 1) < ptr_in_head")?;

                    let min_len = std::cmp::min(slice.len(), available);
                    let head_start = recv_me.0.ptr_in_head;
                    let head_end = head_start
                        .checked_add(min_len)
                        .ok_or("overflow in head_start + min_len")?;
                    let head_slice = recv_me
                        .0
                        .head
                        .get_mut(head_start..head_end)
                        .ok_or("invalid head range for copy")?;
                    let src_slice = slice
                        .get(..min_len)
                        .ok_or("invalid source slice range for head copy")?;
                    //copy a safe number of bytes to a file in the structure
                    head_slice.copy_from_slice(src_slice);
                    //move the pointer to the number of bytes copied
                    recv_me.0.ptr_in_head = recv_me
                        .0
                        .ptr_in_head
                        .checked_add(min_len)
                        .ok_or("overflow in ptr_in_head addition")?;
                    //slice trimming
                    slice = slice
                        .get(min_len..)
                        .ok_or("invalid slice range after head copy")?; //new slice
                    //
                    let required = recv_me
                        .0
                        .len_of_head
                        .checked_add(1)
                        .ok_or("overflow in len_of_head + 1")?;
                    required > recv_me.0.ptr_in_head
                } else {
                    false
                };
                if head_is_non_full {
                    return Ok(());
                }
                //if there is no body (payload)
                if recv_me.1.is_none() {
                    //calculation of payload length
                    let head_start: usize = 1;
                    //let head_end = head_start + recv_me.0.len_of_head;

                    let head_end = head_start
                        .checked_add(recv_me.0.len_of_head)
                        .ok_or("overflow in head_start + len_of_head")?;

                    let head_len_slice = recv_me
                        .0
                        .head
                        .get(head_start..head_end)
                        .ok_or("invalid head range for length decode")?;
                    let len_vec = w1utils::bytes_to_u64(head_len_slice).map_err(|_| {
                        "impossible state Slice lengths and boundaries are static, verified at \
                         compile time, and do not change dynamically."
                    })?;

                    if 0 == len_vec {
                        return Err(
                            "An error occurred, the file size == 0 which is impossible, it's \
                             likely the file has been corrupted"
                                .to_string(),
                        );
                    }
                    let len_vec_usize = checked_cast!(
                        len_vec => usize,
                        err "len_vec conversion to usize failed"
                    )?;
                    if let Some(m_len) = self.max_len_of_file
                        && len_vec_usize > m_len
                    {
                        return Err(
                            "The size of the received file exceeds the maximum max_len_of_file."
                                .to_string(),
                        );
                    }
                    // Vec cannot be larger than isize::MAX bytes. Reject such a
                    // declared size early: it cannot be represented by Vec.
                    let max_vec_len = checked_cast!(
                        isize::MAX => usize,
                        err "isize::MAX conversion to usize failed"
                    )?;
                    if len_vec_usize > max_vec_len {
                        return Err(
                            "The declared file size is too large to be represented by Vec."
                                .to_string(),
                        );
                    }

                    // Do not allocate the whole declared size here: the buffer
                    // grows as the body actually arrives. This preserves the
                    // reassembly logic while preventing a header-only OOM.
                    declared_body_len = Some(len_vec_usize);
                    self.recv_body_len = declared_body_len;
                    recv_me.1 = Some(Vec::new());
                }
                //if the load vector has already been allocated
                if let Some(file_recv) = &mut recv_me.1 {
                    let declared_len = declared_body_len.ok_or(
                        "impossible state: body buffer exists but its declared length is unknown",
                    )?;
                    //find the minimum that is shorter than the length
                    //of the slice or the length of the unfilled space in the body
                    let available = declared_len
                        .checked_sub(recv_me.0.ptr_in_body)
                        .ok_or("subtraction underflow: declared_len < ptr_in_body")?;
                    let min_len = std::cmp::min(slice.len(), available);

                    let dest_start = recv_me.0.ptr_in_body;
                    let dest_end = (dest_start)
                        .checked_add(min_len)
                        .ok_or("overflow in dest_start + min_len")?;
                    // Grow the buffer only by the bytes that actually arrived.
                    if dest_end > file_recv.len() {
                        let additional = dest_end
                            .checked_sub(file_recv.len())
                            .ok_or("overflow while growing the received file buffer")?;
                        file_recv.try_reserve(additional).map_err(|e| {
                            format!("failed to grow buffer for the received file: {e}")
                        })?;
                        file_recv.resize(dest_end, 0);
                    }
                    let dest_slice = file_recv
                        .get_mut(dest_start..dest_end)
                        .ok_or("invalid destination range for body copy")?;
                    let src_slice = slice
                        .get(..min_len)
                        .ok_or("invalid source slice range for body copy")?;
                    //copy a safe number of bytes to a file in the structure
                    dest_slice.copy_from_slice(src_slice);
                    //move the pointer to the number of bytes copied
                    recv_me.0.ptr_in_body = recv_me
                        .0
                        .ptr_in_body
                        .checked_add(min_len)
                        .ok_or("overflow in ptr_in_body addition")?;
                    //slice trimming
                    slice = slice
                        .get(min_len..)
                        .ok_or("invalid slice range after body copy")?; //new slice
                    //
                    if recv_me.0.ptr_in_body > file_recv.len() {
                        return Err(
                            "impossible condition: ptr_in_body is greater than the received \
                             buffer length"
                                .to_string(),
                        );
                    }
                    //if the file is full and completely filled
                    recv_me.0.ptr_in_body == declared_len //bool
                } else {
                    return Err(
                        "impossible state: body buffer was not created for the received file"
                            .to_string(),
                    );
                }
            } else {
                return Err(
                    "impossible state: recv_data is None while processing a file".to_string(),
                );
            } {
                //if the file is full and completely filled

                //The file's payload is added to the array that needs to be returned.
                let recv_data_opt = self.recv_data.take().ok_or(
                    "Panicking is an impossible state because this code is executed only when \
                     self.recv_data is Some.",
                )?;
                let mut completed_file = recv_data_opt.1.ok_or(
                    "Panic is an impossible state because this code only executes when \
                     self.recv_data is Some() and it has Some() vector and it's only called when \
                     the file is completely received, at this point the file should be longer \
                     than 0",
                )?;

                self.recv_data = None;
                self.recv_body_len = None;
                on_file(&mut completed_file)?;
            }

            if slice.is_empty() {
                break;
            }
            //Since a loop is used here, according to the standard,
            //it is necessary to verify that
            //the loop will not repeat indefinitely and will exit the loop 100% of the time.
            if old_slice_len == slice.len() {
                return Err(
                    "algorithm error: slice length did not decrease during file reassembly"
                        .to_string(),
                );
            }
            old_slice_len = slice.len()
        }
        Ok(())
    }
    ///Returns the full length of the received file,
    /// returns ONLY the length of the payload
    /// if the file header is not fully transmitted, returns None
    pub fn len_of_recv_file(&self) -> Option<usize> {
        if let Some(ref hea) = self.recv_data {
            hea.1.as_ref()?;
            self.recv_body_len
        } else {
            None
        }
    }

    ///full len of sending file
    pub fn len_of_send_file(&self) -> Option<usize> {
        self.send_file.as_ref().map(|rfile| rfile.1.len())
    }
    ///returns True if there is a started file in the structure
    pub fn i_have_some_recv(&self) -> bool {
        self.recv_data.is_some()
    }
    ///returns True if there is a started file in the structure
    pub fn i_have_some_send(&self) -> bool {
        self.send_file.is_some()
    }
    ///Returns the remaining length of the file send by the structure.
    ///
    ///the remaining length in bytes will be returned.
    pub fn remaining_len_of_send_file(&self) -> Result<Option<usize>, String> {
        let Some(sfile) = self.send_file.as_ref() else {
            return Ok(None);
        };

        let head_remaining =
            sfile.0.len_of_head.checked_sub(sfile.0.ptr_in_head).ok_or(
                "impossible state: len_of_head must be greater than or equal to ptr_in_head",
            )?;
        let body_remaining =
            sfile.1.len().checked_sub(sfile.0.ptr_in_body).ok_or(
                "impossible state: body length must be greater than or equal to ptr_in_body",
            )?;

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
        let Some(hea) = self.recv_data.as_ref() else {
            return Ok(None);
        };
        if hea.1.is_none() {
            return Ok(None);
        }
        let Some(declared_len) = self.recv_body_len else {
            return Ok(None);
        };
        declared_len
            .checked_sub(hea.0.ptr_in_body)
            .map(Some)
            .ok_or_else(|| {
                "impossible condition: ptr_in_body is greater than the declared file length"
                    .to_string()
            })
    }
}
