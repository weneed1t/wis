// I HATE FUCKING RUST!
#![forbid(clippy::indexing_slicing)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::arithmetic_side_effects)]
#![forbid(clippy::integer_division)]
#![forbid(clippy::expect_used)]
#![forbid(clippy::unreachable)]
#![forbid(clippy::todo)]
#![forbid(clippy::float_cmp)]
#![forbid(unsafe_code)]
//###
#![deny(clippy::as_conversions)]
//###

pub(crate) const U64_LEN_IN_BYTES: usize = 8;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Debug;
use std::hash::{BuildHasher, Hasher};

use crate::t0pology::PackTopology;

use crate::w1types::{Crcser, PackScheme, PackTypeGroup as PTG, WSQueueState, WisErr};
use crate::{checked_cast, t1fields, w1utils};

//##############################################################################################################################
//----------------------------------------TRATE TO INTERPT TYPE 'P' IN WSFbackQueue AS BYTE MESSAGE!----------------------------
pub(crate) trait NumericBytes: Sized {
    #[allow(unused)]
    fn bytes_len(&self) -> usize;
    fn write_be_bytes(&self, buffer: &mut [u8]) -> Result<usize, &'static str>;
    fn from_bytes(bytes: &[u8]) -> Option<Self>;
    fn zero() -> Self;
    fn sub(&self, inpp: Self) -> Result<Self, String>;
}

macro_rules! impl_numeric_bytes {

    (@int $($t:ty),*) => {
        $(
            impl NumericBytes for $t {
                impl_numeric_bytes!(@common_methods $t);

                #[inline(always)]
                fn sub(&self, inpp: Self) -> Result<Self, String> {
                    // Используем правильное вычитание аргумента из self
                    Ok(self.saturating_sub(inpp))
                }
            }
        )*
    };


    (@float $($t:ty),*) => {
        $(
            impl NumericBytes for $t {
                impl_numeric_bytes!(@common_methods $t);

                #[inline(always)]
                fn sub(&self, inpp: Self) -> Result<Self, String> {
                    let res = self - inpp;
                    if res.is_nan() {
                        #[allow(clippy::as_conversions)]
                        Ok(0 as Self)
                    } else if res == <$t>::INFINITY {
                        Ok(<$t>::MAX)
                    } else if res == <$t>::NEG_INFINITY {
                        Ok(<$t>::MIN)
                    } else {
                        Ok(res)
                    }
                }
            }
        )*
    };


    (@common_methods $t:ty) => {
        #[inline(always)]
        fn bytes_len(&self) -> usize {
            std::mem::size_of::<Self>()
        }

        #[inline(always)]
        fn write_be_bytes(&self, buffer: &mut [u8]) -> Result<usize, &'static str> {
            let size = std::mem::size_of::<Self>();
            if buffer.len() < size {
                return Err("Buffer is too small");
            }
            buffer.get_mut(..size)
                .ok_or("buffer.get_mut(..size) out of range")?
                .copy_from_slice(&self.to_be_bytes());
            Ok(size)
        }

        #[inline(always)]
        fn from_bytes(bytes: &[u8]) -> Option<Self> {
            let array: [u8; std::mem::size_of::<$t>()] = bytes.try_into().ok()?;
            Some(Self::from_be_bytes(array))
        }

        #[inline(always)]
        fn zero() -> Self {
            #![allow(clippy::as_conversions)]
            0 as Self
        }
    };
}

impl_numeric_bytes!(@int u64, i64, u32, i32, i16, u16, u8, i8);
impl_numeric_bytes!(@float f64, f32);

//##############################################################################################################################

#[derive(Clone, Debug)]
///See the description of the `new` method
pub struct WSTcpLike<Tcrcser: Crcser> {
    elems_in_buf: usize,
    u_buf: RefCell<Box<[u8]>>,
    sheme_topology: RefCell<PackScheme>,
    mtu: usize,
    crc_gener: RefCell<Option<Tcrcser>>,
}

impl<Tcrcser: Crcser> WSTcpLike<Tcrcser> {
    ///TCP queue, already directly related to conversion into packets from a TCP data
    /// stream,  since such data exchange protocols do not divide data into packets at
    /// the user level  and provide abstraction only as a data stream.
    ///  When sending packets 1 (100 bytes long) 2 (150 bytes long) 3 (50 bytes long)
    ///  , the recipient will receive a continuous stream of 300 bytes.
    ///  To split it into packets, the WSTcpLike class is used.
    ///  A stream of 300 bytes is passed to it,
    ///  and the output is the packets that were sent: 1 (100 bytes long) 2 (150 bytes
    /// long) 3 (50 bytes long).
    ///
    ///Note that WSTcpLike is resistant to packets being split during transmission,
    /// for example, a stream of three concatenated packets 1 (100 bytes long) 2 (150
    /// bytes long) 3 (50 bytes long), will be partially accepted as a stream of 290
    /// bytes,  which will be transferred to  split_byte_stream_into_packages(), and
    /// the remaining 10 bytes,  then WSTcpLike will return two separate packets 1
    /// (100 bytes long) 2(150 bytes long),  after which it will wait to receive the
    /// remaining part of packet number 3 (10 bytes),  and then return packet number 3
    /// (50 bytes long).
    pub fn new(
        mtu: usize,
        sheme_topology: PackScheme,
        crc_seed: Option<&[u8]>,
    ) -> Result<Self, WisErr<String, String>> {
        //if pack_topology.len_slice().is_none() {
        //    return Err(WSQueueErr::Critical("pack_topology.len_slice() is none"));
        //}

        Ok(Self {
            elems_in_buf: 0,
            u_buf: RefCell::new(vec![0; mtu].into_boxed_slice()),
            sheme_topology: RefCell::new(sheme_topology),
            mtu,
            crc_gener: RefCell::new(if let Some(seeeed) = crc_seed {
                Some(Tcrcser::new(seeeed).map_err(WisErr::Critical)?)
            } else {
                None
            }),
        })
    }
    ///receives a continuous stream of data,
    /// such as that carried by the TCP protocol, and divides the received continuous
    /// sequence into individual packets
    ///
    /// This method collects every packet into a `Box<[Box<[u8]>]>`. Use
    /// [`Self::split_byte_stream_as_iter`] to process packets incrementally
    /// without keeping all of them in memory.
    pub fn split_byte_stream_into_packages(
        &mut self,
        data: &[u8],
    ) -> Result<Box<[Box<[u8]>]>, WisErr<String, String>> {
        let mut ret_paks: Vec<Box<[u8]>> = Vec::new();
        ret_paks.try_reserve(10).map_err(|e| {
            WisErr::Critical(format!(
                "failed to reserve memory for the split packet list: {e}"
            ))
        })?;

        self.split_byte_stream_as_iter(data, |packet| {
            let mut boxed = Vec::new();
            boxed.try_reserve_exact(packet.len()).map_err(|e| {
                WisErr::Critical(format!(
                    "failed to allocate packet buffer of {} bytes: {e}",
                    packet.len()
                ))
            })?;
            boxed.resize(packet.len(), 0);
            boxed.copy_from_slice(packet);

            ret_paks.try_reserve(1).map_err(|e| {
                WisErr::Critical(format!(
                    "failed to reserve memory for a split packet handle: {e}"
                ))
            })?;
            ret_paks.push(boxed.into_boxed_slice());
            Ok(())
        })?;

        Ok(ret_paks.into_boxed_slice())
    }

    /// Incremental variant of [`Self::split_byte_stream_into_packages`].
    ///
    /// Calls `on_packet` for every complete packet in stream order. The slice
    /// passed to the callback is valid only for the duration of the callback;
    /// it points into the internal reassembly buffer and must not be stored.
    ///
    /// An error returned by `on_packet` is propagated unchanged. At that point
    /// the parser may already have advanced over the packet, so a failed
    /// callback should be treated like any other parser error: the caller must
    /// either know how to resynchronize or discard the splitter.
    pub fn split_byte_stream_as_iter<F>(
        &mut self,
        data: &[u8],
        mut on_packet: F,
    ) -> Result<(), WisErr<String, String>>
    where
        F: FnMut(&[u8]) -> Result<(), WisErr<String, String>>,
    {
        let mut pos_in_data = 0;

        while pos_in_data < data.len() {
            let copy_elems_to_buf = self.check_choosing_shorter_length(data, &pos_in_data)?;
            //if the elements in data[] have run out, then exit the loop
            if copy_elems_to_buf == 0 {
                break;
            }
            self.updating_and_copying(data, &mut pos_in_data, &copy_elems_to_buf)?;

            let mut ptr_to_start: usize = 0;
            let mut old_ret_pos: usize = 0;
            while ptr_to_start < self.elems_in_buf {
                let elem_in_buf_quque =
                    self.elems_in_buf
                        .checked_sub(ptr_to_start)
                        .ok_or(WisErr::Critical(
                            "err elems_in_buf sub ptr_to_start".to_string(),
                        ))?;

                //if the length of the data in the buffer is greater than the minimum packet
                // size, it means that you can read the packet length fields
                // to find out its end.

                //if let Some(go_topol_read) = self.read_or_not(&elem_in_buf_quque)? {
                //if the package has a crc signature of the head data,
                // then it must be checked. if the data is intact, pass it to the callback

                if !self.read_or_not(
                    &elem_in_buf_quque,
                    &mut ptr_to_start,
                    |fina_top, pt_to_s| {
                        self.read_fields(
                            fina_top,
                            pt_to_s,
                            &elem_in_buf_quque,
                            &mut old_ret_pos,
                            &mut on_packet,
                        )
                    },
                )? {
                    break;
                }
            }
            self.ender(&ptr_to_start)?;
        }

        Ok(())
    }

    fn read_or_not<F>(
        &self,
        elem_in_buf_quque: &usize,
        ptr_to_start: &mut usize,
        mut fuck_rust_rules: F,
    ) -> Result<bool, WisErr<String, String>>
    where
        F: FnMut(&PackTopology, &mut usize) -> Result<bool, WisErr<String, String>>,
    {
        let sheme_lock = self
            .sheme_topology
            .try_borrow()
            .map_err(|e| WisErr::Critical(format!("The slot is already booked: {}", e)))?;
        let final_topol = match *sheme_lock {
            PackScheme::GroupPack(ref x_group) => {
                // check if the group uses a specific byte as a topology selector
                if let Some(tricky_pos) = x_group.tricky_position() {
                    if tricky_pos >= *elem_in_buf_quque {
                        None
                    } else {
                        // if a selector position is defined, ensure we have enough data to read
                        // it

                        if let Some(tp_num) = self
                            .u_buf
                            .try_borrow()
                            .map_err(|e| {
                                WisErr::Critical(format!("u_buf Buffer is already borrowed: {}", e))
                            })?
                            .get(
                                tricky_pos
                                    .checked_add(*ptr_to_start)
                                    .ok_or(WisErr::Critical(
                                        "ptr_to_start+tricky_pos overwlow".to_string(),
                                    ))?,
                            )
                        {
                            // retrieve the specific topology from the group using the index
                            // from the buffer

                            Some(
                                x_group
                                    .get_from_u8(*tp_num, PTG::Any)
                                    .ok_or(WisErr::Critical(
                                        "
                                error: there is no topology with this index
                                in the topology group. most likely, the bytes of this packet are \
                                     corrupted. critical error."
                                            .to_string(),
                                    ))?,
                            )
                        } else {
                            // not enough data in buffer to determine the topology yet
                            None
                        }
                    }
                } else {
                    // if tricky_position is none, the group contains only one universal
                    // topology we use index 0 as the default entry
                    // point for this single-topology case
                    x_group.get_from_u8(0, PTG::Any)
                }
            },

            PackScheme::OnePack(ref x) => Some(x),
        };

        // final validation: check if we have found a topology and if the buffer
        // has reached its required minimal length for a full read
        if let Some(x_final) = final_topol {
            if *elem_in_buf_quque >= x_final.overhead_len() {
                fuck_rust_rules(x_final, ptr_to_start)
                //Ok(Some(x_final))
            } else {
                Ok(false)
            }
        } else {
            Ok(false)
        }
    }

    /// check. choosing the shorter length.
    /// since there are two stores, 1 is the amount of free space in the buffer,
    /// 2 is the number of elements that need to be processed in data[].
    /// a lower value is selected and as many elements are copied from data to the
    /// buffer. elems_in_buf means how many elements are in
    /// the buffer and u_buf.len()-elems_in_buf means how much free space is in the
    /// buffer. data.len()-pos_in_data means how many elements are left
    /// in the data. pos_in_data and elems_in_buf are offsets for u_buf
    /// and data[], respectively.
    fn check_choosing_shorter_length(
        &self,
        data: &[u8],
        pos_in_data: &usize,
    ) -> Result<usize, WisErr<String, String>> {
        let buf_void = self
            .u_buf
            .try_borrow()
            .map_err(|e| WisErr::Critical(format!("Buffer borrow error: {}", e)))?
            .len()
            .checked_sub(self.elems_in_buf)
            .ok_or(WisErr::Critical(
                "err in u_buf.len() checked_sub elems_in_buf <0".to_string(),
            ))?;

        let data_elems = data
            .len()
            .checked_sub(*pos_in_data)
            .ok_or(WisErr::Critical(
                "err data.len() checked_sub pos_in_data >0".to_string(),
            ))?;

        Ok(if buf_void < data_elems {
            buf_void
        } else {
            data_elems
        })
    }

    ///if the package has a crc signature of the head data,
    /// then it must be checked. if the data is intact, pass it to the callback
    fn read_fields<F>(
        &self,
        pack_topology: &PackTopology,
        ptr_to_start: &mut usize,
        elem_in_buf_quque: &usize,
        old_ret_pos: &mut usize,
        on_packet: &mut F,
    ) -> Result<bool, WisErr<String, String>>
    where
        F: FnMut(&[u8]) -> Result<(), WisErr<String, String>>,
    {
        if pack_topology.head_crc_slice().is_some() {
            let mut lbo = |da1ta: &[u8], out: &mut [u8]| -> Result<(), String> {
                let mut borrow = self.crc_gener.try_borrow_mut().map_err(|e| e.to_string())?;
                let cfc = borrow.as_mut().ok_or("crc_gener is None")?;
                cfc.gen_crc(da1ta, out)?;
                Ok(())
            };

            let crc_result = {
                // 1. We take a mutable reference and immediately convert its error to a WisErr using map_err and the ? operator
                let mut buf_mut = self.u_buf.try_borrow_mut().map_err(|e| {
                    WisErr::Critical(format!("buf_mut Buffer is already borrowed: {}", e))
                })?;

                // 2. Now `buf_mut` is of type `RefMut`, and you can call `get_mut()` on it
                let buf_slice = buf_mut.get_mut(*ptr_to_start..).ok_or(WisErr::Critical(
                    "invalid buffer range for crc check".to_string(),
                ))?;

                t1fields::set_get_head_crc(false, buf_slice, pack_topology, &mut lbo)
            }
            .map_err(|err| WisErr::Critical(err.err_to_str()))?;

            if !crc_result {
                return Err(WisErr::Critical("package is damaged".to_string()));
            }
        }

        let len_of_curent_pack = {
            let buf_ref = self.u_buf.try_borrow().map_err(|e| {
                WisErr::Critical(format!("buf_ref Buffer is already borrowed: {}", e))
            })?;

            let buf_for_len = buf_ref.get(*ptr_to_start..).ok_or(WisErr::Critical(
                "invalid buffer range for length read".to_string(),
            ))?;

            t1fields::get_len(buf_for_len, pack_topology)
        }
        .map_err(|err| WisErr::Critical(err.err_to_str()))?;

        if len_of_curent_pack > self.mtu {
            return Err(WisErr::Critical("len_of_curent_pack > mtu".to_string()));
        }

        if len_of_curent_pack < pack_topology.overhead_len() {
            return Err(WisErr::Critical(
                "declared packet length is less than topology overhead".to_string(),
            ));
        }

        if *elem_in_buf_quque >= len_of_curent_pack {
            let new_ptr = ptr_to_start
                .checked_add(len_of_curent_pack)
                .ok_or(WisErr::Critical(
                    "err ptr_to_start + len_of_curent_pack".to_string(),
                ))?;
            if new_ptr <= *ptr_to_start {
                return Err(WisErr::Critical(
                    "packet parser made no progress while advancing the buffer".to_string(),
                ));
            }
            *ptr_to_start = new_ptr;
        } else {
            return Ok(false);
        }

        {
            let buf_ref = self.u_buf.try_borrow().map_err(|e| {
                WisErr::Critical(format!("buf_ref Buffer is already borrowed: {}", e))
            })?;

            let packet_slice = buf_ref
                .get(*old_ret_pos..*ptr_to_start)
                .ok_or(WisErr::Critical(
                    "invalid buffer range for packet callback".to_string(),
                ))?;

            on_packet(packet_slice)?;
        }

        *old_ret_pos = *ptr_to_start;

        Ok(true)
    }

    fn updating_and_copying(
        &mut self,
        data: &[u8],
        pos_in_data: &mut usize,
        copy_elems_to_buf: &usize,
    ) -> Result<(), WisErr<String, String>> {
        let end_buf = self
            .elems_in_buf
            .checked_add(*copy_elems_to_buf)
            .ok_or(WisErr::Critical(
                "err in elems_in_buf + copy_elems_to_buf".to_string(),
            ))?;

        let end_data = pos_in_data
            .checked_add(*copy_elems_to_buf)
            .ok_or(WisErr::Critical(
                "err in pos_in_data + copy_elems_to_buf".to_string(),
            ))?;

        {
            let mut buf_guard = self.u_buf.try_borrow_mut().map_err(|e| {
                WisErr::Critical(format!("buf_guard Buffer is already borrowed: {}", e))
            })?;

            let dest_slice =
                buf_guard
                    .get_mut(self.elems_in_buf..end_buf)
                    .ok_or(WisErr::Critical(
                        "invalid destination buffer range".to_string(),
                    ))?;

            let src_slice = data
                .get(*pos_in_data..end_data)
                .ok_or(WisErr::Critical("invalid source data range".to_string()))?;

            dest_slice.copy_from_slice(src_slice);
        }

        self.elems_in_buf = end_buf;
        *pos_in_data = end_data;

        Ok(())
    }
    fn ender(&mut self, ptr_to_start: &usize) -> Result<(), WisErr<String, String>> {
        //shifting elements that have already been processed and added to ret_paks
        if self.elems_in_buf
            > self
                .u_buf
                .try_borrow()
                .map_err(|e| {
                    WisErr::Critical(format!("elems_in_buf Buffer is already borrowed: {}", e))
                })?
                .len()
        {
            return Err(WisErr::Critical(
                "is critical logic error: self.elems_in_buf > self.u_buf.len()".to_string(),
            ));
        }

        if *ptr_to_start > 0 && self.elems_in_buf > *ptr_to_start {
            // get_mut() возвращает &mut Box<[u8]> напрямую, без Result!
            self.u_buf
                .get_mut()
                .copy_within(*ptr_to_start..self.elems_in_buf, 0);
        }

        //position changes so that the beginning is there, and the last raw element
        self.elems_in_buf =
            self.elems_in_buf
                .checked_sub(*ptr_to_start)
                .ok_or(WisErr::Critical(
                    "err elems_in_buf sub= ptr_to_start".to_string(),
                ))?;

        Ok(())
    }
}

#[derive(Clone, Debug)]
///Validated state of one reorder-queue insertion, ready to commit without failure.
pub(crate) struct PreparedUdpInsert {
    item_ctr: u64,
    idx: usize,
    new_in_queue: usize,
}

#[derive(Clone, Debug)]
///See the description of the `new` method
pub struct WSUdpLike<T> {
    pub(crate) in_queue: usize,
    pub(crate) k_mod: usize,
    pub(crate) last_give_ctr: Option<u64>,
    pub(crate) largest_ctr: Option<u64>,
    pub(crate) data: Box<[Option<(u64, T)>]>,
}

impl<T: Clone> WSUdpLike<T> {
    ///The UDP packet queue accepts packets in random order,
    ///sorts them with O(1) sorting, and returns a continuous sequence of packets.
    ///For example, if the initial queue counter is 0,
    ///the queue accepted packets 7, 2, 1, 5, 3, 6.
    ///The queue will return a vector of elements 1,2,3.
    //Since there is no packet number 4 in the queue,
    ///the queue has a continuity gap and will wait for packet number 4.
    ///Upon receiving packet number 4, the queue will be able to return a vector of
    /// packets 4,5,6,7.
    pub fn new(sizecap: usize) -> Result<Self, WisErr<String, String>> {
        if sizecap == 0 {
            return Err(WisErr::Critical(
                "sizecap must be greater than zero".to_string(),
            ));
        }
        Ok(Self {
            in_queue: 0,
            k_mod: 0,
            largest_ctr: None,
            last_give_ctr: None,
            data: vec![None; sizecap].into_boxed_slice(),
        })
    }

    /// insert(&mut self,item_ctr: u64, item: T)
    ///The element is u64, must always be increasing except when there are gaps
    ///  in the sequence, and must be unique. T is its data.
    ///
    /// This is a convenience wrapper around the private `insert_with` helper. It clones `item`
    /// only when the insertion succeeds.
    pub fn insert(&mut self, item_ctr: u64, item: &T) -> WSQueueState {
        self.insert_with(item_ctr, || item.clone())
    }

    /// Insert an item whose value is created lazily after all checks pass.
    ///
    /// `make_item` is called at most once and only when the insertion will return
    /// [`WSQueueState::SuccessfulInsertion`]. It is not called for
    /// [`WSQueueState::ElemIdIsBig`], [`WSQueueState::ElemIdIsSmall`], or
    /// [`WSQueueState::ElemIsAlreadyIn`]. Queue state is committed only after the
    /// closure returns, so a failed closure cannot leave a partially inserted item.
    pub(crate) fn insert_with<F>(&mut self, item_ctr: u64, make_item: F) -> WSQueueState
    where
        F: FnOnce() -> T,
    {
        match self.prepare_insert(item_ctr) {
            Ok(prepared) => {
                let item = make_item();
                self.commit_insert(prepared, item);
                WSQueueState::SuccessfulInsertion
            },
            Err(state) => state,
        }
    }

    /// Validate an insertion and resolve its storage slot without mutating the queue.
    pub(crate) fn prepare_insert(&self, item_ctr: u64) -> Result<PreparedUdpInsert, WSQueueState> {
        if item_ctr == u64::MAX {
            return Err(WSQueueState::ElemIdIsBig);
        }

        let minimal_ctr = match self.last_give_ctr {
            Some(x) => x.checked_add(1).ok_or(WSQueueState::ElemIdIsBig)?,
            None => 0,
        };

        let pos = match item_ctr.checked_sub(minimal_ctr) {
            Some(diff) => checked_cast!(diff => usize, err "diff conversion to usize failed")
                .map_err(|_| WSQueueState::ElemIdIsBig)?,
            None => return Err(WSQueueState::ElemIdIsSmall),
        };

        if pos >= self.data.len() {
            return Err(WSQueueState::ElemIdIsBig);
        }

        let idx = pos
            .checked_add(self.k_mod)
            .and_then(|sum| sum.checked_rem(self.data.len()))
            .ok_or(WSQueueState::ElemIdIsBig)?;

        if self
            .data
            .get(idx)
            .ok_or(WSQueueState::ElemIdIsBig)?
            .is_some()
        {
            return Err(WSQueueState::ElemIsAlreadyIn);
        }

        let new_in_queue = self
            .in_queue
            .checked_add(1)
            .ok_or(WSQueueState::ElemIdIsBig)?;

        Ok(PreparedUdpInsert {
            item_ctr,
            idx,
            new_in_queue,
        })
    }

    /// Commit a previously validated insertion without any fallible step.
    pub(crate) fn commit_insert(&mut self, prepared: PreparedUdpInsert, item: T) {
        let Some(elem_url) = self.data.get_mut(prepared.idx) else {
            return;
        };

        if let Some(ref mut lar) = self.largest_ctr {
            if prepared.item_ctr > *lar {
                *lar = prepared.item_ctr;
            }
        } else {
            self.largest_ctr = Some(prepared.item_ctr);
        }

        *elem_url = Some((prepared.item_ctr, item));
        self.in_queue = prepared.new_in_queue;
    }
    ///k_mod + addin
    pub fn k_add(&mut self, addin: usize) -> Result<(), WisErr<String, String>> {
        let sum = self
            .k_mod
            .checked_add(addin)
            .ok_or_else(|| WisErr::warning("err addin + self.k_mod: k_mod counter overflow"))?;
        let le = self.data.len();
        if le == 0 {
            return Err(WisErr::critical(
                "err k_add: data.len() is 0, queue state is inconsistent",
            ));
        }
        self.k_mod = sum
            .checked_rem(le)
            .ok_or_else(|| WisErr::critical("err k_add: modulo by zero"))?;
        Ok(())
    }

    fn edit_my_state(
        &mut self,
        size_of_ret: usize,
        last_item_ctr: u64,
    ) -> Result<(), WisErr<String, String>> {
        let le = self.data.len();

        if le == 0 {
            return Err(WisErr::critical("err edit_my_state: data.len() is 0"));
        }
        if self.k_mod >= le {
            return Err(WisErr::critical(
                "err edit_my_state: self.k_mod >= data.len()",
            ));
        }
        if size_of_ret > self.in_queue {
            return Err(WisErr::critical(
                "fatal error in pub fn get_queue(): it wants to return more elements than it has",
            ));
        }
        if size_of_ret > le {
            return Err(WisErr::critical(
                "err edit_my_state: size_of_ret > data.len()",
            ));
        }

        let end = size_of_ret
            .checked_add(self.k_mod)
            .ok_or_else(|| WisErr::critical("err self.k_mod + size_of_ret"))?;
        let new_in_queue = self
            .in_queue
            .checked_sub(size_of_ret)
            .ok_or_else(|| WisErr::critical("err self.in_queue - size_of_ret"))?;
        let new_k_mod = end
            .checked_rem(le)
            .ok_or_else(|| WisErr::critical("err (self.k_mod + size_of_ret) % data.len()"))?;

        for x in self.k_mod..end {
            let idx = x
                .checked_rem(le)
                .ok_or_else(|| WisErr::critical("division by zero in modulo operation"))?;
            let slot = self
                .data
                .get_mut(idx)
                .ok_or_else(|| WisErr::critical("err edit_my_state: slot index out of range"))?;
            *slot = None;
        }

        self.in_queue = new_in_queue;
        self.k_mod = new_k_mod;
        self.last_give_ctr = Some(last_item_ctr);
        Ok(())
    }

    fn fill_queue_vec(&mut self, vec: &mut Vec<(u64, T)>) -> Result<(), WisErr<String, String>> {
        vec.clear(); //Be sure to clean before use!
        vec.extend(
            self.data
                .iter()
                .cycle()
                .skip(self.k_mod)
                .take(self.data.len())
                .take_while(|opt| opt.is_some())
                .filter_map(|opt| opt.as_ref().map(|(ctr, item)| (*ctr, item.clone()))),
        );

        let last_item_ctr = match vec.last() {
            Some(x) => x.0,
            None => {
                vec.clear();
                return Ok(());
            },
        };

        if let Err(err) = self.edit_my_state(vec.len(), last_item_ctr) {
            vec.clear();
            return Err(err);
        }

        Ok(())
    }
    ///Retrieve all possible queues from the packets
    ///The packets are sorted in ascending order, without skipping counters,without,duplication
    /// To avoid creating allocations, you can use pre_created_vec.
    ///If pre_created_vec is some, it is filled with values ​​and the function returns None.
    ///If pre_created_vec is none, a new vector is created into which the values ​​are placed,
    ///and the function returns Some.
    ///If there are no ready packets in the queue, the queue will always return None.
    ///Returns Err if the internal queue state is inconsistent.
    pub fn get_queue(
        &mut self,
        pre_created_vec: Option<&mut Vec<(u64, T)>>,
    ) -> Result<Option<Vec<(u64, T)>>, WisErr<String, String>> {
        match pre_created_vec {
            Some(vec) => {
                self.fill_queue_vec(vec)?;
                Ok(None)
            },
            None => {
                let mut vec = Vec::new();
                self.fill_queue_vec(&mut vec)?;
                if vec.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(vec))
                }
            },
        }
    }

    ///How many elements are there in the queue?
    pub fn how_items_in_me(&self) -> usize {
        self.in_queue
    }

    ///How many free_spacse are there in the queue?
    pub fn free_space(&self) -> Result<usize, WisErr<String, String>> {
        self.data
            .len()
            .checked_sub(self.in_queue)
            .ok_or_else(|| WisErr::critical("self.data.len() - self.in_queue underflow"))
    }
    ///len
    pub fn capacity(&self) -> usize {
        self.data.len()
    }
    ///is_empty
    pub fn is_empty(&self) -> bool {
        self.in_queue == 0
    }

    #[cfg(test)]
    ///only needed in a test scenario
    pub fn test_get_state(&self) -> Box<[Option<(u64, T)>]> {
        self.data.clone()
    }

    ///last_ctr_ge returns the last counter that WAS set in get_queue
    pub fn last_ctr_get(&self) -> Option<u64> {
        self.last_give_ctr
    }
    ///get_largest_ctr returns the largest counter currently in the queue
    pub fn get_largest_ctr(&self) -> Option<u64> {
        self.largest_ctr
    }
    ///gap_in_queue returns true if there is a gap in the queue,<br>
    /// for example, if the queue contains packets:<br>
    /// 11, 12, 13, and 15.<br>
    /// If packet number 14 is missing, then there is a gap.<br>
    /// if there are no packets in the queue, false is returned
    pub fn gap_in_queue(&self) -> bool {
        let Ok(in_queue_u64) = u64::try_from(self.in_queue) else {
            debug_assert!(false, "in_queue does not fit into u64");
            return false;
        };

        let lgctr = self.last_give_ctr.unwrap_or(0);

        if 0 == self.in_queue {
            return false;
        }

        if let Some(lctr) = self.largest_ctr {
            let ad = if self.last_give_ctr.is_some() { 1 } else { 0 };

            let Some(with_ad) = in_queue_u64.checked_add(ad) else {
                debug_assert!(false, "ad + in_queue overflow");
                return false;
            };
            let Some(diff) = lctr.checked_sub(lgctr) else {
                debug_assert!(false, "largest_ctr < last_give_ctr");
                return false;
            };
            let Some(diff_plus_one) = diff.checked_add(1) else {
                debug_assert!(false, "(largest_ctr - last_give_ctr) + 1 overflow");
                return false;
            };

            with_ad < diff_plus_one
        } else {
            false
        }
    }
}

#[derive(Default)]
pub(crate) struct IdentityHasher {
    hash: u64,
}
//This hash table does not require a reliable hash function, as each packet has its own
// ID.
impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.hash
    }

    fn write(&mut self, bytes: &[u8]) {
        self.hash = if let Some(first_eight) = bytes
            .get(..8)
            .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        {
            u64::from_ne_bytes(first_eight)
        } else {
            // This hasher is only used for u64 keys, but keep `write` total so a
            // future call cannot panic on a short or empty byte slice.
            bytes
                .iter()
                .fold(0u64, |acc, byte| acc.rotate_left(5) ^ u64::from(*byte))
        };
    }

    fn write_u64(&mut self, i: u64) {
        self.hash = i;
    }
}
#[derive(Default, Clone)]

///mis cm
pub(crate) struct IdentityBuildHasher;

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;

    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher::default()
    }
}
#[derive(Clone, Debug)]
///no cm
pub struct ElemMy<T, P> {
    pub(crate) cl: Option<u64>,
    pub(crate) cb: Option<u64>,
    pub(crate) data: T,
    pub(crate) p_order: P,
}
///See the description of the `new` method
#[derive(Clone, Debug)]
pub struct WSWaitQueue<T, P> {
    pub(crate) data_map: HashMap<u64, ElemMy<T, P>, IdentityBuildHasher>,
    pub(crate) max_capacity_elems: usize,
    pub(crate) elems_in_me: usize,
    pub(crate) of_min_p: Option<(u64, P)>,
    pub(crate) of_max_p: Option<(u64, P)>,
}

impl<T: Clone, P: PartialEq + PartialOrd + Clone> WSWaitQueue<T, P> {
    ///Queue of packets, access to get, remove, and push takes O(1),
    ///uses a hash table internally, the table was chosen because
    ///a binary tree showed extremely slow read and write operations in performance
    /// tests.
    pub fn new(max_elems: usize) -> Result<Self, WisErr<String, String>> {
        if max_elems == 0 {
            return Err(WisErr::Critical("max_elems is 0".to_string()));
        }

        Ok(Self {
            //data_map: HashMap::with_capacity_and_hasher(max_elems, IdentityBuildHasher),
            data_map: HashMap::with_hasher(IdentityBuildHasher {}),
            max_capacity_elems: max_elems,
            elems_in_me: 0,
            of_max_p: None,
            of_min_p: None,
        })
    }
    /// Inserts an element into the queue. The `id` must be a unique identifier within the hash table.
    /// The `p_order` acts as a priority/ordering object (typically `f32`/`f64` or `u32`/`u64`).
    ///
    /// # Behavior
    /// * If the provided `p_order` is greater than or equal to the current maximum priority (`of_max_p`),
    ///   the insertion occurs in O(1) time complexity.
    /// * If the provided `p_order` is smaller than the current maximum priority, it is automatically
    ///   clamped (promoted) to equal the current maximum priority value to maintain queue consistency.
    ///
    /// # Returns
    /// The priority actually stored in the queue. This is the input `p_order` when it is
    /// greater than or equal to the current maximum, or the current maximum when the input
    /// was promoted. Callers that publish a deadline must use this returned value, not the
    /// requested argument.
    ///
    /// # Errors
    /// Returns an error if:
    /// * The queue has reached its maximum capacity (`max_capacity_elems`).
    /// * The element with the given `id` already exists in the table.
    pub fn push(&mut self, id: u64, p_order: P, elem: T) -> Result<P, WisErr<String, String>> {
        if self.elems_in_me >= self.max_capacity_elems {
            return Err(WisErr::warning("queue is full"));
        }
        if self.data_map.contains_key(&id) {
            return Err(WisErr::warning("this id elem is already in"));
        }

        let max_id = self.of_max_p.as_ref().map(|x| x.0);
        let min_id = self.of_min_p.as_ref().map(|x| x.0);

        if max_id.is_none() != (self.elems_in_me == 0) {
            return Err(WisErr::critical(
                "of_max_p is inconsistent with elems_in_me before push",
            ));
        }
        if min_id.is_none() != (self.elems_in_me == 0) {
            return Err(WisErr::critical(
                "of_min_p is inconsistent with elems_in_me before push",
            ));
        }
        if let Some(max_id) = max_id
            && !self.data_map.contains_key(&max_id)
        {
            return Err(WisErr::critical(
                "of_max_p points to an element that is not in the table",
            ));
        }

        let new_elems_in_me = self
            .elems_in_me
            .checked_add(1)
            .ok_or_else(|| WisErr::critical("err 1+ self.elems_in_me"))?;

        let p_order = if let Some(mp) = &mut self.of_max_p
            && mp.1 > p_order
        {
            mp.1.clone()
        } else {
            p_order
        };

        match self.data_map.entry(id) {
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err(WisErr::warning("this id elem is already in"));
            },
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(ElemMy {
                    cl: None,
                    cb: self.of_max_p.as_ref().map(|x| x.0),
                    data: elem,
                    p_order: p_order.clone(),
                });
            },
        };
        self.elems_in_me = new_elems_in_me;

        if let Some(lei) = self.of_max_p.as_ref().map(|x| x.0) {
            let last_elem = self.data_map.get_mut(&lei).ok_or_else(|| {
                WisErr::critical(
                    "critical condition: of_max_p points to a missing element after push",
                )
            })?;
            last_elem.cl = Some(id);
        }
        self.of_max_p = Some((id, p_order.clone()));

        if self.of_min_p.is_none() {
            self.of_min_p = Some((id, p_order.clone()));
        }

        Ok(p_order)
    }

    ///take an element by its id value and delete it from the table
    fn get_elem_and_remove(
        &mut self,
        id: u64,
    ) -> Result<Option<ElemMy<T, P>>, WisErr<String, String>> {
        let removed_elem = self.data_map.remove(&id);

        match removed_elem {
            None => Ok(None),
            Some(elem) => {
                self.elems_in_me = self.elems_in_me.checked_sub(1).ok_or_else(|| {
                    WisErr::critical("impossible situation: elems_in_me underflow")
                })?;
                Ok(Some(elem))
            },
        }
    }

    ///Deleting an element.
    ///Each element has a pointer in the form of an id
    ///cl -> means the next element
    ///cb -> means the previous element
    ///Returns Ok(None) if the id is not in the queue. Returns Err if the internal
    ///links are inconsistent; in that case the queue is not modified.
    pub fn remove(&mut self, id: u64) -> Result<Option<(T, P)>, WisErr<String, String>> {
        //validate links before changing anything, so an inconsistent queue
        //is reported without being modified
        let (cb, cl) = match self.data_map.get(&id) {
            Some(elem) => (elem.cb, elem.cl),
            None => return Ok(None),
        };

        if self.elems_in_me == 0 {
            return Err(WisErr::critical(
                "critical condition: elems_in_me is 0 but data_map is not empty",
            ));
        }
        if self.of_max_p.is_none() {
            return Err(WisErr::critical(
                "Critically incorrect algorithm behavior! There are elements in data_map, but \
                 the value of id_of_max_p is undefined!",
            ));
        }
        if self.of_min_p.is_none() {
            return Err(WisErr::critical(
                "Critically incorrect algorithm behavior! There are elements in data_map, but \
                 the value of id_of_min_p is undefined!",
            ));
        }

        if let Some(x_cb) = cb
            && !self.data_map.contains_key(&x_cb)
        {
            return Err(WisErr::critical(
                "critical condition, the .cb counter points to an element that is not in the table",
            ));
        }
        if let Some(x_cl) = cl
            && !self.data_map.contains_key(&x_cl)
        {
            return Err(WisErr::critical(
                "critical condition, the .cl counter points to an element that is not in the table",
            ));
        }
        if let Some((max_id, _)) = self.of_max_p.as_ref()
            && !self.data_map.contains_key(max_id)
        {
            return Err(WisErr::critical(
                "critical condition, id_of_max_p points to an element that is not in the table",
            ));
        }
        if let Some((min_id, _)) = self.of_min_p.as_ref()
            && !self.data_map.contains_key(min_id)
        {
            return Err(WisErr::critical(
                "critical condition, id_of_min_p points to an element that is not in the table",
            ));
        }

        //take an element by its id value and delete it from the table
        let removed_elem = match self.get_elem_and_remove(id)? {
            Some(elem) => elem,
            None => return Ok(None),
        };

        // example:
        // | id:10 ,cb:None,cl:2 |---> | id:2 ,cb:10,cl:7 |---> | id:7 ,cb:2,cl:15 |---> | id:15 ,cb:7,cl:None |--->

        //  delete id:2 elem:
        // | id:10 ,cb:None,cl:2 |---> |________None______|---> | id:7 ,cb:2,cl:15 |---> | id:15 ,cb:7,cl:None |--->

        //swap:
        //Exchange ID pointers in the table:
        //When deleting element number 2, obtain the cl of element cb, then 2cl and 2cb, then
        // exchange the pointers. For element number 2cl, change the cb field to the
        // value 2cb; for element number 2cb, change the cl field value to the value 2cl.
        // 10cl = 2cl
        // 7cb = 2cb
        // | id:10 ,cb:None,cl:7 |---> | id:7 ,cb:10,cl:15 |---> | id:15 ,cb:7,cl:None |--->

        if let Some(x_cb) = removed_elem.cb {
            let cb_elem = self.data_map.get_mut(&x_cb).ok_or_else(|| {
                WisErr::critical(
                    "critical condition, the .cb counter points to an element that is not in the \
                     table",
                )
            })?;
            cb_elem.cl = removed_elem.cl
        }

        if let Some(x_cl) = removed_elem.cl {
            let cl_elem = self.data_map.get_mut(&x_cl).ok_or_else(|| {
                WisErr::critical(
                    "critical condition, the .cl counter points to an element that is not in the \
                     table",
                )
            })?;
            cl_elem.cb = removed_elem.cb
        }

        //If the deleted element was the element with the largest P,
        //then the global pointer to the largest element is updated to the one that was before
        // the deleted element.
        if let Some(last_elem_id) = self.of_max_p.as_ref() {
            if last_elem_id.0 == id {
                if let Some(cb_id) = removed_elem.cb.as_ref() {
                    let p_order = self
                        .data_map
                        .get(cb_id)
                        .ok_or_else(|| {
                            WisErr::critical(
                                "Critical error: incorrect logic, link to previous element \
                                 exists, but it is missing from the table.",
                            )
                        })?
                        .p_order
                        .clone();
                    self.of_max_p = Some((*cb_id, p_order));
                } else {
                    self.of_max_p = None;
                }
            }
        } else {
            return Err(WisErr::critical(
                "Critically incorrect algorithm behavior! There are elements in data_map, but \
                 the value of id_of_max_p is undefined!",
            ));
        }
        //If the deleted element was the element with the smallest P,
        //then the global pointer to the smallest element is updated to the one that was next
        // after the deleted element.
        if let Some(first_elem_id) = self.of_min_p.as_ref() {
            if first_elem_id.0 == id {
                if let Some(cl_id) = removed_elem.cl.as_ref() {
                    let p_order = self
                        .data_map
                        .get(cl_id)
                        .ok_or_else(|| {
                            WisErr::critical(
                                "Critical error: incorrect logic, link does not exist, but it \
                                 is missing from the table.",
                            )
                        })?
                        .p_order
                        .clone();
                    self.of_min_p = Some((*cl_id, p_order));
                } else {
                    self.of_min_p = None;
                }
            }
        } else {
            return Err(WisErr::critical(
                "Critically incorrect algorithm behavior! There are elements in data_map, but \
                 the value of id_of_min_p is undefined!",
            ));
        }

        Ok(Some((removed_elem.data, removed_elem.p_order)))
    }
    ///returns all elements whose p_order value is less than or equal to
    ///p_order_limit as a list Vec<(u64, P, T)>, where u64 is its id, P is
    ///its p_order, and T is the data itself
    ///Note: To speed up the operation, the pre_created_vec option was added.
    ///If pre_created_vec == Some, the write will be made to this variable,
    ///and the function will return None.
    ///If you pass None to pre_created_vec, the write will be made to a new variable,
    ///which will be returned.
    ///If there are no elements in the queue that are less than the specified value,
    ///the function will return None, and if pre_created_vec == Some, it will perform a
    /// .clear() operation on the value inside.
    pub fn get_elements_to(
        &mut self,
        p_order_limit: P,
        mut pre_created_vec: Option<&mut Vec<(u64, P, T)>>,
    ) -> Result<Option<Vec<(u64, P, T)>>, WisErr<String, String>> {
        if let Some(x) = pre_created_vec.as_deref_mut() {
            x.clear(); //Be sure to clean before use!
        }

        if self.elems_in_me == 0 {
            return Ok(None);
        }

        let first = self
            .of_min_p
            .as_ref()
            .ok_or_else(|| {
                WisErr::critical(
                    "Critically incorrect algorithm behavior! There are elements in data_map, \
                     but the value of id_of_min_p is undefined!",
                )
            })?
            .0;

        let mut local_backup_vec = if pre_created_vec.is_none() {
            Some(Vec::new())
        } else {
            None
        };

        let reta_vec = if let Some(pre_vec) = pre_created_vec {
            pre_vec
        } else {
            local_backup_vec.as_mut().ok_or_else(|| {
                WisErr::critical("internal error: missing get_elements_to result buffer")
            })?
        };

        // Reserve once for the worst case (`elems_in_me` matching elements) instead of
        // calling `try_reserve(1)` for every element inside the loop. When a
        // pre-allocated buffer is supplied, this is a no-op as long as its capacity is
        // at least `elems_in_me`.
        reta_vec.try_reserve(self.elems_in_me).map_err(|e| {
            WisErr::critical(format!(
                "failed to reserve memory for get_elements_to result: {e}"
            ))
        })?;

        let mut temp_id = first;

        for x in 0..self.elems_in_me {
            let temp = self.data_map.get(&temp_id).ok_or_else(|| {
                WisErr::critical("critical condition, there is a gap in the queue")
            })?;
            if p_order_limit >= temp.p_order {
                reta_vec.push((temp_id, temp.p_order.clone(), temp.data.clone()));
            }
            //The last element in the sequence does not have a reference to the next element,
            //so if x + 1 ==self.elems_in_me,
            //then this element is the last one and there is no need to take cl from it, since
            // it is None.
            let next_x = x
                .checked_add(1)
                .ok_or_else(|| WisErr::critical("err x + 1"))?;
            if next_x == self.elems_in_me {
                break;
            }
            temp_id = temp.cl.ok_or_else(|| {
                WisErr::critical("critical condition, there is a gap in the queue")
            })?;
        }
        Ok(local_backup_vec)
    }
    ///How many meters are in the queue?
    pub fn elems_in_me(&self) -> usize {
        self.elems_in_me
    }
    /// if len == 0 -> true
    pub fn is_empty(&self) -> bool {
        self.elems_in_me == 0
    }

    /// get max capacity of elems
    pub fn capacity(&self) -> usize {
        self.max_capacity_elems
    }

    ///Get the maximum ID and P (the element itself) in the queue
    pub fn max_elem_id_and_p(&self) -> Option<(u64, P)> {
        self.of_max_p.as_ref().map(|x| (x.0, x.1.clone()))
    }
    ///Get the minimum ID and P (the element itself) in the queue
    pub fn min_elem_id_and_p(&self) -> Option<(u64, P)> {
        self.of_min_p.as_ref().map(|x| (x.0, x.1.clone()))
    }
}

//
///Validated fback-queue push state, ready to commit without failure.
#[derive(Clone, Debug)]
pub(crate) enum PreparedFbackPush<P> {
    /// Duplicate of the current minimum or maximum; commit changes nothing.
    NoOp,
    /// A new counter slot whose validated values can be applied directly.
    Insert {
        ctr_elem: u64,
        slot_idx: usize,
        new_max: u64,
        new_min: u64,
        new_ptr_of_min: usize,
        new_ptr: usize,
        arrival_time: P,
    },
}

///WSFbackQueue structure for creating and receiving accepted counters from the
/// protocol packet field
#[derive(Clone, Debug)]
pub struct WSFbackQueue<P> {
    ctr_slice_len: usize,

    data: Box<[u64]>,
    ptr: usize,
    max: u64,
    min: u64,
    ptr_of_min: usize,
    first_p_in_queue: Option<P>,
}
#[allow(private_bounds)]
impl<P: PartialEq + PartialOrd + Clone + Default + Debug + NumericBytes> WSFbackQueue<P> {
    ///size in bytes of type P
    pub const P_SIZE: usize = std::mem::size_of::<P>();
    ///Find out how many counters can fit within the specified payload_mtu size (the
    /// payload_mtu specifies the size in bytes,  and counters can occupy
    /// several bytes, ranging from 1 to 8)
    pub fn max_len_from_mtu(len_ctr_field: usize, payload_mtu: usize) -> Result<usize, String> {
        if len_ctr_field == 0 || len_ctr_field > 8 {
            return Err("pack_topology.counter_slice() == 0 or len_ctr_field > 8".to_string());
        }

        let ctrs = payload_mtu
            .checked_sub(Self::P_SIZE)
            .ok_or("mtu < P_len_as_bytes")?
            .checked_sub(U64_LEN_IN_BYTES)
            .ok_or(
                "mtu < (pack_topology.total_minimal_len() + U64_LEN_IN_BYTES + P_len_as_bytes )"
                    .to_string(),
            )?
            .checked_div(len_ctr_field)
            .ok_or("division by zero or overflow")?;

        if ctrs == 0 {
            return Err("The MTU is too small to accommodate even one counter.".to_string());
        }

        Ok(ctrs)
    }
    ///payload_mtu indicates the maximum payload length in your network in bytes
    ///len_ctr_field is a variable that takes the length of the counter field in
    /// bytes. max_len is the maximum number of counters in pieces that can be
    /// in the WSFbackQueue structure.
    ///
    ///
    ///  UPDATE !! blurred_boundaries always equals TRUE !!!
    ///
    ///
    ///  blurred_boundaries: Since WSFbackQueue was designed as a structure that
    ///  forms packet delivery confirmation packets, analogous to ACK packets in TCP,
    ///  such packets are usually much shorter than packets with useful data.
    ///  To make it more difficult to identify an ACK packet,
    ///  you can use blurred_boundaries == true,
    ///
    ///
    ///  What does blurred_boundaries == true affect? See pub fn
    /// copy_ctrs_pack_to_slice.
    pub fn new(len_ctr_field: usize, max_len: usize, payload_mtu: usize) -> Result<Self, String> {
        if max_len > Self::max_len_from_mtu(len_ctr_field, payload_mtu)? {
            return Err(
                "The byte representation of the maximum length must be less than or equal to \
                     mtu."
                    .to_string(),
            );
        }

        Ok(Self {
            ctr_slice_len: len_ctr_field,

            data: vec![0; max_len].into_boxed_slice(),
            ptr: 0,
            max: 0,
            min: 0,
            ptr_of_min: 0,
            first_p_in_queue: None,
        })
    }

    ///push also checks that abs_diff (the largest counter in the queue,
    ///  the smallest counter in the queue) was not greater than what can fit into
    /// 2^(8*len_ctr_slice)
    ///
    /// Please note that push does NOT implement SET() and uniqueness checks in order
    /// to save space,  which means that some counters in the queue may be
    /// duplicated.
    ///
    /// `arrival_time` is the local time at which this counter was received.
    ///
    /// The queue keeps only the first arrival time of the current clean batch. It is
    /// set when the queue changes from empty to non-empty and is not moved by later
    /// pushes. `copy_ctrs_pack_to_slice` serializes
    /// `current_time - first_p_in_queue`, i.e. how long the fback waited before it was
    /// built. A push that is ignored as a duplicate does not create or move the first
    /// timestamp.
    pub fn push(&mut self, ctr_elem: u64, arrival_time: P) -> Result<(), WisErr<String, String>> {
        let prepared = self.prepare_push(ctr_elem, arrival_time)?;
        self.commit_push(prepared);
        Ok(())
    }

    /// Validate a push against a read-only queue state without mutating anything.
    pub(crate) fn prepare_push(
        &self,
        ctr_elem: u64,
        arrival_time: P,
    ) -> Result<PreparedFbackPush<P>, WisErr<String, String>> {
        if self.ptr >= self.data.len() {
            return Err(WisErr::warning("the queue is full"));
        }
        //It is very important, because for the correct separation of important data
        // from the tail in copy_ctrs_pack_to_slice,
        //it is necessary that the maximum (or minimum, I have not yet decided) is only one in this structure
        if self.ptr > 0 && (self.max == ctr_elem || self.min == ctr_elem) {
            return Ok(PreparedFbackPush::NoOp);
        }

        let new_max = if self.max > ctr_elem && 0 < self.ptr {
            self.max
        } else {
            ctr_elem
        };

        let (new_min, new_ptr_of_min) = if self.min < ctr_elem && 0 < self.ptr {
            (self.min, self.ptr_of_min)
        } else {
            (ctr_elem, self.ptr)
        };

        let diff = new_max.checked_sub(new_min).ok_or_else(|| {
            WisErr::critical(
                "queue state is inconsistent: the minimum counter is greater than the maximum",
            )
        })?;

        if diff > w1utils::len_byte_maximal_capacity_check(self.ctr_slice_len).0 {
            return Err(WisErr::warning(
                "The difference between the maximum and minimum counters is greater than the \
                 counter_slice field can hold.",
            ));
        }

        self.data
            .get(self.ptr)
            .ok_or_else(|| WisErr::critical("queue index out of bounds after free-space check"))?;

        let new_ptr = self
            .ptr
            .checked_add(1)
            .ok_or_else(|| WisErr::critical("counter overflow"))?;

        Ok(PreparedFbackPush::Insert {
            ctr_elem,
            slot_idx: self.ptr,
            new_max,
            new_min,
            new_ptr_of_min,
            new_ptr,
            arrival_time,
        })
    }

    /// Apply a previously validated push without any fallible operation.
    pub(crate) fn commit_push(&mut self, prepared: PreparedFbackPush<P>) {
        let PreparedFbackPush::Insert {
            ctr_elem,
            slot_idx,
            new_max,
            new_min,
            new_ptr_of_min,
            new_ptr,
            arrival_time,
        } = prepared
        else {
            return;
        };
        let Some(slot) = self.data.get_mut(slot_idx) else {
            return;
        };
        *slot = ctr_elem;
        self.max = new_max;
        self.min = new_min;
        self.ptr_of_min = new_ptr_of_min;
        self.ptr = new_ptr;
        if self.first_p_in_queue.is_none() {
            self.first_p_in_queue = Some(arrival_time);
        }
    }
    /// Returns the raw arrival time of the first counter in the current clean batch.
    ///
    /// `None` means the queue is empty. Later pushes do not move this timestamp.
    pub fn first_p_in_queue(&self) -> Option<P> {
        self.first_p_in_queue.clone()
    }

    ///calculates how many more times counters can be push()
    pub fn free_space(&self) -> Result<usize, WisErr<String, String>> {
        self.data.len().checked_sub(self.ptr).ok_or_else(|| {
            WisErr::critical(
                "obvious algorithm error: the pointer counter is longer than the Box length",
            )
        })
    }

    ///returns the length of the entire queue in bytes
    ///queue structure
    /// |--------------|--------------------|-----|-----|-----|----|-----|
    /// |p of last u64 |8 bytes u64 main ctr|ctr_1|ctr_2|ctr_3|....|ctr_N|
    /// |--------------|--------------------|-----|-----|-----|----|-----|
    ///
    /// ctr len = len_ctr_field
    pub fn payload_len_in_bytes(&self) -> Result<usize, WisErr<String, String>> {
        //P as bytes+ U64_LEN_IN_BYTES + (self.ptr * self.ctr_slice_len)
        let ctrs_len = self
            .ptr
            .checked_mul(self.ctr_slice_len)
            .ok_or_else(|| WisErr::critical("self.payload_len()* self.ctr_slice_len overflow"))?;
        let with_main = ctrs_len.checked_add(U64_LEN_IN_BYTES).ok_or_else(|| {
            WisErr::critical("(self.payload_len()* self.ctr_slice_len) + U64_LEN_IN_BYTES overflow")
        })?;
        Self::P_SIZE.checked_add(with_main).ok_or_else(|| {
            WisErr::critical(
                "(self.payload_len()* self.ctr_slice_len) + U64_LEN_IN_BYTES + P as bytes -> \
                 overflow",
            )
        })
    }
    ///How many meters are in the queue?
    pub fn elems_in_me(&self) -> usize {
        self.ptr
    }

    ///capacity
    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    ///if len == 0  -> true
    pub fn is_empty(&self) -> bool {
        self.ptr == 0
    }

    #[cfg(test)]
    ///only needed in a test scenario

    pub fn test_get_state(&self) -> Box<[u64]> {
        self.data.clone()
    }

    ///get_ctrs_as_byte_pack_vec is a wrapper for  copy_ctrs_pack_to_slice.<br><br>
    ///
    ///`current_time` is the fback serialization time. The stored first arrival time
    ///of the current batch is subtracted from it (`current_time - first_p_in_queue`)
    ///before the result is serialized into the byte array. The serialized value is
    ///therefore the elapsed fback hold time, not an absolute timestamp.
    ///
    ///Returns `Err` if `first_p_in_queue` is greater than `current_time` (the
    ///difference would be negative). For an empty queue no subtraction is performed
    ///and the serialized P field is just `P::zero()`.
    ///
    ///`Option<P>` in the return value is the serialized elapsed value
    ///`current_time - first_p_in_queue`, or `None` for an empty queue. Use
    ///`first_p_in_queue()` when the raw first arrival timestamp is needed.
    ///
    ///On success the consumed batch is reset through [`Self::clear`]. On any error the
    ///queue is left untouched.
    pub fn get_ctrs_as_byte_pack_vec(
        &mut self,
        current_time: P,
    ) -> Result<(Box<[u8]>, Option<P>), WisErr<String, String>> {
        if 0 == self.ptr {
            return Ok((vec![].into_boxed_slice(), None));
        }

        let payload_len = self.payload_len_in_bytes()?;
        let mut ret_vec = Vec::new();
        ret_vec.try_reserve_exact(payload_len).map_err(|e| {
            WisErr::critical(format!(
                "failed to allocate fback payload buffer of {payload_len} bytes: {e}"
            ))
        })?;
        ret_vec.resize(payload_len, 0);
        let ret = self.copy_ctrs_pack_to_slice_priv(
            self.elapsed_since_first_arrival(current_time)?,
            &mut ret_vec,
            false,
        )?;
        self.clear();

        Ok((ret_vec.into_boxed_slice(), ret.1))
    }

    /// Elapsed time from the first arrival in this batch to fback serialization.
    fn elapsed_since_first_arrival(&self, current_time: P) -> Result<P, WisErr<String, String>> {
        let p_my = if let Some(x) = self.first_p_in_queue.as_ref() {
            debug_assert!(
                self.ptr != 0,
                "an impossible state, since if there are no objects in the queue (ptr == 0, then no objects were added, which means p should be None)"
            );

            if x.clone() > current_time {
                return Err(WisErr::warning(format!(
                    "err first P > current_time ; current_time: {:?}  first_p {:?}",
                    current_time, x,
                )));
            }
            current_time
                .sub(x.clone())
                .map_err(|e| WisErr::critical(format!("failed to subtract P values: {e}")))?
        } else {
            debug_assert!(
                self.ptr == 0,
                "an impossible state, since if there are objects in the queue, (ptr !=0 then objects were not added, which means p must be Some)"
            );
            P::zero()
        };

        Ok(p_my)
    }

    /// Get the full set of reverse counters, copied into a byte array to avoid extra
    /// allocation. Required slice length: `self.payload_len_in_bytes()`; longer
    /// slices are allowed and their tail is zeroed iff `fill_tail_zeros == true`.
    /// Serialization is read-only. After a successful send, the caller must reset the
    /// consumed batch through [`Self::clear`].
    ///
    /// If the queue is empty, no subtraction is performed and the serialized P field
    /// is just `P::zero()`; the function returns `Ok((0, None))`.
    ///
    /// # `current_time`
    ///
    /// Only applies when the queue is non-empty: `first_p_in_queue` is subtracted
    /// **from** `current_time` before the result is serialized
    /// (`current_time - first_p_in_queue`). The serialized value is the fback hold
    /// time measured from the first counter in the current batch. If
    /// `first_p_in_queue > current_time`, returns `Err` before mutating anything.
    /// For an empty queue nothing is subtracted.
    ///
    /// # Layout written to `pack_payload_slice`
    ///
    /// ```text
    /// |-----------------|--------------------|-----|-----|-----|----|-----|
    /// |fback hold time  |8 bytes u64 main ctr|ctr_1|ctr_2|ctr_3|....|ctr_N|
    /// |-----------------|--------------------|-----|-----|-----|----|-----|
    /// ```
    ///
    /// * `fback hold time` — `Self::P_SIZE` bytes,
    ///   `(current_time - first_p_in_queue)` big-endian when non-empty, or
    ///   `P::zero()` when the queue is empty.
    /// * `8 bytes u64 main ctr` — `self.min` via `u64_to_1_8bytes`.
    /// * `ctr_1..ctr_N` — `(ctr - self.min)` in `self.ctr_slice_len` bytes each;
    ///   `ctr_N` is always `0` because the minimum is emitted in the last slot. The
    ///   queue itself is not reordered; the swap is applied only to the output.
    ///
    /// # Return
    ///
    /// * `.0` — bytes used (`payload_len_in_bytes()` or `0` for empty queue).
    /// * `.1` — serialized elapsed value `current_time - first_p_in_queue`, or
    ///   `None` for an empty queue.

    pub fn copy_ctrs_pack_to_slice(
        &self,
        current_time: P,
        pack_payload_slice: &mut [u8],
        fill_tail_zeros: bool,
    ) -> Result<(usize, Option<P>), WisErr<String, String>> {
        self.copy_ctrs_pack_to_slice_priv(
            self.elapsed_since_first_arrival(current_time)?,
            pack_payload_slice,
            fill_tail_zeros,
        )
    }

    fn copy_ctrs_pack_to_slice_priv(
        &self,
        p_my: P,
        pack_payload_slice: &mut [u8],
        fill_tail_zeros: bool,
    ) -> Result<(usize, Option<P>), WisErr<String, String>> {
        let payload_len_in_bytes = self.payload_len_in_bytes()?;

        {
            //add P as bytes
            let main_p_slice = pack_payload_slice
                .get_mut(..Self::P_SIZE)
                .ok_or_else(|| WisErr::critical("invalid main p size counter slice"))?;

            debug_assert_eq!(main_p_slice.len(), Self::P_SIZE);

            p_my.write_be_bytes(main_p_slice).map_err(|e| {
                WisErr::critical(format!("failed to serialize P into the packet: {e}"))
            })?;
        }

        {
            //add u64 as bytes
            let main_ctr_slice = pack_payload_slice
                .get_mut(
                    Self::P_SIZE..U64_LEN_IN_BYTES.checked_add(Self::P_SIZE).ok_or_else(|| {
                        WisErr::critical("invalid main counter slice in P as bytes + u64 as bytes")
                    })?,
                )
                .ok_or_else(|| WisErr::critical("invalid main counter slice"))?;
            w1utils::u64_to_1_8bytes(self.min, main_ctr_slice).map_err(|e| {
                WisErr::critical(format!("failed to serialize the minimum counter: {e}"))
            })?;
        }

        if 0 == self.ptr {
            if fill_tail_zeros {
                pack_payload_slice.fill(0);
            }
            return Ok((0, None));
        }

        let pack_payload_real = {
            let temp = pack_payload_slice
                .split_at_mut_checked(payload_len_in_bytes)
                .ok_or_else(|| WisErr::critical("self.payload_len() > pack_payload_slice.len()"))?;
            if fill_tail_zeros {
                temp.1.fill(0); // temp.1 is tail
            }
            temp.0 //place for payload
        };

        let last_idx = self
            .ptr
            .checked_sub(1)
            .ok_or_else(|| WisErr::critical("impossible state overflow when subtracting"))?;

        // Preserve the old wire layout without mutating the queue: the minimum is
        // logically swapped into the last slot and the last value takes its slot.
        // The caller clears the consumed batch explicitly with `clear()`.
        let min_val = *self
            .data
            .get(self.ptr_of_min)
            .ok_or_else(|| WisErr::critical("invalid min index"))?;
        let last_val = *self
            .data
            .get(last_idx)
            .ok_or_else(|| WisErr::critical("invalid last index"))?;
        let swap_min_and_last = self.ptr_of_min != last_idx;

        let payload_rest = pack_payload_real
            .get_mut(
                U64_LEN_IN_BYTES.checked_add(Self::P_SIZE).ok_or_else(|| {
                    WisErr::critical(
                        "invalid main counter slice in P as bytes + u64 as bytes in \
                             payload_rest",
                    )
                })?..,
            )
            .ok_or_else(|| WisErr::critical("invalid payload rest slice"))?;

        // Use iterator with take() instead of slicing [..] to avoid direct indexing
        for (index, (sls, ctr_val)) in payload_rest
            .chunks_exact_mut(self.ctr_slice_len)
            .zip(self.data.iter().take(self.ptr))
            .enumerate()
        {
            let effective_ctr = if swap_min_and_last && index == self.ptr_of_min {
                last_val
            } else if swap_min_and_last && index == last_idx {
                min_val
            } else {
                *ctr_val
            };
            let diff = effective_ctr.checked_sub(self.min).ok_or_else(|| {
                WisErr::critical(
                    "algorithm error, the minimum value must be less than any value in the array",
                )
            })?;
            w1utils::u64_to_1_8bytes(diff, sls).map_err(|e| {
                WisErr::critical(format!(
                    "failed to serialize a counter in fback payload: {e}"
                ))
            })?;
        }

        Ok((payload_len_in_bytes, Some(p_my)))
    }

    /// Reset the consumed batch and make the queue empty.
    ///
    /// `copy_ctrs_pack_to_slice` is read-only; after its output has been accepted by
    /// the transport, call this method to drop the batch. Do not reset `ptr`, `min`,
    /// `max`, or `first_p_in_queue` at call sites.
    pub fn clear(&mut self) {
        self.ptr = 0;
        self.max = 0;
        self.min = 0;
        self.first_p_in_queue = None;
        debug_assert!(self.ptr == 0);
        debug_assert!(self.min == 0);
        debug_assert!(self.max == 0);
        debug_assert!(self.first_p_in_queue.is_none());
    }

    fn len_check<'a>(
        payload: &'a [u8],
        len_ctr_field: usize,
    ) -> Result<(P, u64, usize, std::slice::ChunksExact<'a, u8>), WisErr<String, String>> {
        let ret_len_ctrs = payload
            .len()
            .checked_sub(U64_LEN_IN_BYTES)
            .ok_or_else(|| {
                WisErr::warning(
                    "The packet length is less than the reference counter length \
                     (-U64_LEN_IN_BYTES), which is an invalid packet.",
                )
            })?
            .checked_sub(Self::P_SIZE)
            .ok_or_else(|| {
                WisErr::warning(
                    "The packet length is less than the reference counter length \
                     (-(U64_LEN_IN_BYTES + Self::P_SIZE)), which is an invalid packet.",
                )
            })?;

        if 0 == len_ctr_field {
            return Err(WisErr::critical("its unreal state 0 == len_ctr_field"));
        }

        let my_p: P = P::from_bytes(
            payload
                .get(..Self::P_SIZE)
                .ok_or_else(|| WisErr::warning("invalid p counter slice"))?,
        )
        .ok_or_else(|| WisErr::critical("P::from_bytes2 impossible state"))?;

        let main_ctr_slice = payload
            .get(
                Self::P_SIZE
                    ..Self::P_SIZE
                        .checked_add(U64_LEN_IN_BYTES)
                        .ok_or_else(|| WisErr::critical("invalid P_SIZE +U64_LEN_IN_BYTES"))?,
            )
            .ok_or_else(|| WisErr::warning("invalid main counter slice"))?;

        let payload_rest = payload
            .get(
                Self::P_SIZE.checked_add(U64_LEN_IN_BYTES).ok_or_else(|| {
                    WisErr::critical("invalid P_SIZE +U64_LEN_IN_BYTES in payload_rest")
                })?..,
            )
            .ok_or_else(|| WisErr::warning("invalid ctrs rest slice"))?;

        Ok((
            my_p,
            w1utils::bytes_to_u64(main_ctr_slice)
                .map_err(|e| WisErr::warning(format!("invalid main counter bytes: {e}")))?,
            ret_len_ctrs
                .checked_div(len_ctr_field)
                .ok_or_else(|| WisErr::critical("division by zero or overflow"))?,
            payload_rest.chunks_exact(len_ctr_field),
        ))
    }
    ///receives a slice as input, i.e.
    ///  the output from the copy_ctrs_pack_to_slice or get_ctrs_as_byte_pack_vec
    /// method,  and then returns an array of u64 values that are counters.
    ///Note: To speed up the operation, the pre_created_vec option was added.
    ///If pre_created_vec == Some, the write will be made to this variable,
    ///and the function will return None.
    ///If you pass None to pre_created_vec, the write will be made to a new variable,
    ///which will be returned.
    ///If there are no elements in the queue that are less than the specified value,
    ///the function will return None, and if pre_created_vec == Some, it will perform a
    /// .clear() operation on the value inside.
    /// The returned P is the serialized fback hold time (elapsed since the first
    /// arrival in the batch), not an absolute timestamp.
    pub fn split_byte_ctrs_pack_to_slice(
        payload_bytes: &[u8],
        len_ctr_field: usize,
        mut pre_created_vec: Option<&mut Vec<u64>>,
    ) -> Result<(P, Option<Vec<u64>>), WisErr<String, String>> {
        if let Some(x) = pre_created_vec.as_deref_mut() {
            x.clear(); //Be sure to clean before use!
        }

        let pre_pross = Self::len_check(payload_bytes, len_ctr_field)?;

        let mut local_vec = if pre_created_vec.is_none() {
            let mut vec = Vec::new();
            vec.try_reserve(pre_pross.2).map_err(|e| {
                WisErr::critical(format!(
                    "failed to reserve memory for the fback counter list: {e}"
                ))
            })?;
            Some(vec)
        } else {
            None
        };

        let ret = if let Some(xs) = pre_created_vec {
            debug_assert!(xs.is_empty());
            xs
        } else {
            local_vec.as_mut().ok_or_else(|| {
                WisErr::critical(
                    "this is an unrealistic state, since the vector is defined above in the \
                     adjacent line",
                )
            })?
        };

        for ctr_chank in pre_pross.3 {
            let delta = w1utils::bytes_to_u64(ctr_chank).map_err(|e| {
                WisErr::warning(format!("invalid delta counter bytes in fback packet: {e}"))
            })?;
            let r_ctr = pre_pross.1.checked_add(delta).ok_or_else(|| {
                WisErr::warning(
                    "The reference counter + one of the delta counters caused overflow \
                     operations; most likely, the packet has an error.",
                )
            })?;

            ret.try_reserve(1).map_err(|e| {
                WisErr::critical(format!(
                    "failed to reserve memory for an fback counter: {e}"
                ))
            })?;
            ret.push(r_ctr);
            if r_ctr == pre_pross.1 {
                //if this is the final element, then the payload is complete
                break;
                //return Ok(ret.into_boxed_slice());
            }
        }

        debug_assert_eq!(
            payload_bytes
                .len()
                .saturating_sub(Self::P_SIZE)
                .saturating_sub(U64_LEN_IN_BYTES)
                < len_ctr_field,
            ret.is_empty()
        );

        if ret.is_empty() {
            Ok((P::zero(), None))
        } else {
            Ok((pre_pross.0, local_vec))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn wtcq_sett<'a>(
        tash1: &'a mut bool,
        tash2: &'a mut bool,
        tash3: &'a mut bool,
        tash4: &'a mut bool,
        w1: Option<(&'a mut bool, u64)>,
        w2: Option<(&'a mut bool, u64)>,
        w3: Option<(&'a mut bool, u64)>,
        w4: Option<(&'a mut bool, u64)>,
    ) -> (
        (&'a mut bool, u64),
        (&'a mut bool, u64),
        (&'a mut bool, u64),
        (&'a mut bool, u64),
    ) {
        macro_rules! init_wtcq {
            ($dst:ident, $src:ident, $tash:expr) => {
                let $dst = if let Some(x) = $src {
                    *x.0 = false;
                    x
                } else {
                    ($tash, 0)
                };
                        debug_assert!(
            !*$dst.0,
            "At the beginning of the function, $dst:ident, must always be explicitly set to false."
        );
            };
        }
        init_wtcq!(wtcq1, w1, tash1);
        init_wtcq!(wtcq2, w2, tash2);
        init_wtcq!(wtcq3, w3, tash3);
        init_wtcq!(wtcq4, w4, tash4);

        (wtcq1, wtcq2, wtcq3, wtcq4)
    }

    ///receives a slice as input, i.e.
    ///  the output from the copy_ctrs_pack_to_slice or get_ctrs_as_byte_pack_vec
    /// method,
    ///
    /// Since WSFbackQueue is intended to be used with WSWaitQueue to avoid
    /// unnecessary allocation,  it receives a mutable wait_queue: &mut
    /// WSWaitQueue<T, P>,  and removes from it all counters that are encoded
    /// in pack: &[u8],
    ///
    /// --
    ///
    ///  returns (
    ///
    /// usize value that indicates how many counters were removed from WSWaitQueue,
    ///
    ///  Option<maximum P of the removed element from &mut WSWaitQueue<T, P>>,
    ///
    ///  Option<minimum P of the removed element from &mut WSWaitQueue<T, P>>,
    ///
    ///  serialized fback hold time (elapsed since the first arrival in the batch)
    ///
    /// )
    /// `was_this_counter_in_queue` will be `true` if an item was removed from `wait_queue`
    /// (that is, if `wait_queue` contained an element with this specific counter, and that very element was removed).
    pub fn delete_ctrs_in_byte_pack_from_ws_wait_queue<T>(
        payload_ctrs: &[u8],
        len_ctr_field: usize,
        wait_queue: &mut WSWaitQueue<T, P>,
        was_this_counter_in_queue1: Option<(&mut bool, u64)>,
        was_this_counter_in_queue2: Option<(&mut bool, u64)>,
        was_this_counter_in_queue3: Option<(&mut bool, u64)>,
        was_this_counter_in_queue4: Option<(&mut bool, u64)>,
    ) -> Result<(usize, Option<P>, Option<P>, P), WisErr<String, String>>
    where
        T: Clone + Debug,
        P: PartialEq + PartialOrd + Clone + Debug,
    {
        let (mut trash_b1, mut trash_b2, mut trash_b3, mut trash_b4) = (false, false, false, false);

        let (w1, w2, w3, w4) = Self::wtcq_sett(
            &mut trash_b1,
            &mut trash_b2,
            &mut trash_b3,
            &mut trash_b4,
            was_this_counter_in_queue1,
            was_this_counter_in_queue2,
            was_this_counter_in_queue3,
            was_this_counter_in_queue4,
        );

        let pre_pross = Self::len_check(payload_ctrs, len_ctr_field)?;

        // Validate every delta before removing anything. A malformed fback packet
        // must be a warning that leaves the wait queue untouched, not a partial
        // removal followed by an error.
        for ctr_chank in pre_pross.3.clone() {
            let delta = w1utils::bytes_to_u64(ctr_chank).map_err(|e| {
                WisErr::warning(format!("invalid delta counter bytes in fback packet: {e}"))
            })?;
            pre_pross.1.checked_add(delta).ok_or_else(|| {
                WisErr::warning(
                    "The reference counter + one of the delta counters caused overflow \
                     operations; most likely, the packet has an error.",
                )
            })?;
        }

        let mut how_was_deleted: usize = 0;
        let mut min_del = None;
        let mut max_del = None;

        for ctr_chank in pre_pross.3 {
            let delta = w1utils::bytes_to_u64(ctr_chank).map_err(|e| {
                WisErr::warning(format!("invalid delta counter bytes in fback packet: {e}"))
            })?;
            let ret_el_id = pre_pross.1.checked_add(delta).ok_or_else(|| {
                WisErr::warning(
                    "The reference counter + one of the delta counters caused overflow \
                     operations; most likely, the packet has an error.",
                )
            })?;

            if let Some(ref del_elem) = wait_queue.remove(ret_el_id)? {
                *w1.0 |= ret_el_id == w1.1;
                *w2.0 |= ret_el_id == w2.1;
                *w3.0 |= ret_el_id == w3.1;
                *w4.0 |= ret_el_id == w4.1;

                if let Some(min_xax) = &mut min_del {
                    if *min_xax > del_elem.1 {
                        *min_xax = del_elem.1.clone();
                    }
                } else {
                    min_del = Some(del_elem.1.clone())
                }

                if let Some(max_xax) = &mut max_del {
                    if del_elem.1 > *max_xax {
                        *max_xax = del_elem.1.clone();
                    }
                } else {
                    max_del = Some(del_elem.1.clone())
                }

                how_was_deleted = how_was_deleted
                    .checked_add(1)
                    .ok_or_else(|| WisErr::critical("err 1 + how_was_deleted"))?;
            }

            if pre_pross.1 == ret_el_id {
                //if this is the final element, then the payload is complete
                return Ok((how_was_deleted, min_del, max_del, pre_pross.0));
            }
        }

        Ok((how_was_deleted, min_del, max_del, pre_pross.0))
    }
    /// Returns the minimum/maximum counters and the first arrival timestamp.
    pub fn get_min_max_and_first_p(&self) -> (u64, u64, Option<P>) {
        (self.min, self.max, self.first_p_in_queue.clone())
    }
}
