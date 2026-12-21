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
use crate::t0pology::*;
use crate::t1fields::*;
use crate::t5recv::ParsedPacket;
use crate::w1types::{
    Crcser, Cryptlag, EncWis, EndCryptStuctor, HeadByteStruct, Identified, Ids, Noncer, PackScheme,
    PackType, PackTypeGroup, Thrasher, Ttl, WTypeErr,
};

/// Parses public packet metadata without authenticating the packet.
///
/// `topology` must be the layout selected for this packet. The function returns
/// `(identified, len, ttl, tricky_byte, packet_slice)`:
/// - `identified` contains `metal_id`, sender/receiver ids when the topology has them,
///   and connection id/role when it has `IdConnect`;
/// - `len` is the declared `Len` field value when present, otherwise `pack.len()`;
/// - `ttl` is `Some` only when the topology has a TTL field;
/// - `tricky_byte` is `Some` only when the topology has a `TrickyByte` field;
/// - `packet_slice` is `pack` truncated to `len`.
///
/// If `check_head_crc_if_pack_not_from_tls_like_queue` is `Some`, the topology must
/// contain a `HeadCRC` field and the CRC is checked without replacing the stored value.
/// Pass `None` for topologies without `HeadCRC`; passing `Some` there returns
/// `CompileFieldsErr`. If the topology contains a TTL field, `ttl` must be
/// `Some((&ttl, edit))`; `edit == true` reads and edits TTL once (normal forwarding),
/// while `edit == false` only validates/reads it. Omitting `ttl` for such a topology
/// returns `CompileFieldsErr`. If the topology has no TTL field, the `ttl` argument is
/// ignored.
///
/// This function does NOT authenticate the packet. Its return values and all public
/// header fields are untrusted candidates until `recv_data` decrypts and verifies the
/// packet. In particular, counters and KILL/LAST/FAKE flags must not affect connection
/// state before that check. TTL is the intentional exception: it is outside the AEAD tag
/// and may be edited here as required by the protocol.
///
/// # Errors
///
/// Returns [`WTypeErr`] for a bad head CRC, malformed or out-of-range public fields,
/// missing required TTL/CRC configuration, or a CRC generator failure.
pub fn get_all_pub_info_of_package<'a, Tcrc>(
    metal_id: u64,
    pack: &'a mut [u8],
    topology: &PackTopology,
    check_head_crc_if_pack_not_from_tls_like_queue: Option<&mut Tcrc>,
    ttl: Option<(&Ttl, bool)>,
) -> Result<(Identified, usize, Option<u64>, Option<u8>, &'a mut [u8]), WTypeErr>
where
    Tcrc: Crcser,
{
    // HEAR CRC
    //

    if let Some(chrss) = check_head_crc_if_pack_not_from_tls_like_queue {
        let lbo = |da1ta: &[u8], out: &mut [u8]| -> Result<(), String> {
            chrss.gen_crc(da1ta, out)?;

            Ok(())
        };

        if !set_get_head_crc(false, pack, topology, lbo)? {
            return Err(WTypeErr::PackageDamaged(
                "head crc is incorrect".to_string(),
            ));
        }
    }

    // LEN
    //
    let len_of_pack = if topology.len_slice().is_some() {
        get_len(pack, topology)?
    } else {
        pack.len()
    };

    //IDS
    //
    let mut ids_mys = Identified {
        my_metall_id: metal_id,
        my_s_r_id: None,
        id_conn: None,
    };

    if topology.id_of_sender_slice().is_some() {
        let (send, recv) = get_id_sender_and_recv(pack, topology)?;
        ids_mys.my_s_r_id = Some(Ids {
            id_sender: send,
            id_receiver: recv,
        })
    }
    //ID CON
    //
    if topology.idconn_slice().is_some() {
        let (id_conn, role) = get_id_conn(pack, topology)?;
        ids_mys.id_conn = Some((id_conn, role));
    }
    //
    //TTL
    let my_ttl = if topology.ttl_slice().is_some() {
        //if ttl == some / else = err
        if let Some(ttl_main) = ttl {
            //ttl_main.1 = true get and edit ttl / ttl_main.1 = false only get ttl
            if ttl_main.1 {
                Some(set_ttl(
                    pack, topology, ttl_main.0, false, // ttl is no start
                )?)
            } else {
                Some(get_ttl(pack, topology, ttl_main.0)?)
            }
        } else {
            return Err(WTypeErr::CompileFieldsErr(
                "topology.ttl_slice().is_some() but ttl.is_none()".to_string(),
            ));
        }
    } else {
        None
    };

    let my_tricky = if topology.tricky_byte().is_some() {
        //TrickyByte
        Some(get_tricky_byte(pack, topology)?)
    } else {
        None
    };

    Ok((
        ids_mys,
        len_of_pack,
        my_ttl,
        my_tricky,
        pack.get_mut(..len_of_pack).ok_or(WTypeErr::PackageDamaged(
            "impossible state since here len_of_pack should indicate the length of the packet and \
             should be checked before being used"
                .to_string(),
        ))?,
    ))
}

/// Parses one complete packet by selecting its topology from `scheme`.
///
/// For `PackScheme::OnePack` the single topology is used. For
/// `PackScheme::GroupPack` the tricky byte is read at the group's configured position
/// (or `0` when the group has no tricky position), and the matching topology is selected
/// with [`PackTypeGroup::Any`]. The result is an unauthenticated [`ParsedPacket`]; the
/// caller must route it by its parsed ids and pass it to
/// [`crate::WsConnection::recv_data`] on the matching connection.
///
/// CRC and TTL arguments follow [`get_all_pub_info_of_package`]:
/// - pass `Some(crc)` only when the selected topology has `HeadCRC`; for a mixed group
///   where only some variants have `HeadCRC`, use the low-level function with an
///   explicitly selected topology when CRC verification is required;
/// - pass `Some((&ttl, edit))` when the selected topology has TTL, and `None` otherwise.
///
/// # Errors
///
/// Returns [`WTypeErr`] when the packet is too short for the tricky-byte field, the
/// tricky byte selects no topology, or public parsing, CRC, or TTL handling fails.
pub fn parse_packet_with_scheme<'pack, 'scheme, Tcrc>(
    metal_id: u64,
    pack: &'pack mut [u8],
    scheme: &'scheme PackScheme,
    check_head_crc_if_pack_not_from_tls_like_queue: Option<&mut Tcrc>,
    ttl: Option<(&Ttl, bool)>,
    current_time: f32,
) -> Result<ParsedPacket<'pack, 'scheme>, WTypeErr>
where
    Tcrc: Crcser,
{
    let topology = select_topology_for_packet(scheme, pack)?;
    let parsed = get_all_pub_info_of_package(
        metal_id,
        pack,
        topology,
        check_head_crc_if_pack_not_from_tls_like_queue,
        ttl,
    )?;
    Ok(ParsedPacket::from_public_parse(
        parsed,
        topology,
        current_time,
    ))
}

fn select_topology_for_packet<'a>(
    scheme: &'a PackScheme,
    pack: &[u8],
) -> Result<&'a PackTopology, WTypeErr> {
    let tricky = match scheme {
        PackScheme::OnePack(_) => 0,
        PackScheme::GroupPack(group) => match group.tricky_position() {
            Some(position) => *pack.get(position).ok_or_else(|| {
                WTypeErr::PackageDamaged("packet is shorter than the tricky-byte field".to_string())
            })?,
            None => 0,
        },
    };
    scheme.get_topol(tricky, PackTypeGroup::Any).ok_or_else(|| {
        WTypeErr::PackageDamaged(format!("tricky byte {tricky} selects no topology"))
    })
}

/// Mutable algorithm state used while serializing one outbound packet.
///
/// The structure groups optional nonce, user-field, CRC, and encryption state so
/// [`init_all_pack_to_send`] can update generators and buffers without a long argument
/// list. Fields are `None` when the selected topology or connection parameters do not
/// need them.
#[derive(Debug, Clone)]
pub struct MutCockSuck<
    Tnoncer: Noncer,
    Tcrc: Crcser,
    Trshr: Thrasher<FuserLogicBuf>,
    FuserLogicBuf,
    Endcpt: EndCryptStuctor,
> {
    /// Nonce generator, when the topology has a nonce field.
    pub nonce_gener: Option<Tnoncer>,
    /// User-field/trash generator, when the topology has a user field.
    pub user_field_gener: Option<Trshr>,
    /// Header CRC generator, when the topology has a head CRC field.
    pub crc_gener: Option<Tcrc>,
    /// Caller-provided buffer for user-field generator output.
    pub user_buf: Option<FuserLogicBuf>,
    /// Encryption/session key used to protect the payload.
    pub end_key: Option<Endcpt>,
}

/// Serializes one outbound packet into `pack` using `topology`.
///
/// Writes the header fields, applies optional TTL handling, fills user/trash fields,
/// sets the tricky byte, encrypts the payload, and optionally writes the header CRC.
/// The caller must size `pack` and fill the payload region before calling; this function
/// does not copy file data. It also updates the supplied generator state in `fuck_mut`.
///
/// This is a low-level building block. Normal applications should use the
/// `WsConnection::send_*` methods, which also maintain counters, queues, and close state.
#[allow(clippy::too_many_arguments)]
pub fn init_all_pack_to_send<
    Tenc: EncWis<Endcpt>,
    Tnoncer: Noncer,
    Tcrc: Crcser,
    Trshr: Thrasher<FuserLogicBuf>,
    FuserLogicBuf,
    Endcpt: EndCryptStuctor + Clone,
>(
    pack: &mut [u8],
    topology: &PackTopology,
    head_byte: HeadByteStruct,
    ctr: &u64,
    pack_type: PackType,
    all_id: &Identified,
    tricky_byte: Option<u8>,
    ttl: Option<(Ttl, bool)>,
    mtu: &usize,
    encrypt: &Tenc,
    fuck_mut: &mut MutCockSuck<Tnoncer, Tcrc, Trshr, FuserLogicBuf, Endcpt>,
) -> Result<(), WTypeErr>
where
{
    set_headbyte(pack, topology, head_byte)?;

    //
    //idi:
    {
        if topology.idconn_slice().is_some() {
            let (id_conn, role) = all_id.id_conn.as_ref().ok_or(WTypeErr::CompileFieldsErr(
                "Identified::id connect is none".to_string(),
            ))?;

            set_id_conn(pack, topology, id_conn, role)?;
        }

        if topology.id_of_sender_slice().is_some() {
            let id_s_r = all_id.my_s_r_id.as_ref().ok_or(WTypeErr::CompileFieldsErr(
                "Identified::Ids is none".to_string(),
            ))?;
            set_id_sender_and_recv(pack, topology, &id_s_r.id_sender, &id_s_r.id_receiver)?;
        }
    }
    // len set
    if topology.len_slice().is_some() {
        set_len(pack, topology, mtu)?;
    }

    // counter set
    if topology.counter_slice().is_some() {
        set_counter(pack, topology, ctr, pack_type)?;
    }

    //ttl
    //if ttl == some / else = err\
    if topology.ttl_slice().is_some() {
        let ttl_main = ttl.ok_or(WTypeErr::CompileFieldsErr(
            "topology.ttl_slice().is_some() but ttl.is_none()".to_string(),
        ))?;

        set_ttl(
            pack,
            topology,
            &ttl_main.0,
            true, //is ttl start
        )?;
    }

    // user fields
    if topology.trash_content_slice().is_some() {
        let trasher = fuck_mut
            .user_field_gener
            .as_mut()
            .ok_or(WTypeErr::CompileFieldsErr(
                "trash_gener is none but topology.trash_content_slice().is_some()".to_string(),
            ))?;

        // Ensure the original buffer is mutable so we can perform zero-cost reborrows sequentially
        let user_logic_buffer = &mut fuck_mut.user_buf;
        // Mark the closure as mutable (FnMut) since it mutates its captured environment on each call
        let mut lbo = |fieldt_to_fill: &mut [u8],
                       ctr_pack: &u64,
                       len_of_pack: &usize,
                       ctr_field_in_pack: &usize,
                       topolog_y: &PackTopology|
         -> Result<(), String> {
            trasher.set_user_field(
                fieldt_to_fill,
                ctr_pack,
                len_of_pack,
                ctr_field_in_pack,
                topolog_y,
                // Reborrow the mutable reference for the inner function call
                user_logic_buffer.as_mut(),
            )
        };

        // Pass the closure as a mutable reference if required by the FnMut trait bound
        set_user_field(pack, topology, ctr, &pack.len(), &mut lbo)?;
    }

    //set_tricky_byte
    if topology.tricky_byte().is_some() {
        set_tricky_byte(
            pack,
            topology,
            tricky_byte.ok_or(WTypeErr::CompileFieldsErr(
                "topology.tricky_byte().is_some() but tricky_byte is none".to_string(),
            ))?, // Reborrow the original buffer here, as it was never consumed or moved by the previous block
        )?
    }

    //crypt
    crypt(
        pack,
        topology,
        Cryptlag::Encrypt,
        encrypt,
        Some(ctr),
        fuck_mut.nonce_gener.as_mut(),
    )?;

    if topology.head_crc_slice().is_some() {
        let crcer = fuck_mut
            .crc_gener
            .as_mut()
            .ok_or(WTypeErr::CompileFieldsErr(
                "topology.head_crc_slice().is_some()  but crc is none".to_string(),
            ))?;

        let lbo = |head: &[u8], crc_slice: &mut [u8]| -> Result<(), String> {
            crcer.gen_crc(head, crc_slice)
        };

        set_get_head_crc(true, pack, topology, lbo)?;
    }

    Ok(())
}
