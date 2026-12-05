//! Regression tests for asymmetric handshake key swaps.
//!
//! These tests model the case where the two endpoints install the new symmetric
//! key at different times. Fback is always encrypted with the sender's current
//! active key, while data uses the old-key counter boundary. The tests therefore
//! drive both recoveries:
//!
//! - old-key fback sent after the peer swapped is rejected, and the data
//!   retransmission causes a fresh fback under the new key;
//! - new-key fback sent before the peer swapped is deferred (if enabled) or
//!   dropped, and the data retransmission causes a fresh fback after the peer
//!   swaps.
//!
//! The matrices deliberately loop over independently meaningful events:
//! whether the intermediate queue exists, whether the original last packet was
//! lost, and whether either direction's fback was lost.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use super::t5recv_helpers::*;
use crate::t5coon_d3_rand::FakeMode;

const OLD_DATA_COUNTERS: [u64; 3] = [0, 2, 6];
const PEER_DATA_COUNTER: u64 = 4;

fn set_intermediate_queue(conn: &mut KeyedConn, enabled: bool) {
    conn.intermediate_questionable_packages_queue = if enabled {
        Some(IntermediatePackets::new(16).unwrap())
    } else {
        None
    };
}

fn install_keyed_key(
    conn: &mut KeyedConn,
    key: &[u8],
    outgoing_old_until: Option<u64>,
    incoming_old_until: Option<u64>,
) {
    let enc = <KeyedDumpEnc as EncWis<DumpEndCrypt>>::new(key, None).unwrap();
    conn.encrypt
        .install_new(enc, outgoing_old_until, incoming_old_until)
        .unwrap();
}

fn push_wait_packets(conn: &mut KeyedConn, counters: &[u64]) {
    for counter in counters {
        conn.wait_queue
            .push(
                *counter,
                0.0,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(Vec::<u8>::new().into_boxed_slice()),
                    is_fake: true,
                },
            )
            .unwrap();
    }
}

fn build_fake_data(counter: u64, key: &[u8]) -> Vec<u8> {
    build_keyed_packet(counter, PackType::Data, true, false, false, false, key, &[])
}

fn deliver_bytes(conn: &mut KeyedConn, mut bytes: Vec<u8>) -> Result<(), WTypeErr> {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .map(|_| ())
}

fn deliver_data(conn: &mut KeyedConn, counter: u64, key: &[u8]) -> Result<(), WTypeErr> {
    deliver_bytes(conn, build_fake_data(counter, key))
}

fn send_fback_from(conn: &mut KeyedConn, now: f32) -> Option<(u64, Vec<u8>)> {
    let counter = conn.my_ctr_fback();
    let mut bytes = None;
    let result = conn
        .send_fback(
            FakeMode::Real,
            |packet| {
                bytes = Some(packet.to_vec());
                Ok(())
            },
            now,
        )
        .unwrap();
    if result.is_nothing() {
        None
    } else {
        Some((counter, bytes.unwrap()))
    }
}

fn resend_due(conn: &mut KeyedConn, now: f32) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    conn.send_resending(
        |packet| {
            packets.push(packet.to_vec());
            Ok(())
        },
        now,
    )
    .unwrap();
    packets
}

fn packet_decrypts_with(counter: u64, bytes: &[u8], key: &[u8]) -> bool {
    let topology = one_topology();
    let mut copy = bytes.to_vec();
    let enc = <KeyedDumpEnc as EncWis<DumpEndCrypt>>::new(key, None).unwrap();
    t1fields::crypt::<KeyedDumpEnc, DumpNonser, DumpEndCrypt>(
        &mut copy,
        &topology,
        Cryptlag::Decrypt,
        &enc,
        Some(&counter),
        None,
    )
    .is_ok()
}

fn assert_packet_key(counter: u64, bytes: &[u8], expected_key: &[u8], wrong_key: &[u8]) {
    assert!(
        packet_decrypts_with(counter, bytes, expected_key),
        "packet counter {counter} must decrypt with the expected key"
    );
    assert!(
        !packet_decrypts_with(counter, bytes, wrong_key),
        "packet counter {counter} must not decrypt with the other key"
    );
}

fn packet_counter(conn: &KeyedConn, bytes: &[u8]) -> u64 {
    let topology = one_topology();
    let (counter, _) = t1fields::get_counter(
        bytes,
        &topology,
        conn.ctrs.frend_fback,
        conn.ctrs.frend_data,
    )
    .unwrap();
    counter
}

fn deliver_resends(
    sender: &mut KeyedConn,
    receiver: &mut KeyedConn,
    now: f32,
    expected_key: &[u8],
    wrong_key: &[u8],
) -> usize {
    let packets = resend_due(sender, now);
    let count = packets.len();
    for packet in packets {
        let counter = packet_counter(sender, &packet);
        assert_packet_key(counter, &packet, expected_key, wrong_key);
        let _ = deliver_bytes(receiver, packet);
    }
    count
}

fn send_new_fback(
    sender: &mut KeyedConn,
    receiver: &mut KeyedConn,
    now: f32,
    drop_next_new_fback: &mut bool,
) -> bool {
    let Some((counter, bytes)) = send_fback_from(sender, now) else {
        return false;
    };
    assert_packet_key(counter, &bytes, &NEW_KEY, &OLD_KEY);
    if *drop_next_new_fback {
        *drop_next_new_fback = false;
        return false;
    }
    deliver_bytes(receiver, bytes).unwrap();
    true
}

fn run_a_first_case(
    defer: bool,
    drop_old_fback: bool,
    drop_new_fback: bool,
    lose_original_p3: bool,
) {
    let context = format!(
        "A first: defer={defer} drop_old_fback={drop_old_fback} \
         drop_new_fback={drop_new_fback} lose_original_p3={lose_original_p3}"
    );

    let mut a = keyed_connection(MyRole::Initiator, 1001);
    let mut b = keyed_connection(MyRole::Passive, 1002);
    set_intermediate_queue(&mut a, defer);
    set_intermediate_queue(&mut b, defer);

    // A's old-key data is unconfirmed, B's old-key data is unconfirmed too.
    push_wait_packets(&mut a, &OLD_DATA_COUNTERS);
    push_wait_packets(&mut b, &[PEER_DATA_COUNTER]);

    deliver_data(&mut b, 0, &OLD_KEY).unwrap();
    deliver_data(&mut b, 2, &OLD_KEY).unwrap();
    deliver_data(&mut a, PEER_DATA_COUNTER, &OLD_KEY).unwrap();

    // A swaps first. It can still receive B's old data at or below counter 4.
    install_keyed_key(&mut a, &NEW_KEY, Some(6), Some(PEER_DATA_COUNTER));
    a.replay_intermediate_packets();

    let mut drop_next_new_fback = drop_new_fback;

    // A acknowledges B's P2 with the new key, but B still has only the old key.
    if let Some((counter, bytes)) = send_fback_from(&mut a, NOW) {
        assert_packet_key(counter, &bytes, &NEW_KEY, &OLD_KEY);
        if drop_next_new_fback {
            drop_next_new_fback = false;
        } else {
            let error = deliver_bytes(&mut b, bytes).unwrap_err();
            assert_eq!(error, auth_error(), "{context}");
            assert_eq!(
                b.wait_queue.elems_in_me(),
                1,
                "{context}: rejected fback must not clear B's wait queue"
            );
            assert_eq!(
                b.intermediate_questionable_packages_queue
                    .as_ref()
                    .map(IntermediatePackets::len),
                if defer { Some(1) } else { None },
                "{context}: deferred new-key fback state"
            );
        }
    }

    // B's old-key fback reaches A after A swapped. A must reject it without
    // changing the wait queue and without deferring it (handshake already ended).
    if let Some((counter, bytes)) = send_fback_from(&mut b, NOW) {
        assert_packet_key(counter, &bytes, &OLD_KEY, &NEW_KEY);
        let wait_before = a.wait_queue.elems_in_me();
        let frend_fback_before = a.ctrs.frend_fback;
        let deferred_before = a
            .intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len);
        if !drop_old_fback {
            let error = deliver_bytes(&mut a, bytes).unwrap_err();
            assert_eq!(error, auth_error(), "{context}");
        }
        assert_eq!(a.wait_queue.elems_in_me(), wait_before, "{context}");
        assert_eq!(a.ctrs.frend_fback, frend_fback_before, "{context}");
        assert_eq!(
            a.intermediate_questionable_packages_queue
                .as_ref()
                .map(IntermediatePackets::len),
            deferred_before,
            "{context}: old-key fback must never be deferred"
        );
    }

    // The original P3 is either delivered before B swaps or is recovered only
    // through A's old-key retransmission.
    if lose_original_p3 {
        let resent = deliver_resends(&mut a, &mut b, NOW + 1000.0, &OLD_KEY, &NEW_KEY);
        assert!(resent > 0, "{context}: expected A to retransmit old data");
    } else {
        deliver_data(&mut b, 6, &OLD_KEY).unwrap();
    }

    // B can now swap. Its incoming boundary includes P3, so later old-key
    // duplicates (counters 0 and 2) remain acceptable.
    install_keyed_key(&mut b, &NEW_KEY, Some(PEER_DATA_COUNTER), Some(6));
    b.replay_intermediate_packets();

    // If the new-key fback was deferred, replay must have cleared B's wait queue.
    if defer && !drop_new_fback {
        assert!(
            b.wait_queue.is_empty(),
            "{context}: deferred new-key fback must clear B's P2"
        );
    }

    // B's pending fback batch is serialized after the swap and must use the new key.
    send_new_fback(&mut b, &mut a, NOW + 1005.0, &mut drop_next_new_fback);

    // Recovery rounds: old data may be retransmitted after either side swapped.
    for round in 0..2 {
        let now = NOW + 2000.0 + round as f32 * 1000.0;

        deliver_resends(&mut a, &mut b, now, &OLD_KEY, &NEW_KEY);
        send_new_fback(&mut b, &mut a, now + 1.0, &mut drop_next_new_fback);

        deliver_resends(&mut b, &mut a, now, &OLD_KEY, &NEW_KEY);
        send_new_fback(&mut a, &mut b, now + 1.0, &mut drop_next_new_fback);

        if a.wait_queue.is_empty() && b.wait_queue.is_empty() {
            break;
        }
    }

    assert!(
        a.wait_queue.is_empty(),
        "{context}: A wait queue not drained"
    );
    assert!(
        b.wait_queue.is_empty(),
        "{context}: B wait queue not drained"
    );
    assert!(!a.was_killed, "{context}");
    assert!(!b.was_killed, "{context}");
    assert_eq!(
        b.ctrs.frend_data, 6,
        "{context}: duplicate old data must not advance frend_data"
    );
    assert_eq!(
        a.ctrs.frend_data, PEER_DATA_COUNTER,
        "{context}: old duplicate data must still be accepted by A"
    );
}

fn run_b_first_case(defer: bool, drop_new_fback: bool, old_fback_before_a_swap: bool) {
    let context = format!(
        "B first: defer={defer} drop_new_fback={drop_new_fback} \
         old_fback_before_a_swap={old_fback_before_a_swap}"
    );

    let mut a = keyed_connection(MyRole::Initiator, 1001);
    let mut b = keyed_connection(MyRole::Passive, 1002);
    set_intermediate_queue(&mut a, defer);
    set_intermediate_queue(&mut b, defer);

    push_wait_packets(&mut a, &OLD_DATA_COUNTERS);
    push_wait_packets(&mut b, &[PEER_DATA_COUNTER]);

    for counter in OLD_DATA_COUNTERS {
        deliver_data(&mut b, counter, &OLD_KEY).unwrap();
    }
    deliver_data(&mut a, PEER_DATA_COUNTER, &OLD_KEY).unwrap();

    // B swaps first.
    install_keyed_key(&mut b, &NEW_KEY, Some(PEER_DATA_COUNTER), Some(6));
    b.replay_intermediate_packets();

    let mut drop_next_new_fback = drop_new_fback;

    // B acknowledges A's data with the new key. A still has only the old key,
    // so this packet must be deferred or dropped, never accepted as data.
    if let Some((counter, bytes)) = send_fback_from(&mut b, NOW) {
        assert_packet_key(counter, &bytes, &NEW_KEY, &OLD_KEY);
        if drop_next_new_fback {
            drop_next_new_fback = false;
        } else {
            let error = deliver_bytes(&mut a, bytes).unwrap_err();
            assert_eq!(error, auth_error(), "{context}");
            assert_eq!(
                a.wait_queue.elems_in_me(),
                OLD_DATA_COUNTERS.len(),
                "{context}: rejected fback must not clear A's data"
            );
            assert_eq!(
                a.intermediate_questionable_packages_queue
                    .as_ref()
                    .map(IntermediatePackets::len),
                if defer { Some(1) } else { None },
                "{context}: deferred new-key fback state"
            );
        }
    }

    // Optional mirror case: A accepts B's old-key duplicate and sends an
    // old-key fback before A swaps. B is already on the new key and must reject it.
    if old_fback_before_a_swap {
        deliver_resends(&mut b, &mut a, NOW + 1000.0, &OLD_KEY, &NEW_KEY);
        if let Some((counter, bytes)) = send_fback_from(&mut a, NOW + 1001.0) {
            assert_packet_key(counter, &bytes, &OLD_KEY, &NEW_KEY);
            let wait_before = b.wait_queue.elems_in_me();
            let frend_fback_before = b.ctrs.frend_fback;
            let error = deliver_bytes(&mut b, bytes).unwrap_err();
            assert_eq!(error, auth_error(), "{context}");
            assert_eq!(b.wait_queue.elems_in_me(), wait_before, "{context}");
            assert_eq!(b.ctrs.frend_fback, frend_fback_before, "{context}");
        }
    }

    // A now swaps. The deferred B fback must be replayed with the new key.
    install_keyed_key(&mut a, &NEW_KEY, Some(6), Some(PEER_DATA_COUNTER));
    a.replay_intermediate_packets();

    if defer && !drop_new_fback {
        assert!(
            a.wait_queue.is_empty(),
            "{context}: deferred B new-key fback must clear A's data"
        );
    }

    // A's fback for B's P2 is now under the new key and B can accept it.
    send_new_fback(&mut a, &mut b, NOW + 1005.0, &mut drop_next_new_fback);

    for round in 0..2 {
        let now = NOW + 2000.0 + round as f32 * 1000.0;

        deliver_resends(&mut a, &mut b, now, &OLD_KEY, &NEW_KEY);
        send_new_fback(&mut b, &mut a, now + 1.0, &mut drop_next_new_fback);

        deliver_resends(&mut b, &mut a, now, &OLD_KEY, &NEW_KEY);
        send_new_fback(&mut a, &mut b, now + 1.0, &mut drop_next_new_fback);

        if a.wait_queue.is_empty() && b.wait_queue.is_empty() {
            break;
        }
    }

    assert!(
        a.wait_queue.is_empty(),
        "{context}: A wait queue not drained"
    );
    assert!(
        b.wait_queue.is_empty(),
        "{context}: B wait queue not drained"
    );
    assert!(!a.was_killed, "{context}");
    assert!(!b.was_killed, "{context}");
    assert_eq!(
        a.ctrs.frend_data, PEER_DATA_COUNTER,
        "{context}: duplicate old data must not advance frend_data"
    );
    assert_eq!(
        b.ctrs.frend_data, 6,
        "{context}: B already received all old-key data"
    );
}

#[test]
fn asymmetric_swap_a_first_recovers_from_old_and_new_fback_loss() {
    for defer in [false, true] {
        for drop_old_fback in [false, true] {
            for drop_new_fback in [false, true] {
                for lose_original_p3 in [false, true] {
                    run_a_first_case(defer, drop_old_fback, drop_new_fback, lose_original_p3);
                }
            }
        }
    }
}

#[test]
fn asymmetric_swap_b_first_recovers_from_new_fback_loss() {
    for defer in [false, true] {
        for drop_new_fback in [false, true] {
            for old_fback_before_a_swap in [false, true] {
                run_b_first_case(defer, drop_new_fback, old_fback_before_a_swap);
            }
        }
    }
}
