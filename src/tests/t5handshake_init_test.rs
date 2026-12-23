//! Tests for construction-time handshake files and the shared handshake advance.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use std::borrow::Cow;
use std::marker::PhantomData;

use crate::t1dumb_srct::{
    DumpCrcser, DumpEnc, DumpEndCrypt, DumpHandMaker, DumpNonser, DumpRandomer, DumpThrasher,
    DumpTricker,
};
use crate::t3files_m::WSFileSplitter;
use crate::t5conn_new::WsConnection;
use crate::t5recv::{PacketBytes, ParsedPacket};
use crate::t5validation::validated_for_tests;
use crate::tests::harness_test::{clear_send_file, test_connection, test_param, test_seeds};
use crate::w1types::{
    AtomHandFile, EndCryptStuctor, HandMaker, Identified, IntermediatePackets, MyRole, PackScheme,
    Rcc, WTypeErr, WisErr,
};

const SCRIPT_PAYLOAD: [u8; 2] = [0x33, 0x44];

type ScriptConn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    DumpEnc,
    DumpRandomer,
    DumpCrcser,
    ScriptedHandMaker<DumpEndCrypt>,
    DumpTricker<String>,
    String,
    DumpEndCrypt,
>;

type BadInitConn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    DumpEnc,
    DumpRandomer,
    DumpCrcser,
    BadFirstHandMaker<DumpEndCrypt>,
    DumpTricker<String>,
    String,
    DumpEndCrypt,
>;

#[derive(Clone, Debug)]
struct ScriptedHandMaker<T: Clone + EndCryptStuctor + std::fmt::Debug> {
    steps: Vec<AtomHandFile<T>>,
    ptr: usize,
    role: MyRole,
    next_calls: usize,
    send_calls: usize,
    send_payload: Vec<u8>,
}

impl<T> HandMaker<T> for ScriptedHandMaker<T>
where
    T: EndCryptStuctor + Clone + std::fmt::Debug,
{
    fn new(my_role: MyRole, _seed: &[u8]) -> Result<Self, String> {
        let steps = if my_role.is_initiator() {
            vec![AtomHandFile::InitiatorFileSize(2)]
        } else {
            Vec::new()
        };
        Ok(Self {
            steps,
            ptr: 0,
            role: my_role,
            next_calls: 0,
            send_calls: 0,
            send_payload: SCRIPT_PAYLOAD.to_vec(),
        })
    }

    fn next(&mut self) -> Option<AtomHandFile<T>> {
        self.next_calls += 1;
        self.steps.get(self.ptr).cloned()
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        let step = self
            .steps
            .get(self.ptr)
            .ok_or("scripted handshake: no current step")?;
        let local = match step {
            AtomHandFile::InitiatorFileSize(_) => self.role.is_initiator(),
            AtomHandFile::PassiveFileSize(_) => self.role.is_passive(),
            AtomHandFile::EndOfHandMake(_) => false,
        };
        if !local {
            return Err("scripted handshake: wrong role send".to_string());
        }

        self.send_calls += 1;
        self.ptr = self
            .ptr
            .checked_add(1)
            .ok_or("scripted handshake: pointer overflow")?;
        Ok(Rcc::new(self.send_payload.clone().into_boxed_slice()))
    }

    fn recv(&mut self, _file: &[u8]) -> Result<(), String> {
        let step = self
            .steps
            .get(self.ptr)
            .ok_or("scripted handshake: no current step")?;
        let peer = match step {
            AtomHandFile::InitiatorFileSize(_) => self.role.is_passive(),
            AtomHandFile::PassiveFileSize(_) => self.role.is_initiator(),
            AtomHandFile::EndOfHandMake(_) => false,
        };
        if !peer {
            return Err("scripted handshake: wrong role recv".to_string());
        }
        self.ptr = self
            .ptr
            .checked_add(1)
            .ok_or("scripted handshake: pointer overflow")?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct BadFirstHandMaker<T: Clone> {
    _marker: PhantomData<T>,
}

impl<T> HandMaker<T> for BadFirstHandMaker<T>
where
    T: EndCryptStuctor + Clone + std::fmt::Debug,
{
    fn new(_my_role: MyRole, _seed: &[u8]) -> Result<Self, String> {
        Ok(Self {
            _marker: PhantomData,
        })
    }

    fn next(&mut self) -> Option<AtomHandFile<T>> {
        Some(AtomHandFile::PassiveFileSize(1))
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        Err("bad-first handmaker must not send".to_string())
    }

    fn recv(&mut self, _file: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum StepKind {
    InitiatorSize,
    PassiveSize,
    End,
    None,
}

#[derive(Clone, Copy, Debug)]
enum FileState {
    Empty,
    HandshakeFilePending,
    UserFilePending,
}

#[derive(Clone, Copy, Debug)]
enum IntermediateState {
    Absent,
    Empty,
    WithPackets,
}

struct Fixture {
    conn: ScriptConn,
    before_splitter: WSFileSplitter,
    before_intermediate: Option<IntermediatePackets<ParsedPacket<'static, 'static>>>,
    before_outgoing_boundary: Option<u64>,
    before_incoming_boundary: Option<u64>,
    queued_splitter: WSFileSplitter,
}

fn splitter_with_payload(max_len: Option<usize>, payload: &[u8]) -> WSFileSplitter {
    let mut splitter = WSFileSplitter::new(max_len).unwrap();
    splitter
        .write_new_rc_file(Rcc::new(payload.to_vec().into_boxed_slice()))
        .unwrap();
    splitter
}

fn end_key() -> DumpEndCrypt {
    let mut key = DumpEndCrypt::new();
    key.set_symmetric_key_byte_vec(&[0xAB; 8]).unwrap();
    key
}

fn step_for(kind: StepKind) -> AtomHandFile<DumpEndCrypt> {
    match kind {
        StepKind::InitiatorSize => AtomHandFile::InitiatorFileSize(2),
        StepKind::PassiveSize => AtomHandFile::PassiveFileSize(3),
        StepKind::End => AtomHandFile::EndOfHandMake(end_key()),
        StepKind::None => panic!("None has no handshake step value"),
    }
}

fn deferred_for(bytes: &[u8]) -> ParsedPacket<'static, 'static> {
    let topology = match test_param().sheme() {
        PackScheme::OnePack(topology) => topology.clone(),
        PackScheme::GroupPack(_) => panic!("test parameters use one topology"),
    };
    ParsedPacket {
        pack: PacketBytes::PackBox(bytes.to_vec().into_boxed_slice()),
        topology: Cow::Owned(topology),
        identified: Identified {
            my_metall_id: 4001,
            my_s_r_id: None,
            id_conn: Some((999, MyRole::Initiator)),
        },
        len: bytes.len(),
        ttl: Some(19),
        tricky_byte: None,
        current_time: 0.0,
    }
}

fn intermediate_for(
    state: IntermediateState,
) -> Option<IntermediatePackets<ParsedPacket<'static, 'static>>> {
    match state {
        IntermediateState::Absent => None,
        IntermediateState::Empty => Some(IntermediatePackets::new(4).unwrap()),
        IntermediateState::WithPackets => {
            let mut queue = IntermediatePackets::new(4).unwrap();
            queue.push(deferred_for(b"a")).unwrap();
            queue.push(deferred_for(b"bc")).unwrap();
            Some(queue)
        },
    }
}

fn scripted_connection(role: MyRole, metal_id: u64) -> ScriptConn {
    let param = test_param();
    let seeds = test_seeds();
    let identified = Identified {
        my_metall_id: metal_id,
        my_s_r_id: None,
        id_conn: Some((999, role)),
    };
    let validated = validated_for_tests(&param, &[1, 1, 1, 1], &seeds);
    <ScriptConn>::new(&validated, role, &identified).expect("scripted connection must build")
}

fn clear_script_send_file(conn: &mut ScriptConn) {
    conn.file_splitter =
        WSFileSplitter::new(conn.connect_param().max_len_file()).expect("splitter must build");
}

fn seed_file(conn: &mut ScriptConn, state: FileState) {
    let payload: &[u8] = match state {
        FileState::Empty => return,
        FileState::HandshakeFilePending => b"HS",
        FileState::UserFilePending => b"USER",
    };
    conn.file_splitter
        .write_new_rc_file(Rcc::new(payload.to_vec().into_boxed_slice()))
        .unwrap();
}

fn prepare_fixture(
    role: MyRole,
    step: StepKind,
    file_state: FileState,
    intermediate: IntermediateState,
) -> Fixture {
    let mut conn = scripted_connection(role, 4001);
    clear_script_send_file(&mut conn);

    conn.handshake.steps = match step {
        StepKind::None => Vec::new(),
        other => vec![step_for(other)],
    };
    conn.handshake.ptr = 0;
    conn.handshake.next_calls = 0;
    conn.handshake.send_calls = 0;
    conn.handshake.send_payload = SCRIPT_PAYLOAD.to_vec();

    seed_file(&mut conn, file_state);
    conn.intermediate_questionable_packages_queue = intermediate_for(intermediate);

    let before_splitter = conn.file_splitter.clone();
    let before_intermediate = conn.intermediate_questionable_packages_queue.clone();
    let before_outgoing_boundary = conn.encrypt.outgoing_boundary();
    let before_incoming_boundary = conn.encrypt.incoming_boundary();
    let queued_splitter =
        splitter_with_payload(conn.connect_param().max_len_file(), &SCRIPT_PAYLOAD);

    Fixture {
        conn,
        before_splitter,
        before_intermediate,
        before_outgoing_boundary,
        before_incoming_boundary,
        queued_splitter,
    }
}

fn expected_advance(role: MyRole, step: StepKind, file_state: FileState) -> Result<bool, WTypeErr> {
    if !matches!(file_state, FileState::Empty) {
        return Ok(false);
    }

    Ok(match step {
        StepKind::None => false,
        StepKind::End => true,
        StepKind::InitiatorSize => role.is_initiator(),
        StepKind::PassiveSize => role.is_passive(),
    })
}

fn is_local_size_step(role: MyRole, step: StepKind) -> bool {
    matches!(
        (role, step),
        (MyRole::Initiator, StepKind::InitiatorSize) | (MyRole::Passive, StepKind::PassiveSize)
    )
}

fn check_matrix_case(
    role: MyRole,
    step: StepKind,
    file_state: FileState,
    intermediate: IntermediateState,
) {
    let mut fixture = prepare_fixture(role, step, file_state, intermediate);
    let result = fixture.conn.advance_handshake_after_empty_file();
    let context = format!(
        "role={role:?} step={step:?} file_state={file_state:?} intermediate={intermediate:?}"
    );

    let expected = expected_advance(role, step, file_state);
    assert_eq!(result, expected, "{context}");

    let inspected = matches!(file_state, FileState::Empty);
    let local_send = inspected && is_local_size_step(role, step);
    let key_installed = inspected && matches!(step, StepKind::End);
    let expected_next_calls = usize::from(inspected);
    let expected_send_calls = usize::from(local_send);

    assert_eq!(
        fixture.conn.handshake.next_calls, expected_next_calls,
        "{context}"
    );
    assert_eq!(
        fixture.conn.handshake.send_calls, expected_send_calls,
        "{context}"
    );
    assert_eq!(fixture.conn.handshake_is_end(), key_installed, "{context}");
    assert_eq!(
        fixture.conn.encrypt.outgoing_boundary(),
        if key_installed {
            None
        } else {
            fixture.before_outgoing_boundary
        },
        "{context}"
    );
    assert_eq!(
        fixture.conn.encrypt.incoming_boundary(),
        if key_installed {
            None
        } else {
            fixture.before_incoming_boundary
        },
        "{context}"
    );
    assert_eq!(
        fixture.conn.file_splitter,
        if local_send {
            fixture.queued_splitter
        } else {
            fixture.before_splitter
        },
        "{context}"
    );
    assert_eq!(
        fixture.conn.intermediate_questionable_packages_queue,
        if key_installed {
            None
        } else {
            fixture.before_intermediate
        },
        "{context}"
    );
    assert!(!fixture.conn.was_killed, "{context}");
    assert!(!fixture.conn.is_closed(), "{context}");
}

#[test]
fn handshake_advance_matrix_covers_role_step_file_and_intermediate() {
    for role in [MyRole::Initiator, MyRole::Passive] {
        for step in [
            StepKind::InitiatorSize,
            StepKind::PassiveSize,
            StepKind::End,
            StepKind::None,
        ] {
            for file_state in [
                FileState::Empty,
                FileState::HandshakeFilePending,
                FileState::UserFilePending,
            ] {
                for intermediate in [
                    IntermediateState::Absent,
                    IntermediateState::Empty,
                    IntermediateState::WithPackets,
                ] {
                    check_matrix_case(role, step, file_state, intermediate);
                }
            }
        }
    }
}

#[test]
fn initiator_has_first_handshake_file_immediately_after_construction() {
    let mut conn = test_connection(MyRole::Initiator, 4010);
    let expected = splitter_with_payload(conn.connect_param().max_len_file(), &[0, 34]);

    assert_eq!(conn.file_splitter, expected);
    assert!(!conn.handshake_is_end());
    assert!(matches!(
        conn.handshake.next(),
        Some(AtomHandFile::PassiveFileSize(3))
    ));
}

#[test]
fn passive_has_no_outgoing_handshake_file_at_construction() {
    let mut conn = test_connection(MyRole::Passive, 4011);

    assert!(!conn.file_splitter.i_have_some_send());
    assert!(!conn.handshake_is_end());
    assert!(matches!(
        conn.handshake.next(),
        Some(AtomHandFile::InitiatorFileSize(2))
    ));
}

#[test]
fn full_dump_handshake_installs_the_same_key_on_both_sides() {
    let mut initiator = test_connection(MyRole::Initiator, 4012);
    let mut passive = test_connection(MyRole::Passive, 4013);

    // The initiator's first file was produced during construction. A separate
    // deterministic handmaker produces the same bytes for the passive side.
    let mut first_maker =
        DumpHandMaker::<DumpEndCrypt>::new(MyRole::Initiator, &test_seeds().handmaker).unwrap();
    let first_file = first_maker.send().unwrap();
    passive.handshake.recv(first_file.as_ref()).unwrap();
    clear_send_file(&mut initiator);

    for _ in 0..4 {
        let initiator_step = initiator.handshake.next().expect("initiator step");
        let passive_step = passive.handshake.next().expect("passive step");
        match (initiator_step, passive_step) {
            (AtomHandFile::InitiatorFileSize(_), AtomHandFile::InitiatorFileSize(_)) => {
                let file = initiator.handshake.send().unwrap();
                passive.handshake.recv(file.as_ref()).unwrap();
            },
            (AtomHandFile::PassiveFileSize(_), AtomHandFile::PassiveFileSize(_)) => {
                let file = passive.handshake.send().unwrap();
                initiator.handshake.recv(file.as_ref()).unwrap();
            },
            (left, right) => panic!("handshake steps diverged: {left:?} vs {right:?}"),
        }
    }

    assert!(initiator.advance_handshake_after_empty_file().unwrap());
    assert!(passive.advance_handshake_after_empty_file().unwrap());
    assert!(initiator.handshake_is_end());
    assert!(passive.handshake_is_end());
    assert_eq!(
        initiator.encrypt.active_key().unwrap().v,
        passive.encrypt.active_key().unwrap().v
    );
    assert!(
        !initiator.advance_handshake_after_empty_file().unwrap(),
        "second terminal advance must be a no-op"
    );
    assert!(
        !passive.advance_handshake_after_empty_file().unwrap(),
        "second terminal advance must be a no-op"
    );
}

#[test]
fn end_step_installs_boundaries_and_drains_intermediate_queue_exactly_once() {
    for my_data in [0u64, 1, 2, 4] {
        for incoming_seen in [false, true] {
            for frend_data in [0u64, 5, 7] {
                let mut fixture = prepare_fixture(
                    MyRole::Initiator,
                    StepKind::End,
                    FileState::Empty,
                    IntermediateState::WithPackets,
                );
                fixture.conn.ctrs.my_data = my_data;
                fixture.conn.ctrs.frend_data = frend_data;
                fixture.conn.incoming_data_seen = incoming_seen;
                let context = format!(
                    "my_data={my_data} incoming_seen={incoming_seen} frend_data={frend_data}"
                );

                assert!(
                    fixture.conn.advance_handshake_after_empty_file().unwrap(),
                    "{context}"
                );
                assert!(fixture.conn.handshake_is_end(), "{context}");
                assert_eq!(
                    fixture.conn.encrypt.outgoing_boundary(),
                    my_data.checked_sub(1),
                    "{context}"
                );
                assert_eq!(
                    fixture.conn.encrypt.incoming_boundary(),
                    incoming_seen.then_some(frend_data),
                    "{context}"
                );
                assert!(
                    fixture
                        .conn
                        .intermediate_questionable_packages_queue
                        .is_none(),
                    "{context}"
                );

                assert!(
                    !fixture.conn.advance_handshake_after_empty_file().unwrap(),
                    "second call: {context}"
                );
                assert!(fixture.conn.handshake_is_end(), "second call: {context}");
                assert!(
                    fixture
                        .conn
                        .intermediate_questionable_packages_queue
                        .is_none(),
                    "second call: {context}"
                );
            }
        }
    }
}

#[test]
fn wrong_role_send_is_rejected_without_state_corruption() {
    for (role, step) in [
        (MyRole::Initiator, StepKind::PassiveSize),
        (MyRole::Passive, StepKind::InitiatorSize),
        (MyRole::Initiator, StepKind::End),
    ] {
        let mut conn = scripted_connection(role, 4014);
        clear_script_send_file(&mut conn);
        let step_value = step_for(step);
        conn.handshake.steps = vec![step_value.clone()];
        conn.handshake.ptr = 0;
        conn.handshake.next_calls = 0;
        conn.handshake.send_calls = 0;
        let before = conn.file_splitter.clone();
        let step_name = match step {
            StepKind::InitiatorSize => "InitiatorFileSize",
            StepKind::PassiveSize => "PassiveFileSize",
            StepKind::End => "EndOfHandMake",
            StepKind::None => panic!("None has no step"),
        };
        let expected = WTypeErr::WorkTimeErr(format!(
            "handshake role/step mismatch: {role:?} cannot send {step_name}"
        ));

        let error = conn.queue_handshake_file(&step_value).unwrap_err();

        assert_eq!(error, expected, "role={role:?} step={step:?}");
        assert_eq!(conn.file_splitter, before, "role={role:?} step={step:?}");
        assert_eq!(conn.handshake.send_calls, 0, "role={role:?} step={step:?}");
        assert_eq!(conn.handshake.ptr, 0, "role={role:?} step={step:?}");
        assert!(!conn.handshake_is_end(), "role={role:?} step={step:?}");
    }
}

#[test]
fn dump_handmaker_rejects_wrong_role_send_without_advancing() {
    let mut passive = test_connection(MyRole::Passive, 4015);

    let error = passive.handshake.send().unwrap_err();

    assert!(error.contains("Send order error"));
    assert!(!passive.file_splitter.i_have_some_send());
    assert!(!passive.handshake_is_end());
    assert!(matches!(
        passive.handshake.next(),
        Some(AtomHandFile::InitiatorFileSize(2))
    ));
}

#[test]
fn queue_handshake_file_rejects_a_pending_outgoing_file() {
    let mut conn = scripted_connection(MyRole::Initiator, 4016);
    clear_script_send_file(&mut conn);
    let step = AtomHandFile::InitiatorFileSize(2);
    conn.handshake.steps = vec![step.clone()];
    conn.handshake.ptr = 0;
    conn.handshake.send_calls = 0;
    conn.file_splitter
        .write_new_rc_file(Rcc::new(b"pending".to_vec().into_boxed_slice()))
        .unwrap();
    let before = conn.file_splitter.clone();

    let error = conn.queue_handshake_file(&step).unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("handshake file would overwrite a pending outgoing file".to_string())
    );
    assert_eq!(conn.file_splitter, before);
    assert_eq!(conn.handshake.send_calls, 0);
    assert_eq!(conn.handshake.ptr, 0);
}

#[test]
fn queue_handshake_file_size_preconditions_do_not_abort() {
    for (role, step, max_len, expected) in [
        (
            MyRole::Initiator,
            AtomHandFile::InitiatorFileSize(0),
            None,
            "declares an empty file",
        ),
        (
            MyRole::Initiator,
            AtomHandFile::InitiatorFileSize(3),
            Some(2),
            "above max_len_of_file",
        ),
        (
            MyRole::Passive,
            AtomHandFile::PassiveFileSize(0),
            None,
            "declares an empty file",
        ),
        (
            MyRole::Passive,
            AtomHandFile::PassiveFileSize(4),
            Some(3),
            "above max_len_of_file",
        ),
    ] {
        let mut conn = scripted_connection(role, 4020);
        clear_script_send_file(&mut conn);
        conn.handshake.steps = vec![step.clone()];
        conn.handshake.ptr = 0;
        conn.handshake.send_calls = 0;
        conn.file_splitter.max_len_of_file = max_len;

        let error = conn.queue_handshake_file(&step).unwrap_err();

        assert!(
            error.err_to_str().contains(expected),
            "role={role:?} step={step:?}: {error:?}"
        );
        assert!(!conn.was_killed, "role={role:?} step={step:?}");
        assert!(!conn.is_closed(), "role={role:?} step={step:?}");
        assert_eq!(conn.handshake.send_calls, 0, "role={role:?} step={step:?}");
        assert_eq!(conn.handshake.ptr, 0, "role={role:?} step={step:?}");
        assert!(
            conn.file_splitter.send_file.is_none(),
            "role={role:?} step={step:?}"
        );
    }
}

#[test]
fn queue_handshake_file_post_send_failure_matrix_sets_was_killed() {
    for (role, step, declared_len) in [
        (
            MyRole::Initiator,
            AtomHandFile::InitiatorFileSize(2),
            2usize,
        ),
        (MyRole::Passive, AtomHandFile::PassiveFileSize(3), 3usize),
    ] {
        for send_fails in [false, true] {
            let mut conn = scripted_connection(role, 4021);
            clear_script_send_file(&mut conn);
            conn.handshake.steps = if send_fails {
                Vec::new()
            } else {
                vec![step.clone()]
            };
            conn.handshake.ptr = 0;
            conn.handshake.send_calls = 0;
            conn.handshake.send_payload = vec![0x5A; declared_len + 1];
            if !send_fails {
                // The declared size passes preflight, but `send()` returns one byte
                // more, so the write fails after the handshake step was consumed.
                conn.file_splitter.max_len_of_file = Some(declared_len);
            }

            let error = conn.queue_handshake_file(&step).unwrap_err();
            let context = format!("role={role:?} step={step:?} send_fails={send_fails}");

            assert!(conn.was_killed, "{context}");
            assert!(conn.is_closed(), "{context}");
            assert!(
                error.err_to_str().contains(
                    "connection aborted because the handshake step may already be consumed"
                ),
                "{context}: {error:?}"
            );
            assert!(
                conn.file_splitter.send_file.is_none(),
                "{context}: no file may be queued after the failure"
            );
            if send_fails {
                assert_eq!(conn.handshake.send_calls, 0, "{context}");
                assert_eq!(conn.handshake.ptr, 0, "{context}");
            } else {
                assert_eq!(conn.handshake.send_calls, 1, "{context}");
                assert_eq!(conn.handshake.ptr, 1, "{context}");
            }
        }
    }
}

#[test]
fn initiator_construction_rejects_a_non_initiator_first_step() {
    let param = test_param();
    let seeds = test_seeds();
    let identified = Identified {
        my_metall_id: 4017,
        my_s_r_id: None,
        id_conn: Some((999, MyRole::Initiator)),
    };

    let validated = validated_for_tests(&param, &[1, 1, 1, 1], &seeds);
    let error = <BadInitConn>::new(&validated, MyRole::Initiator, &identified).unwrap_err();

    assert_eq!(
        error,
        WisErr::Critical(
            "initiator handshake: first step must be InitiatorFileSize, got another step"
                .to_string()
        )
    );
}

#[test]
fn passive_construction_does_not_inspect_the_first_step() {
    let param = test_param();
    let seeds = test_seeds();
    let identified = Identified {
        my_metall_id: 4018,
        my_s_r_id: None,
        id_conn: Some((999, MyRole::Passive)),
    };

    let validated = validated_for_tests(&param, &[1, 1, 1, 1], &seeds);
    let conn = <BadInitConn>::new(&validated, MyRole::Passive, &identified).unwrap();

    assert!(!conn.file_splitter.i_have_some_send());
    assert!(!conn.handshake_is_end());
}
