//! Tests for the payload source adapters used by `send_any_pack`.

#![allow(clippy::unwrap_used)]

use crate::t1queues::WSFbackQueue;
use crate::t3files_m::WSFileSplitter;
use crate::t5connecta::{PayloadErr, PayloadSource, get_any_payload};
use crate::w1types::Rcc;

fn make_file_splitter(bytes: &[u8]) -> WSFileSplitter {
    let mut splitter = WSFileSplitter::new(Some(1024)).unwrap();
    splitter
        .write_new_rc_file(Rcc::new(bytes.to_vec().into_boxed_slice()))
        .unwrap();
    splitter
}

fn full_file_stream(bytes: &[u8]) -> Vec<u8> {
    let splitter = make_file_splitter(bytes);
    let len = splitter.remaining_len_of_send_file().unwrap().unwrap();
    let mut stream = vec![0u8; len];
    assert_eq!(splitter.file_to_slices(&mut stream).unwrap(), None);
    stream
}

fn make_fback_queue() -> WSFbackQueue<f32> {
    let mut queue = WSFbackQueue::<f32>::new(1, 8, 256).unwrap();
    queue.push(5, 1.0).unwrap();
    queue.push(7, 2.0).unwrap();
    queue
}

fn fback_stream(queue: &WSFbackQueue<f32>, current_time: f32) -> Vec<u8> {
    let len = queue.payload_len_in_bytes().unwrap();
    let mut stream = vec![0u8; len];
    let clone = queue.clone();
    let (written, _) = clone
        .copy_ctrs_pack_to_slice(current_time, &mut stream, false)
        .unwrap();
    assert_eq!(written, len);
    stream
}

#[test]
fn file_adapter_accepts_exact_gate_and_releases_the_file() {
    let bytes = [1u8, 2, 3, 4, 5, 6, 7];
    let expected = full_file_stream(&bytes);
    let mut splitter = make_file_splitter(&bytes);

    let mut gate = vec![0u8; expected.len()];
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(get_any_payload(&mut source, &mut gate), Ok(()));
    }

    assert_eq!(gate, expected);
    splitter.commit_send().unwrap();
    assert!(!splitter.i_have_some_send());
    assert_eq!(splitter.remaining_len_of_send_file().unwrap(), None);
}

#[test]
fn file_adapter_allows_shorter_gates_and_preserves_the_remainder() {
    let bytes = [10u8, 20, 30, 40, 50];
    let expected = full_file_stream(&bytes);
    let mut splitter = make_file_splitter(&bytes);
    let before = splitter.remaining_len_of_send_file().unwrap().unwrap();
    let cut = 3;

    let mut first_gate = vec![0u8; cut];
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(get_any_payload(&mut source, &mut first_gate), Ok(()));
    }
    assert_eq!(first_gate.as_slice(), expected.get(..cut).unwrap());
    splitter.commit_send().unwrap();
    assert_eq!(
        splitter.remaining_len_of_send_file().unwrap(),
        Some(before - cut)
    );

    let rest = before - cut;
    let mut second_gate = vec![0u8; rest];
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(get_any_payload(&mut source, &mut second_gate), Ok(()));
    }
    assert_eq!(second_gate.as_slice(), expected.get(cut..).unwrap());
    splitter.commit_send().unwrap();
    assert!(!splitter.i_have_some_send());
}

#[test]
fn file_adapter_rejects_too_long_gate_without_consuming() {
    let bytes = [1u8, 2, 3, 4, 5];
    let expected = full_file_stream(&bytes);
    let mut splitter = make_file_splitter(&bytes);
    let before = splitter.remaining_len_of_send_file().unwrap().unwrap();

    let mut gate = vec![0u8; before + 1];
    let untouched_gate = gate.clone();
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(
            get_any_payload(&mut source, &mut gate),
            Err(PayloadErr::GateTooLong {
                requested: before + 1,
                available: before,
            })
        );
    }
    assert_eq!(gate, untouched_gate);
    assert_eq!(splitter.remaining_len_of_send_file().unwrap(), Some(before));

    let mut retry = vec![0u8; before];
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(get_any_payload(&mut source, &mut retry), Ok(()));
    }
    assert_eq!(retry, expected);
    splitter.commit_send().unwrap();
    assert!(!splitter.i_have_some_send());
}

#[test]
fn file_adapter_accepts_empty_gate_as_a_no_op() {
    let bytes = [1u8, 2, 3];
    let mut splitter = make_file_splitter(&bytes);
    let before = splitter.remaining_len_of_send_file().unwrap().unwrap();

    let mut gate: [u8; 0] = [];
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(get_any_payload(&mut source, &mut gate), Ok(()));
    }
    splitter.commit_send().unwrap();

    assert_eq!(splitter.remaining_len_of_send_file().unwrap(), Some(before));
}

#[test]
fn file_adapter_reports_no_data_without_a_file() {
    let splitter = WSFileSplitter::new(Some(1024)).unwrap();
    let mut gate = [0u8; 4];
    {
        let mut source = PayloadSource::File(&splitter);
        assert_eq!(
            get_any_payload(&mut source, &mut gate),
            Err(PayloadErr::NoData)
        );
    }

    assert_eq!(splitter.remaining_len_of_send_file().unwrap(), None);
}

#[test]
fn fback_adapter_accepts_exact_gate_and_clears_the_queue() {
    let mut queue = make_fback_queue();
    let expected = fback_stream(&queue, 3.0);
    let mut gate = vec![0u8; expected.len()];

    {
        let mut source = PayloadSource::Fback {
            queue: &mut queue,
            current_time: 3.0,
        };
        assert_eq!(get_any_payload(&mut source, &mut gate), Ok(()));
    }

    assert_eq!(gate, expected);
    queue.clear();
    assert!(queue.is_empty());
}

#[test]
fn fback_adapter_rejects_wrong_gate_and_keeps_the_queue() {
    let mut queue = make_fback_queue();
    let expected_len = queue.payload_len_in_bytes().unwrap();
    let expected_elems = queue.elems_in_me();
    let expected = fback_stream(&queue, 3.0);

    let mut short_gate = vec![0u8; expected_len - 1];
    let untouched_short = short_gate.clone();
    {
        let mut source = PayloadSource::Fback {
            queue: &mut queue,
            current_time: 3.0,
        };
        assert_eq!(
            get_any_payload(&mut source, &mut short_gate),
            Err(PayloadErr::GateTooShort {
                requested: expected_len - 1,
                available: expected_len,
            })
        );
    }
    assert_eq!(short_gate, untouched_short);
    assert_eq!(queue.elems_in_me(), expected_elems);

    let mut long_gate = vec![0u8; expected_len + 1];
    let untouched_long = long_gate.clone();
    {
        let mut source = PayloadSource::Fback {
            queue: &mut queue,
            current_time: 3.0,
        };
        assert_eq!(
            get_any_payload(&mut source, &mut long_gate),
            Err(PayloadErr::GateTooLong {
                requested: expected_len + 1,
                available: expected_len,
            })
        );
    }
    assert_eq!(long_gate, untouched_long);
    assert_eq!(queue.elems_in_me(), expected_elems);

    let mut exact_gate = vec![0u8; expected_len];
    {
        let mut source = PayloadSource::Fback {
            queue: &mut queue,
            current_time: 3.0,
        };
        assert_eq!(get_any_payload(&mut source, &mut exact_gate), Ok(()));
    }
    assert_eq!(exact_gate, expected);
    queue.clear();
    assert!(queue.is_empty());
}

#[test]
fn fback_adapter_reports_no_data_for_an_empty_queue() {
    let mut queue = WSFbackQueue::<f32>::new(1, 8, 256).unwrap();
    let mut gate = vec![0u8; 12];
    {
        let mut source = PayloadSource::Fback {
            queue: &mut queue,
            current_time: 1.0,
        };
        assert_eq!(
            get_any_payload(&mut source, &mut gate),
            Err(PayloadErr::NoData)
        );
    }

    assert!(queue.is_empty());
}

#[test]
fn fback_adapter_propagates_time_errors_without_clearing() {
    let mut queue = make_fback_queue();
    let expected_len = queue.payload_len_in_bytes().unwrap();
    let expected_elems = queue.elems_in_me();
    let mut gate = vec![0u8; expected_len];

    {
        let mut source = PayloadSource::Fback {
            queue: &mut queue,
            current_time: 0.0,
        };
        assert!(matches!(
            get_any_payload(&mut source, &mut gate),
            Err(PayloadErr::FbackQueue(_))
        ));
    }

    assert_eq!(queue.elems_in_me(), expected_elems);
    assert_eq!(queue.payload_len_in_bytes().unwrap(), expected_len);
}

#[test]
fn resend_adapter_requires_exact_payload_length() {
    let payload = [9u8, 8, 7, 6];

    let mut exact_gate = vec![0u8; payload.len()];
    {
        let mut source = PayloadSource::Resend(&payload);
        assert_eq!(get_any_payload(&mut source, &mut exact_gate), Ok(()));
    }
    assert_eq!(exact_gate.as_slice(), payload.as_slice());

    let mut short_gate = vec![0u8; payload.len() - 1];
    let untouched_short = short_gate.clone();
    {
        let mut source = PayloadSource::Resend(&payload);
        assert_eq!(
            get_any_payload(&mut source, &mut short_gate),
            Err(PayloadErr::GateTooShort {
                requested: payload.len() - 1,
                available: payload.len(),
            })
        );
    }
    assert_eq!(short_gate, untouched_short);

    let mut long_gate = vec![0u8; payload.len() + 1];
    let untouched_long = long_gate.clone();
    {
        let mut source = PayloadSource::Resend(&payload);
        assert_eq!(
            get_any_payload(&mut source, &mut long_gate),
            Err(PayloadErr::GateTooLong {
                requested: payload.len() + 1,
                available: payload.len(),
            })
        );
    }
    assert_eq!(long_gate, untouched_long);
}

#[test]
fn resend_adapter_accepts_an_empty_payload_and_empty_gate() {
    let payload: [u8; 0] = [];
    let mut gate: [u8; 0] = [];
    {
        let mut source = PayloadSource::Resend(&payload);
        assert_eq!(get_any_payload(&mut source, &mut gate), Ok(()));
    }

    let mut non_empty_gate = [0u8; 1];
    {
        let mut source = PayloadSource::Resend(&payload);
        assert_eq!(
            get_any_payload(&mut source, &mut non_empty_gate),
            Err(PayloadErr::GateTooLong {
                requested: 1,
                available: 0,
            })
        );
    }
}
