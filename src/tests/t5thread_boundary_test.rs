//! Compile-time and runtime proof of the single-threaded connection boundary.
//!
//! `WsConnection` contains `Rc` and `RefCell` state and is deliberately neither
//! `Send` nor `Sync`. The library also never spawns a thread, creates a lock or
//! atomic, sleeps, or yields internally. Transport callbacks run synchronously on
//! the caller's thread.

#![allow(clippy::unwrap_used)]
#![allow(clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::t5conn_new::UnconfirmedPacket;
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{TestConn, test_connection_with_fresh_handshake};
use crate::w1types::{MyRole, Rcc};

/// Compile-time proof that a type is neither `Send` nor `Sync`.
///
/// The two blanket impls make the associated-function lookup ambiguous when the
/// tested type implements the auto trait. If the type does not implement it, only
/// the `()` impl applies and the lookup compiles. This mirrors the standard
/// negative-assertion technique without adding a dependency.
macro_rules! assert_not_send_sync {
    ($ty:ty) => {
        const _: fn() = || {
            trait AmbiguousIfSend<A> {
                fn __assert_not_send() {}
            }
            impl<T: ?Sized> AmbiguousIfSend<()> for T {}
            impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}

            trait AmbiguousIfSync<A> {
                fn __assert_not_sync() {}
            }
            impl<T: ?Sized> AmbiguousIfSync<()> for T {}
            impl<T: ?Sized + Sync> AmbiguousIfSync<u8> for T {}

            let _ = <$ty as AmbiguousIfSend<_>>::__assert_not_send;
            let _ = <$ty as AmbiguousIfSync<_>>::__assert_not_sync;
        };
    };
}

// The assertion must reference the real test connection type, not a toy `Rc` wrapper.
assert_not_send_sync!(TestConn);

const FORBIDDEN_LIBRARY_PATTERNS: &[&str] = &[
    "std::thread::spawn",
    "thread::spawn",
    "Mutex",
    "RwLock",
    "Atomic",
    "std::thread::sleep",
    "thread::sleep",
    ".sleep(",
    "yield_now",
];

fn new_conn() -> TestConn {
    test_connection_with_fresh_handshake(MyRole::Initiator, 4101)
}

fn write_body(conn: &mut TestConn, body: &[u8]) {
    conn.file_splitter
        .write_new_rc_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
}

fn push_due_packet(conn: &mut TestConn) {
    conn.wait_queue
        .push(
            0,
            0.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(vec![0x5A].into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();
}

fn collect_library_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            if matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("tests" | "tests_finall")
            ) {
                continue;
            }
            collect_library_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

pub(crate) fn audit_library_sources() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_library_sources(&src, &mut files);
    assert!(!files.is_empty(), "source audit found no library files");

    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for pattern in FORBIDDEN_LIBRARY_PATTERNS {
            assert!(
                !text.contains(pattern),
                "forbidden library pattern {pattern:?} found in {}",
                file.display()
            );
        }
    }
}

#[test]
fn source_audit_has_no_library_threads_locks_or_sleeps() {
    audit_library_sources();
}

#[test]
fn transport_callbacks_run_on_the_callers_thread() {
    let caller = std::thread::current().id();

    let mut data_conn = new_conn();
    write_body(&mut data_conn, b"thread");
    let mut data_thread = None;
    let mut data_called = false;
    data_conn
        .send_data(
            FakeMode::Real,
            |_bytes| {
                data_called = true;
                data_thread = Some(std::thread::current().id());
                Ok(())
            },
            10.0,
        )
        .unwrap();
    assert!(data_called);
    assert_eq!(data_thread, Some(caller));

    let mut fback_conn = new_conn();
    fback_conn
        .fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, 0.0)
        .unwrap();
    let mut fback_thread = None;
    let mut fback_called = false;
    fback_conn
        .send_fback(
            FakeMode::Real,
            |_bytes| {
                fback_called = true;
                fback_thread = Some(std::thread::current().id());
                Ok(())
            },
            10.0,
        )
        .unwrap();
    assert!(fback_called);
    assert_eq!(fback_thread, Some(caller));

    let mut resend_conn = new_conn();
    push_due_packet(&mut resend_conn);
    let mut resend_thread = None;
    let mut resend_called = false;
    resend_conn
        .send_resending(
            |_bytes| {
                resend_called = true;
                resend_thread = Some(std::thread::current().id());
                Ok(())
            },
            10.0,
        )
        .unwrap();
    assert!(resend_called);
    assert_eq!(resend_thread, Some(caller));
}
