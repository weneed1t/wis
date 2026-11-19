//! Strict consistency tests for the old/new key lifecycle.

#![allow(clippy::unwrap_used)]

use crate::w1types::{SymmetricKeys, SymmetricKeysErr};

fn initial(old_key: u8) -> SymmetricKeys<u8> {
    SymmetricKeys::new(old_key)
}

#[test]
fn initial_state_uses_old_key_for_all_paths() {
    let keys = initial(1);

    assert!(!keys.is_new_key_installed());
    assert!(!keys.active_is_new_key());
    assert!(!keys.old_is_retired());
    assert_eq!(keys.outgoing_boundary(), None);
    assert_eq!(keys.incoming_boundary(), None);
    assert_eq!(*keys.active_key().unwrap(), 1);
    assert_eq!(*keys.outgoing_data_key(100).unwrap(), 1);
    assert_eq!(*keys.incoming_data_key(100).unwrap(), 1);
}

#[test]
fn install_selects_by_inclusive_boundaries() {
    let mut keys = initial(1);
    keys.install_new(2, Some(4), Some(7)).unwrap();

    assert!(keys.is_new_key_installed());
    assert!(keys.active_is_new_key());
    assert_eq!(keys.outgoing_boundary(), Some(4));
    assert_eq!(keys.incoming_boundary(), Some(7));
    assert_eq!(*keys.active_key().unwrap(), 2);

    assert_eq!(*keys.outgoing_data_key(0).unwrap(), 1);
    assert_eq!(*keys.outgoing_data_key(4).unwrap(), 1);
    assert_eq!(*keys.outgoing_data_key(5).unwrap(), 2);

    assert_eq!(*keys.incoming_data_key(7).unwrap(), 1);
    assert_eq!(*keys.incoming_data_key(8).unwrap(), 2);
}

#[test]
fn outgoing_and_incoming_boundaries_are_independent() {
    let mut keys = initial(1);
    keys.install_new(2, Some(10), Some(3)).unwrap();

    assert_eq!(*keys.outgoing_data_key(10).unwrap(), 1);
    assert_eq!(*keys.outgoing_data_key(11).unwrap(), 2);
    assert_eq!(*keys.incoming_data_key(3).unwrap(), 1);
    assert_eq!(*keys.incoming_data_key(4).unwrap(), 2);
}

#[test]
fn none_boundaries_switch_all_data_to_new_key() {
    let mut keys = initial(1);
    keys.install_new(2, None, None).unwrap();

    assert_eq!(*keys.outgoing_data_key(0).unwrap(), 2);
    assert_eq!(*keys.outgoing_data_key(u64::MAX).unwrap(), 2);
    assert_eq!(*keys.incoming_data_key(0).unwrap(), 2);
    assert_eq!(*keys.incoming_data_key(u64::MAX).unwrap(), 2);
}

#[test]
fn first_counter_zero_is_old_at_the_boundary() {
    let mut keys = initial(1);
    keys.install_new(2, Some(0), Some(0)).unwrap();

    assert_eq!(*keys.outgoing_data_key(0).unwrap(), 1);
    assert_eq!(*keys.outgoing_data_key(1).unwrap(), 2);
    assert_eq!(*keys.incoming_data_key(0).unwrap(), 1);
    assert_eq!(*keys.incoming_data_key(1).unwrap(), 2);
}

#[test]
fn double_install_is_rejected_without_state_change() {
    let mut keys = initial(1);
    keys.install_new(2, Some(4), Some(7)).unwrap();

    let error = keys.install_new(3, Some(99), Some(99)).unwrap_err();
    assert_eq!(error, SymmetricKeysErr::NewKeyAlreadyInstalled);
    assert_eq!(*keys.active_key().unwrap(), 2);
    assert_eq!(keys.outgoing_boundary(), Some(4));
    assert_eq!(keys.incoming_boundary(), Some(7));
}

#[test]
fn retire_old_clears_boundaries_and_switches_to_new() {
    let mut keys = initial(1);
    keys.install_new(2, Some(4), Some(7)).unwrap();

    keys.retire_old().unwrap();

    assert!(keys.old_is_retired());
    assert_eq!(keys.outgoing_boundary(), None);
    assert_eq!(keys.incoming_boundary(), None);
    assert_eq!(*keys.active_key().unwrap(), 2);
    assert_eq!(*keys.outgoing_data_key(0).unwrap(), 2);
    assert_eq!(*keys.outgoing_data_key(4).unwrap(), 2);
    assert_eq!(*keys.incoming_data_key(0).unwrap(), 2);
    assert_eq!(*keys.incoming_data_key(7).unwrap(), 2);

    // Retirement is idempotent.
    keys.retire_old().unwrap();
    assert_eq!(*keys.active_key().unwrap(), 2);
}

#[test]
fn retire_before_install_fails_without_state_change() {
    let mut keys = initial(1);

    let error = keys.retire_old().unwrap_err();
    assert_eq!(error, SymmetricKeysErr::NewKeyNotInstalled);
    assert!(!keys.is_new_key_installed());
    assert!(!keys.old_is_retired());
    assert_eq!(*keys.active_key().unwrap(), 1);
    assert_eq!(*keys.outgoing_data_key(10).unwrap(), 1);
    assert_eq!(*keys.incoming_data_key(10).unwrap(), 1);
}

#[test]
fn fback_active_key_follows_install_and_retirement() {
    let mut keys = initial(1);
    assert_eq!(*keys.active_key().unwrap(), 1);

    keys.install_new(2, Some(4), Some(7)).unwrap();
    assert_eq!(*keys.active_key().unwrap(), 2);

    keys.retire_old().unwrap();
    assert_eq!(*keys.active_key().unwrap(), 2);
}
