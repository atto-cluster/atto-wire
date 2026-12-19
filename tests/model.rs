//! Contract model for the v1 wire envelope: canonical encoding, field rules,
//! size limits and exhaustive round-trip over a finite domain.
//!
//! Models the normative rules in src/lib.rs and docs/IMPLEMENTATION.md:
//! - big-endian u32 body length, version byte 1, kind byte, six nonzero u64
//!   fields in declaration order, then opaque payload bytes;
//! - only Kind::Send may carry a payload;
//! - payload length is bounded by MAX;
//! - every u64 field must be nonzero.
use atto_wire::{Frame, Kind, MAX};
use std::io::ErrorKind;

fn frame(kind: Kind, payload: Vec<u8>) -> Frame {
    Frame {
        kind,
        schema: 1,
        sender: 2,
        actor: 3,
        correlation: 4,
        incarnation: 5,
        epoch: 6,
        payload,
    }
}

fn roundtrip(f: &Frame) -> Frame {
    let mut buf = Vec::new();
    f.write(&mut buf).unwrap();
    // 4-byte length prefix plus the 50-byte HEADER (version, kind, six u64s).
    assert_eq!(buf.len(), 54 + f.payload.len());
    Frame::read(&buf[..]).unwrap()
}

/// Positive: exhaustive round-trip identity over kinds and small payload sizes.
#[test]
fn roundtrip_is_identity_over_finite_domain() {
    let kinds = [Kind::Send, Kind::Admitted, Kind::Stale, Kind::Full, Kind::Processed];
    for kind in kinds {
        for size in [0usize, 1, 2, 255] {
            let payload = if kind == Kind::Send {
                (0..size).map(|i| (i % 251) as u8).collect()
            } else {
                Vec::new()
            };
            let f = frame(kind, payload);
            assert_eq!(roundtrip(&f), f, "kind {kind:?} size {size}");
        }
    }
}

/// Positive: MAX-byte payload is accepted; one byte more is rejected on write.
#[test]
fn payload_size_bounds() {
    let mut f = frame(Kind::Send, vec![7u8; MAX]);
    assert_eq!(roundtrip(&f), f);
    f.payload.push(7);
    let mut buf = Vec::new();
    assert_eq!(f.write(&mut buf).unwrap_err().kind(), ErrorKind::InvalidData);
}

/// Negative: each of the six identity fields is independently required nonzero.
#[test]
fn every_identity_field_must_be_nonzero() {
    for position in 0..6 {
        let mut f = frame(Kind::Processed, Vec::new());
        match position {
            0 => f.schema = 0,
            1 => f.sender = 0,
            2 => f.actor = 0,
            3 => f.correlation = 0,
            4 => f.incarnation = 0,
            _ => f.epoch = 0,
        }
        let mut buf = Vec::new();
        assert_eq!(f.write(&mut buf).unwrap_err().kind(), ErrorKind::InvalidData, "field {position}");
    }
}

/// Negative: only Kind::Send may carry a payload.
#[test]
fn only_send_carries_payload() {
    for kind in [Kind::Admitted, Kind::Stale, Kind::Full, Kind::Processed] {
        let f = frame(kind, vec![1, 2, 3]);
        let mut buf = Vec::new();
        assert_eq!(f.write(&mut buf).unwrap_err().kind(), ErrorKind::InvalidData, "{kind:?}");
    }
}

/// Negative: a truncated stream never yields a partial frame.
#[test]
fn truncation_is_rejected() {
    let f = frame(Kind::Send, vec![0, 255]);
    let mut buf = Vec::new();
    f.write(&mut buf).unwrap();
    for end in 0..buf.len() {
        assert!(Frame::read(&buf[..end]).is_err(), "truncated at {end}");
    }
}

/// Negative: unknown kind byte and unknown version byte are rejected.
#[test]
fn unknown_version_and_kind_are_rejected() {
    let f = frame(Kind::Send, Vec::new());
    let mut buf = Vec::new();
    f.write(&mut buf).unwrap();
    let mut bad = buf.clone();
    bad[4] = 2; // version must be 1 in v1
    assert!(Frame::read(&bad[..]).is_err());
    let mut bad = buf.clone();
    bad[5] = 9; // kind must be 1..=5
    assert!(Frame::read(&bad[..]).is_err());
}

/// Positive: the length prefix is big endian over HEADER+payload.
#[test]
fn length_prefix_is_big_endian() {
    let f = frame(Kind::Send, vec![9u8; 300]);
    let mut buf = Vec::new();
    f.write(&mut buf).unwrap();
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    assert_eq!(len, 50 + 300);
}