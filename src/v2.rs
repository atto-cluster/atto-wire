//! Opt-in v2, negotiated on a separate authenticated stream. All integers
//! big endian. Peers require an identical schema and a common version.
//! The deadline is an absolute Unix millisecond timestamp. A cancellation
//! is a request scoped by the entire delivery identity, never a rollback.
use super::{invalid, Frame, Kind};
use std::io::{self, Read, Write};
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Offer {
    pub min: u8,
    pub max: u8,
    pub schema: u64,
}
impl Offer {
    fn validate(self) -> io::Result<Self> {
        if self.min == 0 || self.max < self.min || self.schema == 0 {
            return Err(invalid());
        }
        Ok(self)
    }
    pub fn write(self, mut w: impl Write) -> io::Result<()> {
        self.validate()?;
        w.write_all(b"ATTO")?;
        w.write_all(&[self.min, self.max])?;
        w.write_all(&self.schema.to_be_bytes())?;
        w.flush()
    }
    pub fn read(mut r: impl Read) -> io::Result<Self> {
        let mut h = [0; 6];
        r.read_exact(&mut h)?;
        if &h[..4] != b"ATTO" {
            return Err(invalid());
        }
        let mut b = [0; 8];
        r.read_exact(&mut b)?;
        Self {
            min: h[4],
            max: h[5],
            schema: u64::from_be_bytes(b),
        }
        .validate()
    }
    pub fn negotiate(self, other: Self) -> io::Result<u8> {
        self.validate()?;
        other.validate()?;
        let v = self.max.min(other.max).min(2);
        if self.schema != other.schema || v < self.min.max(other.min) {
            return Err(invalid());
        }
        Ok(v)
    }
}
#[derive(Debug, PartialEq)]
pub struct Request {
    pub cancel: bool,
    pub deadline_ms: u64,
    pub frame: Frame,
}
impl Request {
    pub fn expired(&self, now_ms: u64) -> bool {
        self.deadline_ms <= now_ms
    }
    fn check(&self, schema: u64) -> io::Result<()> {
        self.frame.check()?;
        if self.frame.schema != schema
            || self.frame.kind != Kind::Send
            || self.deadline_ms == 0
            || (self.cancel && !self.frame.payload.is_empty())
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn write(&self, schema: u64, mut w: impl Write) -> io::Result<()> {
        self.check(schema)?;
        w.write_all(&[2, u8::from(self.cancel)])?;
        w.write_all(&self.deadline_ms.to_be_bytes())?;
        self.frame.write(w)
    }
    pub fn read(schema: u64, mut r: impl Read) -> io::Result<Self> {
        let mut tag = [0; 2];
        r.read_exact(&mut tag)?;
        if tag[0] != 2 || tag[1] > 1 {
            return Err(invalid());
        }
        let mut bytes = [0; 8];
        r.read_exact(&mut bytes)?;
        let req = Self {
            cancel: tag[1] == 1,
            deadline_ms: u64::from_be_bytes(bytes),
            frame: Frame::read(r)?,
        };
        req.check(schema)?;
        Ok(req)
    }
    pub fn cancels(&self, pending: &Self, now: u64) -> bool {
        let a = &self.frame;
        let b = &pending.frame;
        self.cancel
            && !pending.cancel
            && !self.expired(now)
            && self.check(b.schema).is_ok()
            && pending.check(b.schema).is_ok()
            && (a.actor, a.sender, a.incarnation, a.epoch, a.correlation)
                == (b.actor, b.sender, b.incarnation, b.epoch, b.correlation)
    }
}
#[test]
fn compatibility_and_deadlines() {
    let a = Offer {
        min: 1,
        max: 2,
        schema: 1,
    };
    let mut hello = vec![];
    a.write(&mut hello).unwrap();
    assert_eq!(Offer::read(&hello[..]).unwrap(), a);
    assert_eq!(a.negotiate(Offer { max: 1, ..a }).unwrap(), 1);
    assert!(a.negotiate(Offer { schema: 2, ..a }).is_err());
    assert!(a
        .negotiate(Offer {
            min: 3,
            max: 3,
            ..a
        })
        .is_err());
    let mut p = Request {
        cancel: false,
        deadline_ms: 100,
        frame: Frame {
            kind: Kind::Send,
            schema: 1,
            actor: 3,
            sender: 2,
            incarnation: 4,
            epoch: 5,
            correlation: 6,
            payload: vec![9],
        },
    };
    let mut bytes = vec![];
    p.write(1, &mut bytes).unwrap();
    assert_eq!(Request::read(1, &bytes[..]).unwrap(), p);
    for n in 0..bytes.len() {
        assert!(Request::read(1, &bytes[..n]).is_err())
    }
    assert!(Request::read(2, &bytes[..]).is_err());
    bytes[1] = 1;
    assert!(Request::read(1, &bytes[..]).is_err());
    let mut c = Request {
        cancel: true,
        deadline_ms: 100,
        frame: p.frame.clone(),
    };
    c.frame.payload.clear();
    assert!(c.cancels(&p, 99));
    assert!(!c.cancels(&p, 100));
    p.frame.epoch += 1;
    assert!(!c.cancels(&p, 99));
}
