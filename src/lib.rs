//! Big endian body length (u32), version, kind, six nonzero u64 fields
//! in declaration order, then opaque bytes. Deadline extension reserved for v2.
use std::io::{self, Read, Write, ErrorKind};

pub const MAX: usize = 65536;
const HEADER: usize = 50;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind { Send = 1, Admitted, Stale, Full, Processed }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub schema: u64,
    pub sender: u64,
    pub actor: u64,
    pub correlation: u64,
    pub incarnation: u64,
    pub epoch: u64,
    pub payload: Vec<u8>,
}
fn invalid() -> io::Error { ErrorKind::InvalidData.into() }
impl Frame {
    fn fields(&self) -> [u64; 6] {
        [self.schema,self.sender,self.actor,self.correlation,self.incarnation,self.epoch]
    }
    fn check(&self) -> io::Result<()> {
        if self.fields().contains(&0) || self.payload.len() > MAX ||
            (self.kind != Kind::Send && !self.payload.is_empty()) { return Err(invalid()); }
        Ok(())
    }
    pub fn write(&self, mut w: impl Write) -> io::Result<()> {
        self.check()?;
        w.write_all(&((HEADER+self.payload.len()) as u32).to_be_bytes())?;
        w.write_all(&[1,self.kind as u8])?;
        for x in self.fields() { w.write_all(&x.to_be_bytes())?; }
        w.write_all(&self.payload)?;
        w.flush()
    }
    pub fn read(mut r: impl Read) -> io::Result<Self> {
        let mut size = [0;4];
        r.read_exact(&mut size)?;
        let len = u32::from_be_bytes(size) as usize;
        if !(HEADER..=HEADER+MAX).contains(&len) { return Err(invalid()); }
        let mut tag = [0;2];
        r.read_exact(&mut tag)?;
        let kind = match tag {
            [1,1] => Kind::Send, [1,2] => Kind::Admitted, [1,3] => Kind::Stale,
            [1,4] => Kind::Full, [1,5] => Kind::Processed, _ => return Err(invalid())
        };
        let mut ids = [0;6];
        for x in &mut ids {
            let mut buf = [0;8];
            r.read_exact(&mut buf)?;
            *x = u64::from_be_bytes(buf);
        }
        let [schema,sender,actor,correlation,incarnation,epoch] = ids;
        let mut f = Self {kind,schema,sender,actor,correlation,incarnation,epoch,payload:vec![0;len-HEADER]};
        f.check()?;
        r.read_exact(&mut f.payload)?;
        Ok(f)
    }
}

#[test]
fn golden() {
    for (i,line) in include_str!("../vectors.hex").lines().enumerate() {
        let bytes: Vec<_> = line.split_whitespace().map(|x| u8::from_str_radix(x,16).unwrap()).collect();
        let f = Frame {kind: if i==0 { Kind::Send } else { Kind::Processed }, schema:1,sender:2,
            actor:3,correlation:4,incarnation:5,epoch:256,payload:if i==0 {vec![0,255]} else {vec![]}};
        let mut out = vec![];
        f.write(&mut out).unwrap();
        assert_eq!(out,bytes);
        assert_eq!(Frame::read(&bytes[..]).unwrap(),f);
        for end in 0..bytes.len() { assert!(Frame::read(&bytes[..end]).is_err()); }
        for (at,v) in [(0,255),(4,2),(5,99),(13,0),(3,49)] {
            let mut bad = bytes.clone();
            bad[at]=v;
            assert!(Frame::read(&bad[..]).is_err());
        }
        if i==0 {
            let mut bad=bytes;
            bad[5]=2;
            assert!(Frame::read(&bad[..]).is_err());
        }
    }
}

pub mod v2;


pub mod keyed;
