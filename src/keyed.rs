//! Canonical actor protocol v1. Dedicated authenticated streams.
//! Bounded framing only. The host must check canonical OAID and trusted
//! scope before looking up an actor, and enforce the operation's role.
use std::io::{self,Read,Write};

pub const MAX_KEY: usize = 1024;
fn bad() -> io::Error { io::ErrorKind::InvalidData.into() }

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u8)]
pub enum Op { Locate=1, Deliver, Freeze, Install }

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Call {
    pub op: Op,
    pub group: u8,
    /// Source on Install, destination on Freeze, local group otherwise.
    pub other: u8,
    pub term: u64,
    pub generation: u64,
    pub sequence: u64,
    pub value: u64,
    pub state: u64,
    pub deadline_ms: u64,
    pub key: Vec<u8>,
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u8)]
pub enum Status { Active=1, Frozen, Absent, Processed, Stale, Busy, Rejected }

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Reply {
    pub status: Status,
    pub term: u64,
    pub generation: u64,
    pub sequence: u64,
    pub state: u64,
}

fn number(r: &mut impl Read) -> io::Result<u64> {
    let mut b=[0;8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}

impl Call {
    fn check(&self) -> io::Result<()> {
        let valid = self.deadline_ms != 0 && (1..=MAX_KEY).contains(&self.key.len()) &&
            self.key.starts_with(b"OAID\x01") &&
            match self.op {
                Op::Locate => self.group==self.other && self.term==0 && self.generation==0 &&
                    self.sequence==0 && self.value==0 && self.state==0,
                Op::Deliver => self.group==self.other && self.term!=0 && self.generation!=0 &&
                    self.sequence!=0 && self.state==0,
                Op::Freeze => self.group!=self.other && self.term!=0 && self.generation!=0 &&
                    self.sequence==0 && self.value==0 && self.state==0,
                Op::Install => self.group!=self.other && self.term==0 &&
                    self.generation>1 && self.sequence!=0,
            };
        if valid { Ok(()) } else { Err(bad()) }
    }

    pub fn write(&self, mut w: impl Write) -> io::Result<()> {
        self.check()?;
        w.write_all(b"ATK1")?;
        w.write_all(&[self.op as u8,self.group,self.other])?;
        w.write_all(&(self.key.len() as u16).to_be_bytes())?;
        for n in [self.term,self.generation,self.sequence,self.value,self.state,self.deadline_ms] {
            w.write_all(&n.to_be_bytes())?;
        }
        w.write_all(&self.key)?;
        w.flush()
    }

    pub fn read(mut r: impl Read) -> io::Result<Self> {
        let mut h=[0;9];
        r.read_exact(&mut h)?;
        if &h[..4]!=b"ATK1" { return Err(bad()); }
        let op=match h[4] {
            1=>Op::Locate,2=>Op::Deliver,3=>Op::Freeze,4=>Op::Install,_=>return Err(bad())
        };
        let n=u16::from_be_bytes([h[7],h[8]]) as usize;
        if !(1..=MAX_KEY).contains(&n) { return Err(bad()); }
        let mut call=Self {op,group:h[5],other:h[6],term:number(&mut r)?,
            generation:number(&mut r)?,sequence:number(&mut r)?,value:number(&mut r)?,
            state:number(&mut r)?,deadline_ms:number(&mut r)?,key:vec![0;n]};
        r.read_exact(&mut call.key)?;
        call.check()?;
        Ok(call)
    }

    pub fn decode(packet: &[u8]) -> io::Result<Self> {
        let mut r=packet;
        let call=Self::read(&mut r)?;
        if !r.is_empty() { return Err(bad()); }
        Ok(call)
    }
}

impl Reply {
    /// Echo the full submitted identity, generation and operation. Never use
    /// a digest prefix or a virtual shard as a response correlation token.
    pub fn write(&self, request:&Call, mut w:impl Write) -> io::Result<()> {
        let mut buf=Vec::with_capacity(96+request.key.len());
        request.write(&mut buf)?;
        buf.push(self.status as u8);
        for n in [self.term,self.generation,self.sequence,self.state] { buf.extend(n.to_be_bytes()); }
        w.write_all(&buf)?;
        w.flush()
    }

    pub fn read(request:&Call, mut r:impl Read) -> io::Result<Self> {
        if &Call::read(&mut r)? != request { return Err(bad()); }
        let mut tag=[0;1];
        r.read_exact(&mut tag)?;
        let status=match tag[0] {
            1=>Status::Active,2=>Status::Frozen,3=>Status::Absent,4=>Status::Processed,
            5=>Status::Stale,6=>Status::Busy,7=>Status::Rejected,_=>return Err(bad())
        };
        let reply=Self { status,term:number(&mut r)?,generation:number(&mut r)?,
            sequence:number(&mut r)?,state:number(&mut r)? };
        if status == Status::Processed {
            if request.op == Op::Locate || reply.term==0 ||
                (request.term!=0 && request.term!=reply.term) ||
                (request.op==Op::Deliver &&
                 (reply.generation!=request.generation || reply.sequence!=request.sequence)) ||
                (request.op==Op::Freeze && request.generation.checked_add(1)!=Some(reply.generation)) ||
                (request.op==Op::Install && (request.generation,request.sequence,request.state)!=
                    (reply.generation,reply.sequence,reply.state)) {
                return Err(bad());
            }
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Call {
        Call { op:Op::Deliver,group:2,other:2,term:1,generation:3,sequence:4,value:5,
            state:0,deadline_ms:6,key:b"OAID\x01\0\x01a\0\x01b\0\x01c\x01\0\x01d".to_vec() }
    }

    #[test]
    fn actor_id_framing_is_exact_and_bounded() {
        let c=sample();
        let mut bytes=Vec::new();
        c.write(&mut bytes).unwrap();
        assert_eq!(&bytes[..9],b"ATK1\x02\x02\x02\0\x12");
        assert_eq!(&bytes[9..17],&1u64.to_be_bytes());
        assert_eq!(Call::decode(&bytes).unwrap(),c);
        for n in 0..bytes.len() { assert!(Call::decode(&bytes[..n]).is_err()); }
        for (i,val) in [(0,0),(3,b'2'),(4,0),(6,1),(7,5),(16,0),(24,0),(32,0),(48,1),(56,0),(61,2)] {
            let mut bad=bytes.clone();
            bad[i]=val;
            assert!(Call::decode(&bad).is_err(),"offset {i}");
        }
        bytes.push(0);
        assert!(Call::decode(&bytes).is_err());
    }

    #[test]
    fn actor_id_acknowledgements_never_alias_replays() {
        let mut c=sample();
        let r=Reply {status:Status::Processed,term:1,generation:3,sequence:4,state:21};
        let mut bytes=vec![];
        r.write(&c,&mut bytes).unwrap();
        assert_eq!(Reply::read(&c,&bytes[..]).unwrap(),r);
        for n in 0..bytes.len() { assert!(Reply::read(&c,&bytes[..n]).is_err()); }
        for i in [16,24,32,40,56,74,83,91,99] {
            let mut bad=bytes.clone();
            bad[i]^=8;
            assert!(Reply::read(&c,&bad[..]).is_err(),"offset {i}");
        }
        c.key[17]=b'e';
        assert!(Reply::read(&c,&bytes[..]).is_err());
    }
}
