//! UDP voice packets (ids 0x1..=0xA), ported from `voice/common/*Packet`.

use crate::buf::{DecodeError, Reader, Writer};
use crate::MAX_OPUS_PAYLOAD_SIZE;
use uuid::Uuid;

pub const NONCE_SIZE: usize = 16;
pub const MAX_CATEGORY_LEN: usize = 16;
const WHISPER_MASK: u8 = 0b01;
const HAS_CATEGORY_MASK: u8 = 0b10;

/// Client -> server microphone audio.
#[derive(Clone, Debug, PartialEq)]
pub struct MicPacket {
    pub data: Vec<u8>,
    pub whispering: bool,
    pub sequence_number: i64,
}

/// Server -> client: audio of a nearby player.
#[derive(Clone, Debug, PartialEq)]
pub struct PlayerSoundPacket {
    pub channel_id: Uuid,
    pub sender: Uuid,
    pub data: Vec<u8>,
    pub sequence_number: i64,
    pub distance: f32,
    pub whispering: bool,
    pub category: Option<String>,
}

/// Server -> client: audio of a group member.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupSoundPacket {
    pub channel_id: Uuid,
    pub sender: Uuid,
    pub data: Vec<u8>,
    pub sequence_number: i64,
    pub category: Option<String>,
}

/// Server -> client: audio at a fixed position.
#[derive(Clone, Debug, PartialEq)]
pub struct LocationSoundPacket {
    pub channel_id: Uuid,
    pub sender: Uuid,
    pub location: [f64; 3],
    pub data: Vec<u8>,
    pub sequence_number: i64,
    pub distance: f32,
    pub category: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Packet {
    Mic(MicPacket),                     // 0x1
    PlayerSound(PlayerSoundPacket),     // 0x2
    GroupSound(GroupSoundPacket),       // 0x3
    LocationSound(LocationSoundPacket), // 0x4
    Authenticate,                       // 0x5 (empty body)
    AuthenticateAck { nonce: [u8; NONCE_SIZE] }, // 0x6
    Ping { id: Uuid, timestamp: i64 },  // 0x7
    KeepAlive,                          // 0x8 (empty body)
    ConnectionCheck { nonce: [u8; NONCE_SIZE] }, // 0x9
    ConnectionCheckAck,                 // 0xA (empty body)
}

impl Packet {
    pub fn type_id(&self) -> u8 {
        match self {
            Packet::Mic(_) => 0x1,
            Packet::PlayerSound(_) => 0x2,
            Packet::GroupSound(_) => 0x3,
            Packet::LocationSound(_) => 0x4,
            Packet::Authenticate => 0x5,
            Packet::AuthenticateAck { .. } => 0x6,
            Packet::Ping { .. } => 0x7,
            Packet::KeepAlive => 0x8,
            Packet::ConnectionCheck { .. } => 0x9,
            Packet::ConnectionCheckAck => 0xA,
        }
    }

    /// Time-to-live in milliseconds (`Packet.getTTL`).
    pub fn ttl_ms(&self) -> u64 {
        match self {
            Packet::Mic(_) => 500,
            _ => 10_000,
        }
    }

    /// Writes type id + body (the plaintext that gets encrypted).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_u8(self.type_id());
        match self {
            Packet::Mic(p) => {
                w.write_byte_array(&p.data);
                w.write_i64(p.sequence_number);
                w.write_bool(p.whispering);
            }
            Packet::PlayerSound(p) => {
                w.write_uuid(p.channel_id);
                w.write_uuid(p.sender);
                w.write_byte_array(&p.data);
                w.write_i64(p.sequence_number);
                w.write_f32(p.distance);
                let mut flags = 0u8;
                if p.whispering {
                    flags |= WHISPER_MASK;
                }
                if p.category.is_some() {
                    flags |= HAS_CATEGORY_MASK;
                }
                w.write_u8(flags);
                if let Some(c) = &p.category {
                    w.write_utf(c);
                }
            }
            Packet::GroupSound(p) => {
                w.write_uuid(p.channel_id);
                w.write_uuid(p.sender);
                w.write_byte_array(&p.data);
                w.write_i64(p.sequence_number);
                w.write_u8(if p.category.is_some() { HAS_CATEGORY_MASK } else { 0 });
                if let Some(c) = &p.category {
                    w.write_utf(c);
                }
            }
            Packet::LocationSound(p) => {
                w.write_uuid(p.channel_id);
                w.write_uuid(p.sender);
                for c in p.location {
                    w.write_f64(c);
                }
                w.write_byte_array(&p.data);
                w.write_i64(p.sequence_number);
                w.write_f32(p.distance);
                w.write_u8(if p.category.is_some() { HAS_CATEGORY_MASK } else { 0 });
                if let Some(c) = &p.category {
                    w.write_utf(c);
                }
            }
            Packet::Authenticate | Packet::KeepAlive | Packet::ConnectionCheckAck => {}
            Packet::AuthenticateAck { nonce } | Packet::ConnectionCheck { nonce } => {
                w.write_bytes(nonce);
            }
            Packet::Ping { id, timestamp } => {
                w.write_uuid(*id);
                w.write_i64(*timestamp);
            }
        }
        w.into_bytes()
    }

    /// Reads type id + body.
    pub fn decode(plain: &[u8]) -> Result<Packet, DecodeError> {
        let mut r = Reader::new(plain);
        let id = r.read_u8()?;
        let max = MAX_OPUS_PAYLOAD_SIZE;
        Ok(match id {
            0x1 => {
                let data = r.read_byte_array(max)?;
                let sequence_number = r.read_i64()?;
                let whispering = r.read_bool()?;
                Packet::Mic(MicPacket { data, whispering, sequence_number })
            }
            0x2 => {
                let channel_id = r.read_uuid()?;
                let sender = r.read_uuid()?;
                let data = r.read_byte_array(max)?;
                let sequence_number = r.read_i64()?;
                let distance = r.read_f32()?;
                let flags = r.read_u8()?;
                let category = if flags & HAS_CATEGORY_MASK != 0 {
                    Some(r.read_utf(MAX_CATEGORY_LEN)?)
                } else {
                    None
                };
                Packet::PlayerSound(PlayerSoundPacket {
                    channel_id,
                    sender,
                    data,
                    sequence_number,
                    distance,
                    whispering: flags & WHISPER_MASK != 0,
                    category,
                })
            }
            0x3 => {
                let channel_id = r.read_uuid()?;
                let sender = r.read_uuid()?;
                let data = r.read_byte_array(max)?;
                let sequence_number = r.read_i64()?;
                let flags = r.read_u8()?;
                let category = if flags & HAS_CATEGORY_MASK != 0 {
                    Some(r.read_utf(MAX_CATEGORY_LEN)?)
                } else {
                    None
                };
                Packet::GroupSound(GroupSoundPacket { channel_id, sender, data, sequence_number, category })
            }
            0x4 => {
                let channel_id = r.read_uuid()?;
                let sender = r.read_uuid()?;
                let location = [r.read_f64()?, r.read_f64()?, r.read_f64()?];
                let data = r.read_byte_array(max)?;
                let sequence_number = r.read_i64()?;
                let distance = r.read_f32()?;
                let flags = r.read_u8()?;
                let category = if flags & HAS_CATEGORY_MASK != 0 {
                    Some(r.read_utf(MAX_CATEGORY_LEN)?)
                } else {
                    None
                };
                Packet::LocationSound(LocationSoundPacket {
                    channel_id,
                    sender,
                    location,
                    data,
                    sequence_number,
                    distance,
                    category,
                })
            }
            0x5 => Packet::Authenticate,
            0x6 => Packet::AuthenticateAck { nonce: read_nonce(&mut r)? },
            0x7 => Packet::Ping { id: r.read_uuid()?, timestamp: r.read_i64()? },
            0x8 => Packet::KeepAlive,
            0x9 => Packet::ConnectionCheck { nonce: read_nonce(&mut r)? },
            0xA => Packet::ConnectionCheckAck,
            _ => return Err(DecodeError::InvalidValue("unknown packet id")),
        })
    }
}

fn read_nonce(r: &mut Reader<'_>) -> Result<[u8; NONCE_SIZE], DecodeError> {
    let mut n = [0u8; NONCE_SIZE];
    n.copy_from_slice(r.read_bytes(NONCE_SIZE)?);
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(p: Packet) {
        assert_eq!(Packet::decode(&p.encode()).unwrap(), p);
    }

    #[test]
    fn all_packets_roundtrip() {
        let a = Uuid::from_u64_pair(1, 2);
        let b = Uuid::from_u64_pair(3, 4);
        rt(Packet::Mic(MicPacket { data: vec![1, 2, 3], whispering: true, sequence_number: 42 }));
        rt(Packet::PlayerSound(PlayerSoundPacket {
            channel_id: a, sender: b, data: vec![9; 10], sequence_number: -1,
            distance: 48.0, whispering: true, category: Some("music".into()),
        }));
        rt(Packet::GroupSound(GroupSoundPacket {
            channel_id: a, sender: b, data: vec![], sequence_number: 7, category: None,
        }));
        rt(Packet::LocationSound(LocationSoundPacket {
            channel_id: a, sender: b, location: [1.5, -2.0, 3.25], data: vec![5],
            sequence_number: 1, distance: 12.0, category: None,
        }));
        rt(Packet::Authenticate);
        rt(Packet::AuthenticateAck { nonce: [7; NONCE_SIZE] });
        rt(Packet::Ping { id: a, timestamp: 123 });
        rt(Packet::KeepAlive);
        rt(Packet::ConnectionCheck { nonce: [1; NONCE_SIZE] });
        rt(Packet::ConnectionCheckAck);
    }

    #[test]
    fn rejects_unknown_id_and_oversize() {
        assert!(Packet::decode(&[0x77]).is_err());
        let big = Packet::Mic(MicPacket { data: vec![0; MAX_OPUS_PAYLOAD_SIZE + 1], whispering: false, sequence_number: 0 });
        assert!(Packet::decode(&big.encode()).is_err());
    }
}
