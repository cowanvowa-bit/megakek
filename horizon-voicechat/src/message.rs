//! UDP framing, ported from `NetworkMessage`.
//!
//! client -> server: 0xFF | connection_id (UUID) | byteArray(encrypted)
//! server -> client: 0xFF | byteArray(encrypted)
//! encrypted = Secret.encrypt(type_id | body)

use crate::buf::{DecodeError, Reader, Writer};
use crate::crypto::Secret;
use crate::packets::Packet;
use crate::MAX_VOICE_CHAT_PACKET_SIZE;
use uuid::Uuid;

pub const MAGIC_BYTE: u8 = 0xFF;

#[derive(Debug)]
pub enum MessageError {
    BadMagic,
    Decode(DecodeError),
    Decrypt,
}

impl From<DecodeError> for MessageError {
    fn from(e: DecodeError) -> Self {
        MessageError::Decode(e)
    }
}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MessageError::BadMagic => write!(f, "bad magic byte"),
            MessageError::Decode(e) => write!(f, "{e}"),
            MessageError::Decrypt => write!(f, "decryption failed"),
        }
    }
}

impl std::error::Error for MessageError {}

/// Encrypts a packet for the wire (the inner `byteArray` payload).
pub fn seal(packet: &Packet, secret: &Secret) -> Vec<u8> {
    secret.encrypt(&packet.encode())
}

/// Decrypts and decodes an inner payload.
pub fn open(payload: &[u8], secret: &Secret) -> Result<Packet, MessageError> {
    let plain = secret.decrypt(payload).map_err(|_| MessageError::Decrypt)?;
    Ok(Packet::decode(&plain)?)
}

/// Server -> client datagram.
pub fn frame_to_client(payload: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u8(MAGIC_BYTE);
    w.write_byte_array(payload);
    w.into_bytes()
}

/// Client -> server datagram.
pub fn frame_to_server(connection_id: Uuid, payload: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u8(MAGIC_BYTE);
    w.write_uuid(connection_id);
    w.write_byte_array(payload);
    w.into_bytes()
}

/// Parses a client -> server datagram into (connection_id, encrypted payload).
pub fn parse_to_server(data: &[u8]) -> Result<(Uuid, Vec<u8>), MessageError> {
    let mut r = Reader::new(data);
    if r.read_u8()? != MAGIC_BYTE {
        return Err(MessageError::BadMagic);
    }
    let id = r.read_uuid()?;
    let payload = r.read_byte_array(MAX_VOICE_CHAT_PACKET_SIZE)?;
    Ok((id, payload))
}

/// Parses a server -> client datagram into the encrypted payload.
pub fn parse_to_client(data: &[u8]) -> Result<Vec<u8>, MessageError> {
    let mut r = Reader::new(data);
    if r.read_u8()? != MAGIC_BYTE {
        return Err(MessageError::BadMagic);
    }
    Ok(r.read_byte_array(MAX_VOICE_CHAT_PACKET_SIZE)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::MicPacket;

    #[test]
    fn client_to_server_roundtrip() {
        let secret = Secret::generate();
        let cid = Uuid::from_u64_pair(5, 6);
        let pkt = Packet::Mic(MicPacket { data: vec![1, 2, 3], whispering: false, sequence_number: 1 });
        let datagram = frame_to_server(cid, &seal(&pkt, &secret));
        let (id, payload) = parse_to_server(&datagram).unwrap();
        assert_eq!(id, cid);
        assert_eq!(open(&payload, &secret).unwrap(), pkt);
    }

    #[test]
    fn server_to_client_roundtrip() {
        let secret = Secret::generate();
        let pkt = Packet::KeepAlive;
        let datagram = frame_to_client(&seal(&pkt, &secret));
        assert_eq!(open(&parse_to_client(&datagram).unwrap(), &secret).unwrap(), pkt);
    }

    #[test]
    fn bad_magic() {
        assert!(matches!(parse_to_client(&[0x00, 0x00]), Err(MessageError::BadMagic)));
    }
}
