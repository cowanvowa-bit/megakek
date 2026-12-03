//! `voicechat:secret` custom-payload sent over the normal Minecraft connection
//! (port of `net/SecretPacket`). It tells the client where and how to connect.

use crate::buf::{DecodeError, Reader, Writer};
use crate::crypto::{Secret, SECRET_SIZE};
use crate::{Codec, MAX_MTU_SIZE, MIN_MTU_SIZE};
use uuid::Uuid;

pub const CHANNEL: &str = "voicechat:secret";

#[derive(Clone, Debug)]
pub struct SecretPacket {
    pub secret: Secret,
    pub connection_id: Uuid,
    pub server_port: i32,
    pub player_uuid: Uuid,
    pub codec: Codec,
    pub mtu_size: i32,
    pub voice_chat_distance: f64,
    pub keep_alive: i32,
    pub groups_enabled: bool,
    pub voice_host: String,
    pub allow_recording: bool,
}

impl SecretPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.write_bytes(self.secret.as_bytes());
        w.write_uuid(self.connection_id);
        w.write_i32(self.server_port);
        w.write_uuid(self.player_uuid);
        w.write_u8(self.codec as u8);
        w.write_i32(self.mtu_size);
        w.write_f64(self.voice_chat_distance);
        w.write_i32(self.keep_alive);
        w.write_bool(self.groups_enabled);
        w.write_utf(&self.voice_host);
        w.write_bool(self.allow_recording);
        w.into_bytes()
    }

    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(data);
        let mut s = [0u8; SECRET_SIZE];
        s.copy_from_slice(r.read_bytes(SECRET_SIZE)?);
        Ok(Self {
            secret: Secret::from_bytes(s),
            connection_id: r.read_uuid()?,
            server_port: r.read_i32()?,
            player_uuid: r.read_uuid()?,
            codec: Codec::from_ordinal(r.read_u8()?).ok_or(DecodeError::InvalidValue("codec"))?,
            mtu_size: r.read_i32()?.clamp(MIN_MTU_SIZE, MAX_MTU_SIZE),
            voice_chat_distance: r.read_f64()?,
            keep_alive: r.read_i32()?,
            groups_enabled: r.read_bool()?,
            voice_host: r.read_utf(32767)?,
            allow_recording: r.read_bool()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let p = SecretPacket {
            secret: Secret::generate(),
            connection_id: Uuid::from_u64_pair(1, 2),
            server_port: 24454,
            player_uuid: Uuid::from_u64_pair(3, 4),
            codec: Codec::Audio,
            mtu_size: 1275,
            voice_chat_distance: 48.0,
            keep_alive: 1000,
            groups_enabled: true,
            voice_host: "example.com:24454".into(),
            allow_recording: false,
        };
        let d = SecretPacket::decode(&p.encode()).unwrap();
        assert_eq!(d.secret, p.secret);
        assert_eq!(d.connection_id, p.connection_id);
        assert_eq!(d.codec, Codec::Audio);
        assert_eq!(d.voice_host, p.voice_host);
        assert_eq!(d.mtu_size, 1275);
    }
}
