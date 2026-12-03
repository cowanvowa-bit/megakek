//! Simple Voice Chat (26.3) wire protocol and server core in Rust.
//!
//! Port of `voice/common/*`, `net/SecretPacket` and the routing part of
//! `voice/server/Server` from henkelmax/simple-voice-chat (used with permission).

pub mod buf;
pub mod crypto;
pub mod message;
pub mod packets;
pub mod secret_packet;
pub mod server;

pub const SAMPLE_RATE: u32 = 48_000;
/// 20 ms of mono audio at 48 kHz.
pub const FRAME_SIZE: usize = (SAMPLE_RATE as usize / 1000) * 20;
pub const MAX_OPUS_PAYLOAD_SIZE: usize = 1275;
pub const MIN_MTU_SIZE: i32 = 512;
pub const MAX_MTU_SIZE: i32 = 2048;
pub const MAX_VOICE_CHAT_PACKET_SIZE: usize = 2048;
pub const DEFAULT_PORT: u16 = 24454;

/// `ServerConfig.Codec` - the ordinal is what goes over the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    Voip = 0,
    Audio = 1,
    RestrictedLowDelay = 2,
}

impl Codec {
    pub fn from_ordinal(v: u8) -> Option<Self> {
        match v {
            0 => Some(Codec::Voip),
            1 => Some(Codec::Audio),
            2 => Some(Codec::RestrictedLowDelay),
            _ => None,
        }
    }

    /// Value to pass to libopus as OPUS_APPLICATION_*.
    pub fn opus_application(self) -> i32 {
        match self {
            Codec::Voip => 2048,
            Codec::Audio => 2049,
            Codec::RestrictedLowDelay => 2051,
        }
    }
}
