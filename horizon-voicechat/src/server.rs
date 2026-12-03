//! Voice chat UDP server core (port of the routing part of `voice/server/Server`).
//!
//! Everything that needs the game (positions, groups, mute state, sending the
//! `voicechat:secret` payload) goes through the [`Host`] trait, so Horizon's
//! dedicated server can plug in its own world/player types.

use crate::crypto::{random_bytes, random_uuid, Secret};
use crate::message::{frame_to_client, open, parse_to_server, seal};
use crate::packets::{
    GroupSoundPacket, MicPacket, Packet, PlayerSoundPacket, NONCE_SIZE,
};
use crate::{Codec, DEFAULT_PORT, MAX_OPUS_PAYLOAD_SIZE, MAX_VOICE_CHAT_PACKET_SIZE};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const MAX_PACKETS_PER_SECOND: u32 = 100;

#[derive(Clone, Debug)]
pub struct VoiceConfig {
    pub bind_address: String,
    pub port: u16,
    pub max_voice_distance: f64,
    pub whisper_distance: f64,
    /// < 0 means `max_voice_distance + 1`.
    pub broadcast_range: f64,
    pub codec: Codec,
    pub mtu_size: i32,
    pub keep_alive_ms: u64,
    pub groups_enabled: bool,
    pub allow_recording: bool,
    pub voice_host: String,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0".into(),
            port: DEFAULT_PORT,
            max_voice_distance: 48.0,
            whisper_distance: 24.0,
            broadcast_range: -1.0,
            codec: Codec::Voip,
            mtu_size: MAX_OPUS_PAYLOAD_SIZE as i32,
            keep_alive_ms: 1000,
            groups_enabled: true,
            allow_recording: true,
            voice_host: String::new(),
        }
    }
}

/// Game-side integration. All methods may be called from the voice threads.
pub trait Host: Send + Sync + 'static {
    /// Player may send audio (not force-muted / force-disabled).
    fn can_transmit(&self, player: Uuid) -> bool;
    /// Player may receive audio (not disabled / disconnected).
    fn can_receive(&self, player: Uuid) -> bool;
    fn group_of(&self, player: Uuid) -> Option<Uuid>;
    fn group_members(&self, group: Uuid) -> Vec<Uuid>;
    /// Open groups also hear / are heard by proximity audio.
    fn group_is_open(&self, group: Uuid) -> bool;
    /// Isolated groups never receive proximity audio.
    fn group_is_isolated(&self, group: Uuid) -> bool;
    /// Players (excluding `sender`) in the same dimension within `range` blocks.
    fn proximity_recipients(&self, sender: Uuid, range: f64) -> Vec<Uuid>;
    fn on_connected(&self, player: Uuid);
    /// Called on timeout / rate-limit. The host should re-send a fresh secret
    /// (see [`VoiceServer::issue_secret`]) if the player is still online.
    fn on_disconnected(&self, player: Uuid);
}

#[derive(Clone)]
pub struct IssuedSecret {
    pub secret: Secret,
    pub connection_id: Uuid,
}

struct SecretEntry {
    player: Uuid,
    secret: Secret,
    #[allow(dead_code)]
    authenticated: bool,
}

#[derive(Clone)]
struct Connection {
    player: Uuid,
    secret: Secret,
    addr: SocketAddr,
    last_keep_alive: Instant,
}

pub struct VoiceServer<H: Host> {
    socket: UdpSocket,
    cfg: VoiceConfig,
    host: H,
    nonce_key: [u8; 32],
    secrets: Mutex<HashMap<Uuid, SecretEntry>>, // by connection id
    conns: Mutex<HashMap<Uuid, Connection>>,    // by player
    rate: Mutex<HashMap<Uuid, (Instant, u32)>>,
}

type HmacSha256 = Hmac<Sha256>;

impl<H: Host> VoiceServer<H> {
    pub fn bind(cfg: VoiceConfig, host: H) -> io::Result<Arc<Self>> {
        let socket = UdpSocket::bind((cfg.bind_address.as_str(), cfg.port))?;
        Ok(Arc::new(Self {
            socket,
            cfg,
            host,
            nonce_key: random_bytes::<32>(),
            secrets: Mutex::new(HashMap::new()),
            conns: Mutex::new(HashMap::new()),
            rate: Mutex::new(HashMap::new()),
        }))
    }

    pub fn local_port(&self) -> u16 {
        self.socket.local_addr().map(|a| a.port()).unwrap_or(self.cfg.port)
    }

    pub fn config(&self) -> &VoiceConfig {
        &self.cfg
    }

    /// Creates a fresh secret + connection id for a player (replaces any old one).
    /// Send the result to the client as a `voicechat:secret` payload.
    pub fn issue_secret(&self, player: Uuid) -> IssuedSecret {
        let secret = Secret::generate();
        let connection_id = random_uuid();
        let mut secrets = self.secrets.lock().unwrap();
        secrets.retain(|_, e| e.player != player);
        secrets.insert(
            connection_id,
            SecretEntry { player, secret: secret.clone(), authenticated: false },
        );
        IssuedSecret { secret, connection_id }
    }

    pub fn disconnect_player(&self, player: Uuid) {
        self.conns.lock().unwrap().remove(&player);
        self.secrets.lock().unwrap().retain(|_, e| e.player != player);
        self.rate.lock().unwrap().remove(&player);
    }

    /// Blocking receive loop; also spawns the keep-alive thread.
    pub fn run(self: &Arc<Self>) -> io::Result<()> {
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("VoiceChatKeepAlive".into())
            .spawn(move || me.keep_alive_loop())?;

        let mut buf = vec![0u8; MAX_VOICE_CHAT_PACKET_SIZE + 64];
        loop {
            let (n, addr) = self.socket.recv_from(&mut buf)?;
            self.handle_datagram(&buf[..n], addr);
        }
    }

    fn keep_alive_loop(&self) {
        let interval = Duration::from_millis(self.cfg.keep_alive_ms);
        loop {
            std::thread::sleep(interval);
            let now = Instant::now();
            let timeout = interval * 10;

            let (timed_out, alive): (Vec<Connection>, Vec<Connection>) = {
                let conns = self.conns.lock().unwrap();
                conns
                    .values()
                    .cloned()
                    .partition(|c| now.duration_since(c.last_keep_alive) >= timeout)
            };

            for c in timed_out {
                self.conns.lock().unwrap().remove(&c.player);
                self.secrets.lock().unwrap().retain(|_, e| e.player != c.player);
                self.host.on_disconnected(c.player);
            }
            for c in alive {
                self.send(&c.secret, c.addr, &Packet::KeepAlive);
            }
        }
    }

    fn handle_datagram(&self, data: &[u8], addr: SocketAddr) {
        let Ok((connection_id, payload)) = parse_to_server(data) else { return };

        let (player, secret) = {
            let secrets = self.secrets.lock().unwrap();
            match secrets.get(&connection_id) {
                Some(e) => (e.player, e.secret.clone()),
                None => return, // unknown connection: no secret, ignore
            }
        };

        let Ok(packet) = open(&payload, &secret) else { return };

        match packet {
            Packet::Authenticate => {
                let nonce = self.create_nonce(connection_id, addr);
                self.send(&secret, addr, &Packet::AuthenticateAck { nonce });
                if let Some(e) = self.secrets.lock().unwrap().get_mut(&connection_id) {
                    e.authenticated = true;
                }
            }
            Packet::ConnectionCheck { nonce } => {
                let expected = self.create_nonce(connection_id, addr);
                if !ct_eq(&expected, &nonce) {
                    return;
                }
                let existing = self.conns.lock().unwrap().get(&player).cloned();
                if let Some(c) = existing {
                    if c.addr == addr {
                        self.send(&secret, addr, &Packet::ConnectionCheckAck);
                    }
                    return;
                }
                self.conns.lock().unwrap().insert(
                    player,
                    Connection { player, secret: secret.clone(), addr, last_keep_alive: Instant::now() },
                );
                self.host.on_connected(player);
                self.send(&secret, addr, &Packet::ConnectionCheckAck);
            }
            other => {
                // Everything else must come from the validated address of a validated connection.
                let ok = self
                    .conns
                    .lock()
                    .unwrap()
                    .get(&player)
                    .map(|c| c.addr == addr)
                    .unwrap_or(false);
                if !ok {
                    return;
                }
                if !self.allow_rate(player) {
                    // Exceeded rate limit: drop connection and secret.
                    self.disconnect_player(player);
                    self.host.on_disconnected(player);
                    return;
                }
                match other {
                    Packet::Mic(mic) => self.on_mic(player, mic),
                    Packet::KeepAlive => {
                        if let Some(c) = self.conns.lock().unwrap().get_mut(&player) {
                            c.last_keep_alive = Instant::now();
                        }
                    }
                    _ => {} // Ping/pong handled by the debug/ping layer (not ported yet)
                }
            }
        }
    }

    fn on_mic(&self, sender: Uuid, mic: MicPacket) {
        if !self.host.can_transmit(sender) {
            return;
        }
        let group = self.host.group_of(sender);

        if let Some(g) = group {
            let pkt = Packet::GroupSound(GroupSoundPacket {
                channel_id: sender,
                sender,
                data: mic.data.clone(),
                sequence_number: mic.sequence_number,
                category: None,
            });
            for member in self.host.group_members(g) {
                if member != sender {
                    self.send_to_player(member, &pkt);
                }
            }
            if !self.host.group_is_open(g) {
                return;
            }
        }

        let distance = if mic.whispering { self.cfg.whisper_distance } else { self.cfg.max_voice_distance };
        let range = self.broadcast_range(distance);
        let pkt = Packet::PlayerSound(PlayerSoundPacket {
            channel_id: sender,
            sender,
            data: mic.data,
            sequence_number: mic.sequence_number,
            distance: distance as f32,
            whispering: mic.whispering,
            category: None,
        });

        for receiver in self.host.proximity_recipients(sender, range) {
            let rg = self.host.group_of(receiver);
            if rg.is_some() && rg == group {
                continue; // already got it as group audio
            }
            if let Some(g) = rg {
                if self.host.group_is_isolated(g) {
                    continue;
                }
            }
            self.send_to_player(receiver, &pkt);
        }
    }

    fn broadcast_range(&self, min_range: f64) -> f64 {
        let r = if self.cfg.broadcast_range < 0.0 {
            self.cfg.max_voice_distance + 1.0
        } else {
            self.cfg.broadcast_range
        };
        r.max(min_range)
    }

    fn send_to_player(&self, player: Uuid, packet: &Packet) {
        if !self.host.can_receive(player) {
            return;
        }
        let conn = self.conns.lock().unwrap().get(&player).cloned();
        if let Some(c) = conn {
            self.send(&c.secret, c.addr, packet);
        }
    }

    fn send(&self, secret: &Secret, addr: SocketAddr, packet: &Packet) {
        let datagram = frame_to_client(&seal(packet, secret));
        let _ = self.socket.send_to(&datagram, addr);
    }

    fn allow_rate(&self, player: Uuid) -> bool {
        let mut rate = self.rate.lock().unwrap();
        let now = Instant::now();
        let e = rate.entry(player).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(1) {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= MAX_PACKETS_PER_SECOND
    }

    /// HMAC-SHA256(connection_id || ip || port), truncated to 16 bytes.
    /// Proves the client can receive packets at the address it sends from.
    fn create_nonce(&self, connection_id: Uuid, addr: SocketAddr) -> [u8; NONCE_SIZE] {
        let mut mac = HmacSha256::new_from_slice(&self.nonce_key).expect("HMAC accepts any key length");
        mac.update(connection_id.as_bytes());
        match addr.ip() {
            IpAddr::V4(ip) => mac.update(&ip.octets()),
            IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
                Some(v4) => mac.update(&v4.octets()),
                None => mac.update(&ip.octets()),
            },
        }
        mac.update(&(addr.port() as i32).to_be_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; NONCE_SIZE];
        out.copy_from_slice(&full[..NONCE_SIZE]);
        out
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
