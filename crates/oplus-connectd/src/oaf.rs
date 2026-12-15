use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha512;
use std::collections::HashMap;

/// OAF reserved session IDs (verified from macOS `ServiceDiscoveryManager::createReservedSession` & ColorOS 17 `AFSessionDetails`).
pub mod session_id {
    pub const SESSION_MGMT: u16 = 1;
    pub const CAPEX: u16 = 2;
    pub const RESERVED_3: u16 = 3;
    pub const DATABUS_8: u16 = 8;
    pub const DATABUS_9: u16 = 9;
}

/// OAF Transport Layer fragment modes (bits 0..2 of TL byte 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragMode {
    Unfragmented = 0,
    First = 1,
    Middle = 2,
    Last = 3,
}

impl FragMode {
    pub fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Unfragmented,
            1 => Self::First,
            2 => Self::Middle,
            _ => Self::Last,
        }
    }
}

/// OAF Transport Layer header (2 bytes when `TLMode == 0`, 4 bytes when `seq_num` enabled).
/// Recovered from `ProtocolFrameUtils` (`Le9/c;->y`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlHeader {
    pub frame_type: u8, // 0 = DATA, 1 = ACK
    pub session_id: u16, // 10-bit session ID (0..=1023)
    pub frag_mode: FragMode,
    pub seq_num: Option<u16>,
}

impl TlHeader {
    pub fn data(session_id: u16) -> Self {
        Self {
            frame_type: 0,
            session_id,
            frag_mode: FragMode::Unfragmented,
            seq_num: None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let b0 = ((self.frame_type & 0x01) << 4) | (((self.session_id >> 6) & 0x0F) as u8);
        let b1 = (((self.session_id & 0x3F) as u8) << 2) | (self.frag_mode as u8 & 0x03);
        let mut out = Vec::with_capacity(if self.seq_num.is_some() { 4 } else { 2 });
        out.push(b0);
        out.push(b1);
        if let Some(seq) = self.seq_num {
            out.extend_from_slice(&seq.to_be_bytes());
        }
        out
    }

    pub fn decode(data: &[u8], has_seq_num: bool) -> Result<(Self, usize)> {
        let hdr_len = if has_seq_num { 4 } else { 2 };
        if data.len() < hdr_len {
            bail!("TL header too short: {}B", data.len());
        }
        let b0 = data[0];
        let b1 = data[1];
        let frame_type = (b0 >> 4) & 0x01;
        let session_id = (((b0 & 0x0F) as u16) << 6) | (((b1 >> 2) & 0x3F) as u16);
        let frag_mode = FragMode::from_bits(b1 & 0x03);
        let seq_num = if has_seq_num {
            Some(u16::from_be_bytes([data[2], data[3]]))
        } else {
            None
        };
        Ok((
            Self {
                frame_type,
                session_id,
                frag_mode,
                seq_num,
            },
            hdr_len,
        ))
    }
}

/// Reassembles fragmented OAF Transport Layer payloads per `session_id`.
#[derive(Default)]
pub struct TlReassembler {
    buffers: HashMap<u16, Vec<u8>>,
}

impl TlReassembler {
    pub fn push(&mut self, hdr: TlHeader, body: &[u8]) -> Option<Vec<u8>> {
        match hdr.frag_mode {
            FragMode::Unfragmented => Some(body.to_vec()),
            FragMode::First => {
                self.buffers.insert(hdr.session_id, body.to_vec());
                None
            }
            FragMode::Middle => {
                if let Some(buf) = self.buffers.get_mut(&hdr.session_id) {
                    buf.extend_from_slice(body);
                }
                None
            }
            FragMode::Last => {
                if let Some(mut buf) = self.buffers.remove(&hdr.session_id) {
                    buf.extend_from_slice(body);
                    Some(buf)
                } else {
                    Some(body.to_vec())
                }
            }
        }
    }
}

/// CRC-16/ARC (poly 0xA001, init 0x0000) matching `Llg/e;->b`.
pub fn crc16_arc(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Wrap an OAF payload in a 2-byte big-endian length prefix (no CRC-16).
pub fn frame_tcp(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Maximum payload bytes per OAF Transport Layer frame before fragmenting into First/Middle/Last.
const OAF_TL_MAX_CHUNK: usize = 15_000;

/// Wrap a session payload in one or more (2-byte BE TCP len + 2-byte TL header + chunk) frames.
/// Automatically fragments payloads larger than `OAF_TL_MAX_CHUNK` using `First`/`Middle`/`Last`.
pub fn frame_tl_data(session_id: u16, session_payload: &[u8]) -> Vec<u8> {
    if session_payload.len() <= OAF_TL_MAX_CHUNK {
        let hdr = TlHeader::data(session_id).encode();
        let mut inner = Vec::with_capacity(hdr.len() + session_payload.len());
        inner.extend_from_slice(&hdr);
        inner.extend_from_slice(session_payload);
        return frame_tcp(&inner);
    }

    let chunks: Vec<&[u8]> = session_payload.chunks(OAF_TL_MAX_CHUNK).collect();
    let total_chunks = chunks.len();
    let mut out = Vec::with_capacity(session_payload.len() + total_chunks * 4);
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let frag_mode = if idx == 0 {
            FragMode::First
        } else if idx + 1 == total_chunks {
            FragMode::Last
        } else {
            FragMode::Middle
        };
        let hdr = TlHeader {
            frame_type: 0,
            session_id,
            frag_mode,
            seq_num: None,
        }
        .encode();
        let mut inner = Vec::with_capacity(hdr.len() + chunk.len());
        inner.extend_from_slice(&hdr);
        inner.extend_from_slice(chunk);
        out.extend_from_slice(&frame_tcp(&inner));
    }
    out
}

/// Build the server-side OAF `EPI_OFFER` packet (`MsgType = 1`, `ProtocolVersion = 10`).
pub fn build_epi_offer(peer_id_36: &str, friendly_name: &str, service_count: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.push(0x01); // MsgType = EPI_OFFER (1)
    body.extend_from_slice(&10u16.to_be_bytes()); // ProtocolVersion = 10
    let mut peer_bytes = [b'0'; 36];
    let src = peer_id_36.as_bytes();
    let copy_len = src.len().min(36);
    peer_bytes[..copy_len].copy_from_slice(&src[..copy_len]);
    body.extend_from_slice(&peer_bytes);
    body.push(0x00); // SapLayerModes = 0x00 (TLMode=0, CLMode=0)

    // 11 feature parameters matching ColorOS 17 EPI_ANSWER schema
    body.push(11u8);
    body.extend_from_slice(&[0x01, 0x00]); // key 0x01: CRC disabled (0)
    body.extend_from_slice(&[0x02, 0x00, 0x00, 0x02, 0xff, 0xf5]); // key 0x02: max APDU size
    body.extend_from_slice(&[0x03, 0x03, 0xfe]); // key 0x03: 1022
    body.extend_from_slice(&[0x04, 0x27, 0x10]); // key 0x04: 10000
    body.extend_from_slice(&[0x05, 0x00, 0x0a]); // key 0x05: 10
    let prod = b"MacBookPro";
    body.push(0x06);
    body.push(prod.len() as u8);
    body.extend_from_slice(prod);
    let vendor = b"Apple";
    body.push(0x07);
    body.push(vendor.len() as u8);
    body.extend_from_slice(vendor);
    let fname = friendly_name.as_bytes();
    body.push(0x08);
    body.push(fname.len() as u8);
    body.extend_from_slice(fname);
    body.extend_from_slice(&[0x0a, 0x0b]); // key 0x0a: DeviceType = 11 (MACBOOK)
    body.extend_from_slice(&[0x0b, 0x01]); // key 0x0b: CompressionBit = 1
    body.extend_from_slice(&[0x0c, service_count]); // key 0x0c: ServiceProfileCount

    frame_tcp(&body)
}

#[derive(Debug, Clone)]
pub struct KscAuthRequest {
    pub version: u8,
    pub qc: [u8; 8],
    pub tc: i64,
    pub rc: [u8; 8],
    pub device_id: [u8; 6],
    pub ksc_alias: [u8; 6],
}

impl KscAuthRequest {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        if payload.len() < 38 || payload[0] != 0x10 {
            bail!("Not a KSC AuthRequest (len={}, b0=0x{:02x})", payload.len(), payload.first().copied().unwrap_or(0));
        }
        Ok(Self {
            version: payload[1],
            qc: payload[2..10].try_into()?,
            tc: i64::from_be_bytes(payload[10..18].try_into()?),
            rc: payload[18..26].try_into()?,
            device_id: payload[26..32].try_into()?,
            ksc_alias: payload[32..38].try_into()?,
        })
    }
}

/// Compute `Rs = HMAC-SHA512(ksc, qc || qs || ts_le64)[0..8]` and build the 29B TCP-framed `AuthResponse`.
pub fn build_ksc_auth_response(req: &KscAuthRequest, ksc: &[u8]) -> (Vec<u8>, [u8; 8], i64, [u8; 8]) {
    let mut qs = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut qs);
    let ts = req.tc.wrapping_add(1);
    let rs = compute_ksc_rs(ksc, &req.qc, &qs, ts);

    let mut body = Vec::with_capacity(27);
    body.push(0x11); // AuthResponse
    body.push(req.version); // version 2
    body.push(0x00); // status = OK
    body.extend_from_slice(&qs);
    body.extend_from_slice(&ts.to_be_bytes());
    body.extend_from_slice(&rs);

    (frame_tcp(&body), qs, ts, rs)
}

pub fn compute_ksc_rs(ksc: &[u8], qc: &[u8; 8], qs: &[u8; 8], ts: i64) -> [u8; 8] {
    let mut mix = [0u8; 24];
    mix[0..8].copy_from_slice(qc);
    mix[8..16].copy_from_slice(qs);
    mix[16..24].copy_from_slice(&ts.to_le_bytes());

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(ksc).expect("HMAC accepts any key size");
    mac.update(&mix);
    let full = mac.finalize().into_bytes();
    let mut rs = [0u8; 8];
    rs.copy_from_slice(&full[0..8]);
    rs
}

#[derive(Debug, Clone)]
pub struct KscAuthConfirm {
    pub version: u8,
    pub status: u8,
    pub rc2: [u8; 8],
}

impl KscAuthConfirm {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        if payload.len() < 11 || payload[0] != 0x12 {
            bail!("Not a KSC AuthConfirm");
        }
        Ok(Self {
            version: payload[1],
            status: payload[2],
            rc2: payload[3..11].try_into()?,
        })
    }
}

/// Capex (Capability / Service Discovery) messages on `sessionId = 1`.
pub mod capex {
    use super::*;

    pub const MSG_QUERY: u8 = 1;
    pub const MSG_RESPONSE: u8 = 2;
    pub const MSG_INCREMENTAL_UPDATE: u8 = 3;
    pub const MSG_CONFIRM: u8 = 4;

    /// Initial sync query type (`2` in macOS `ServiceDiscoveryManager::sendCapexSyncQueryMessage`).
    pub const QUERY_TYPE_SYNC_ALL: u8 = 2;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ServiceProfile {
        pub agent_id: u16,
        pub profile_id: String,
        pub version: u16,
        pub role: u8,
        pub timeout: u16,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AppServices {
        pub app_id: String,
        pub app_name: String,
        pub profiles: Vec<ServiceProfile>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CapexMsg {
        Query {
            query_type: u8,
            checksum: Option<u32>,
            profile_ids: Vec<String>,
        },
        Response {
            query_type: u8,
            checksum: Option<u32>,
            apps: Vec<AppServices>,
        },
        Confirm {
            confirm_id: u16,
            status: u8,
        },
        Unknown {
            msg_type: u8,
            raw: Vec<u8>,
        },
    }

    fn has_checksum(query_type: u8) -> bool {
        query_type == 2 || query_type == 3
    }

    fn read_semi_str(data: &[u8], pos: &mut usize) -> Result<String> {
        let start = *pos;
        let rel_end = data[start..]
            .iter()
            .position(|&b| b == b';')
            .ok_or_else(|| anyhow!("Missing ';' terminator at offset {start}"))?;
        let s = String::from_utf8_lossy(&data[start..start + rel_end]).into_owned();
        *pos = start + rel_end + 1;
        Ok(s)
    }

    /// Build a Capex Sync Query (`msg_type=1, query_type=2, checksum=0, profile_ids...`).
    pub fn build_sync_query(profile_ids: &[&str]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.push(MSG_QUERY);
        out.push(QUERY_TYPE_SYNC_ALL);
        out.extend_from_slice(&0u32.to_be_bytes()); // checksum = 0
        out.push(profile_ids.len() as u8);
        for pid in profile_ids {
            out.extend_from_slice(pid.as_bytes());
            out.push(b';');
        }
        out
    }

    /// Build a Capex Response (`msg_type=2`) advertising our PC apps/profiles.
    pub fn build_response(query_type: u8, checksum: u32, apps: &[AppServices]) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.push(MSG_RESPONSE);
        out.push(query_type);
        if has_checksum(query_type) {
            out.extend_from_slice(&checksum.to_be_bytes());
        }
        out.extend_from_slice(&(apps.len() as u16).to_be_bytes());
        for app in apps {
            out.extend_from_slice(app.app_id.as_bytes());
            out.push(b';');
            out.extend_from_slice(app.app_name.as_bytes());
            out.push(b';');
            out.extend_from_slice(&(app.profiles.len() as u16).to_be_bytes());
            for prof in &app.profiles {
                out.extend_from_slice(&prof.agent_id.to_be_bytes());
                out.extend_from_slice(prof.profile_id.as_bytes());
                out.push(b';');
                out.extend_from_slice(&prof.version.to_be_bytes());
                out.push(prof.role);
                out.extend_from_slice(&prof.timeout.to_be_bytes());
            }
        }
        out
    }

    /// Build a Capex Confirm (`msg_type=4, confirm_id, status=0`).
    pub fn build_confirm(confirm_id: u16, status: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(4);
        out.push(MSG_CONFIRM);
        out.extend_from_slice(&confirm_id.to_be_bytes());
        out.push(status);
        out
    }

    pub fn parse(data: &[u8]) -> Result<CapexMsg> {
        if data.is_empty() {
            bail!("Empty Capex payload");
        }
        let msg_type = data[0];
        let mut pos = 1usize;
        match msg_type {
            MSG_QUERY => {
                if data.len() < 3 {
                    bail!("Capex Query too short");
                }
                let query_type = data[pos];
                pos += 1;
                let checksum = if has_checksum(query_type) {
                    if pos + 4 > data.len() {
                        bail!("Capex Query truncated checksum");
                    }
                    let c = u32::from_be_bytes(data[pos..pos + 4].try_into()?);
                    pos += 4;
                    Some(c)
                } else {
                    None
                };
                if pos >= data.len() {
                    bail!("Capex Query missing profile_count");
                }
                let count = data[pos] as usize;
                pos += 1;
                let mut profile_ids = Vec::with_capacity(count);
                for _ in 0..count {
                    if pos >= data.len() {
                        break;
                    }
                    profile_ids.push(read_semi_str(data, &mut pos)?);
                }
                Ok(CapexMsg::Query {
                    query_type,
                    checksum,
                    profile_ids,
                })
            }
            MSG_RESPONSE => {
                if data.len() < 4 {
                    bail!("Capex Response too short");
                }
                let query_type = data[pos];
                pos += 1;
                let checksum = if has_checksum(query_type) {
                    if pos + 4 > data.len() {
                        bail!("Capex Response truncated checksum");
                    }
                    let c = u32::from_be_bytes(data[pos..pos + 4].try_into()?);
                    pos += 4;
                    Some(c)
                } else {
                    None
                };
                if pos + 2 > data.len() {
                    bail!("Capex Response missing app_count");
                }
                let app_count = u16::from_be_bytes(data[pos..pos + 2].try_into()?) as usize;
                pos += 2;
                let mut apps = Vec::with_capacity(app_count);
                for _ in 0..app_count {
                    let app_id = read_semi_str(data, &mut pos)?;
                    let app_name = read_semi_str(data, &mut pos)?;
                    if pos + 2 > data.len() {
                        break;
                    }
                    let prof_count = u16::from_be_bytes(data[pos..pos + 2].try_into()?) as usize;
                    pos += 2;
                    let mut profiles = Vec::with_capacity(prof_count);
                    for _ in 0..prof_count {
                        if pos + 2 > data.len() {
                            break;
                        }
                        let agent_id = u16::from_be_bytes(data[pos..pos + 2].try_into()?);
                        pos += 2;
                        let profile_id = read_semi_str(data, &mut pos)?;
                        if pos + 5 > data.len() {
                            break;
                        }
                        let version = u16::from_be_bytes(data[pos..pos + 2].try_into()?);
                        pos += 2;
                        let role = data[pos];
                        pos += 1;
                        let timeout = u16::from_be_bytes(data[pos..pos + 2].try_into()?);
                        pos += 2;
                        profiles.push(ServiceProfile {
                            agent_id,
                            profile_id,
                            version,
                            role,
                            timeout,
                        });
                    }
                    apps.push(AppServices {
                        app_id,
                        app_name,
                        profiles,
                    });
                }
                Ok(CapexMsg::Response {
                    query_type,
                    checksum,
                    apps,
                })
            }
            MSG_CONFIRM => {
                if data.len() < 4 {
                    bail!("Capex Confirm too short");
                }
                let confirm_id = u16::from_be_bytes([data[1], data[2]]);
                let status = data[3];
                Ok(CapexMsg::Confirm { confirm_id, status })
            }
            _ => Ok(CapexMsg::Unknown {
                msg_type,
                raw: data.to_vec(),
            }),
        }
    }
}

/// OAF Session Management (`sessionId = 2`) — recovered from `SessionProtoHdr` in macOS `O+Connect Service`.
pub mod session_mgmt {
    use super::*;

    pub const MSG_CREATE_SERVICE_REQ: u8 = 1;
    pub const MSG_CREATE_SERVICE_REPLY: u8 = 2;
    pub const MSG_AGENT_AUTH_REQ: u8 = 5;
    pub const MSG_AGENT_AUTH_RESP: u8 = 6;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AgentAuthRequest {
        pub remote_agent_id: u16,
        pub local_agent_id: u16,
        pub profile_id: String,
    }

    impl AgentAuthRequest {
        pub fn parse(data: &[u8]) -> Result<Self> {
            if data.len() < 6 || data[0] != MSG_AGENT_AUTH_REQ {
                bail!("Not an AgentAuthRequest");
            }
            let remote_agent_id = u16::from_be_bytes([data[1], data[2]]);
            let local_agent_id = u16::from_be_bytes([data[3], data[4]]);
            let semi = data[5..]
                .iter()
                .position(|&b| b == b';')
                .ok_or_else(|| anyhow!("Missing ';' in AgentAuthRequest"))?;
            let profile_id = String::from_utf8_lossy(&data[5..5 + semi]).into_owned();
            Ok(Self {
                remote_agent_id,
                local_agent_id,
                profile_id,
            })
        }
    }

    /// Build `AgentAuthenticateResponse` (`msg_type=6`) replying to `msg_type=5`.
    /// Swaps agent IDs per ColorOS `SessionManager` (`v0.a = v2.e`, `v0.e = v2.a`) and appends
    /// the 4-byte auth header `[status=0, auth_type=1, cert_len_be16]` + optional cert bytes.
    pub fn build_agent_auth_response(req: &AgentAuthRequest, cert: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + req.profile_id.len() + cert.len());
        out.push(MSG_AGENT_AUTH_RESP);
        out.extend_from_slice(&req.local_agent_id.to_be_bytes());
        out.extend_from_slice(&req.remote_agent_id.to_be_bytes());
        out.extend_from_slice(req.profile_id.as_bytes());
        out.push(b';');
        out.push(0x00); // status = OK
        out.push(0x01); // authType = 1
        out.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        out.extend_from_slice(cert);
        out
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CreateServiceRequest {
        pub msg_type: u8,
        pub peer_agent_id: u16,
        pub local_agent_id: u16,
        pub profile_id: String,
        pub session_ids: Vec<u16>,
        pub channel_ids: Vec<u16>,
    }

    impl CreateServiceRequest {
        pub fn parse(data: &[u8]) -> Result<Self> {
            if data.len() < 8 {
                bail!("CreateServiceRequest too short: {}B", data.len());
            }
            let msg_type = data[0];
            if msg_type != MSG_CREATE_SERVICE_REQ {
                bail!("Not a CreateServiceRequest (msg_type={msg_type})");
            }
            let peer_agent_id = u16::from_be_bytes([data[1], data[2]]);
            let local_agent_id = u16::from_be_bytes([data[3], data[4]]);
            let semi = data[5..]
                .iter()
                .position(|&b| b == b';')
                .ok_or_else(|| anyhow!("Missing ';' in CreateServiceRequest profile_id"))?;
            let profile_id = String::from_utf8_lossy(&data[5..5 + semi]).into_owned();
            let mut pos = 5 + semi + 1;
            if pos + 2 > data.len() {
                bail!("Truncated channel_count in CreateServiceRequest");
            }
            let count = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if pos + count * 4 > data.len() {
                bail!("Truncated session/channel arrays in CreateServiceRequest");
            }
            let mut session_ids = Vec::with_capacity(count);
            for _ in 0..count {
                session_ids.push(u16::from_be_bytes([data[pos], data[pos + 1]]));
                pos += 2;
            }
            let mut channel_ids = Vec::with_capacity(count);
            for _ in 0..count {
                channel_ids.push(u16::from_be_bytes([data[pos], data[pos + 1]]));
                pos += 2;
            }
            Ok(Self {
                msg_type,
                peer_agent_id,
                local_agent_id,
                profile_id,
                session_ids,
                channel_ids,
            })
        }
    }

    /// Build a `CreateServiceReply` (`msg_type=2, status=0` = accept) matching `SessionProtoHdr::storeCreateServiceReply`.
    pub fn build_create_service_reply(
        local_agent_id: u16,
        peer_agent_id: u16,
        profile_id: &str,
        status: u8,
        session_ids: &[u16],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + profile_id.len() + session_ids.len() * 2);
        out.push(MSG_CREATE_SERVICE_REPLY);
        out.extend_from_slice(&local_agent_id.to_be_bytes());
        out.extend_from_slice(&peer_agent_id.to_be_bytes());
        out.extend_from_slice(profile_id.as_bytes());
        out.push(b';');
        out.push(status);
        out.extend_from_slice(&(session_ids.len() as u16).to_be_bytes());
        for &sid in session_ids {
            out.extend_from_slice(&sid.to_be_bytes());
        }
        out
    }

    /// Build a `CreateServiceRequest` (`msg_type=1`) to open an OAF service channel on the phone
    /// (e.g., `app:oshare.mac.agent` with `peer_agent_id=10342`, channels `[104, 110]`).
    ///
    /// Note: ColorOS `SessionManager.parseServiceConnectionRequest` reads the **Acceptor**
    /// (`peer_agent_id`) as the first `u16` (`v0.a`) and the **Initiator** (`local_agent_id`)
    /// as the second `u16` (`v0.e`).
    pub fn build_create_service_request(
        local_agent_id: u16,
        peer_agent_id: u16,
        profile_id: &str,
        session_ids: &[u16],
        channel_ids: &[u16],
    ) -> Vec<u8> {
        let n = session_ids.len().min(channel_ids.len());
        let mut out = Vec::with_capacity(16 + profile_id.len() + n * 7);
        out.push(MSG_CREATE_SERVICE_REQ);
        out.extend_from_slice(&peer_agent_id.to_be_bytes());
        out.extend_from_slice(&local_agent_id.to_be_bytes());
        out.extend_from_slice(profile_id.as_bytes());
        out.push(b';');
        out.extend_from_slice(&(n as u16).to_be_bytes());
        for &sid in &session_ids[..n] {
            out.extend_from_slice(&sid.to_be_bytes());
        }
        for &cid in &channel_ids[..n] {
            out.extend_from_slice(&cid.to_be_bytes());
        }
        for _ in 0..n {
            out.push(0); // qosParams.type
            out.push(0); // qosParams.classType
        }
        for _ in 0..n {
            out.push(0); // payloadType
        }
        out
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CreateServiceReply {
        pub remote_agent_id: u16,
        pub local_agent_id: u16,
        pub profile_id: String,
        pub status: u8,
        pub session_ids: Vec<u16>,
    }

    impl CreateServiceReply {
        pub fn parse(data: &[u8]) -> Result<Self> {
            if data.len() < 9 || data[0] != MSG_CREATE_SERVICE_REPLY {
                bail!("Not a CreateServiceReply");
            }
            let remote_agent_id = u16::from_be_bytes([data[1], data[2]]);
            let local_agent_id = u16::from_be_bytes([data[3], data[4]]);
            let semi = data[5..]
                .iter()
                .position(|&b| b == b';')
                .ok_or_else(|| anyhow!("Missing ';' in CreateServiceReply"))?;
            let profile_id = String::from_utf8_lossy(&data[5..5 + semi]).into_owned();
            let mut pos = 5 + semi + 1;
            if pos + 3 > data.len() {
                bail!("Truncated CreateServiceReply");
            }
            let status = data[pos];
            pos += 1;
            let count = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            let mut session_ids = Vec::with_capacity(count);
            for _ in 0..count {
                if pos + 2 > data.len() {
                    break;
                }
                session_ids.push(u16::from_be_bytes([data[pos], data[pos + 1]]));
                pos += 2;
            }
            Ok(Self {
                remote_agent_id,
                local_agent_id,
                profile_id,
                status,
                session_ids,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tl_header_capex_and_session_roundtrip() {
        let capex_hdr = TlHeader::data(session_id::CAPEX);
        let bytes = capex_hdr.encode();
        assert_eq!(bytes, vec![0x00, 0x08]);
        let (decoded, len) = TlHeader::decode(&bytes, false).unwrap();
        assert_eq!(len, 2);
        assert_eq!(decoded, capex_hdr);

        let sess_hdr = TlHeader::data(session_id::SESSION_MGMT);
        assert_eq!(sess_hdr.encode(), vec![0x00, 0x04]);

        let db_hdr = TlHeader::data(session_id::DATABUS_8);
        let db_bytes = db_hdr.encode();
        let (decoded_db, _) = TlHeader::decode(&db_bytes, false).unwrap();
        assert_eq!(decoded_db.session_id, 8);
    }

    #[test]
    fn ksc_auth_matches_live_coloros17_capture() {
        // Live captured from PKG110 ColorOS 17 at 2026-12-13T23:14:21Z
        let ksc = hex::decode("ef91f02e0b209b4c27a9588c3265d1b3").unwrap();
        let req_raw = hex::decode(
            "10020aa5c171ebc33577000000000000266912c3e0c321a3c54b04810748fdff5867a39fd729",
        )
        .unwrap();
        let req = KscAuthRequest::parse(&req_raw).unwrap();
        assert_eq!(req.version, 2);
        assert_eq!(req.tc, 9833);
        assert_eq!(hex::encode(req.device_id), "04810748fdff");
        assert_eq!(hex::encode(req.ksc_alias), "5867a39fd729");

        let qs: [u8; 8] = hex::decode("3b26d3d4acc35752").unwrap().try_into().unwrap();
        let rs = compute_ksc_rs(&ksc, &req.qc, &qs, 9834);
        assert_eq!(hex::encode(rs), "85f3300538c7fac7");

        let confirm_raw = hex::decode("1202000a8b7b387c5e0aed").unwrap();
        let confirm = KscAuthConfirm::parse(&confirm_raw).unwrap();
        assert_eq!(confirm.status, 0);
        assert_eq!(hex::encode(confirm.rc2), "0a8b7b387c5e0aed");
    }

    #[test]
    fn capex_query_response_confirm_roundtrip() {
        let q = capex::build_sync_query(&["Oplus_HeySynergy_PCConnect_Relay"]);
        assert_eq!(q[0], 0x01);
        assert_eq!(q[1], 0x02);
        assert_eq!(&q[2..6], &[0, 0, 0, 0]);
        assert_eq!(q[6], 1);
        let parsed_q = capex::parse(&q).unwrap();
        assert_eq!(
            parsed_q,
            capex::CapexMsg::Query {
                query_type: 2,
                checksum: Some(0),
                profile_ids: vec!["Oplus_HeySynergy_PCConnect_Relay".to_string()],
            }
        );

        let apps = vec![capex::AppServices {
            app_id: "com.oplus.devicespace".to_string(),
            app_name: "O+Connect".to_string(),
            profiles: vec![capex::ServiceProfile {
                agent_id: 1,
                profile_id: "Oplus_HeySynergy_PCConnect_Relay".to_string(),
                version: 1,
                role: 1,
                timeout: 10,
            }],
        }];
        let rsp = capex::build_response(3, 0, &apps);
        let parsed_rsp = capex::parse(&rsp).unwrap();
        assert_eq!(
            parsed_rsp,
            capex::CapexMsg::Response {
                query_type: 3,
                checksum: Some(0),
                apps,
            }
        );

        let cfm = capex::build_confirm(0, 0);
        assert_eq!(cfm, vec![0x04, 0x00, 0x00, 0x00]);
        assert_eq!(
            capex::parse(&cfm).unwrap(),
            capex::CapexMsg::Confirm {
                confirm_id: 0,
                status: 0,
            }
        );
    }

    #[test]
    fn tl_reassembler_handles_multi_fragment_frames() {
        let mut r = TlReassembler::default();
        let h1 = TlHeader {
            frame_type: 0,
            session_id: 1,
            frag_mode: FragMode::First,
            seq_num: None,
        };
        let h2 = TlHeader {
            frame_type: 0,
            session_id: 1,
            frag_mode: FragMode::Middle,
            seq_num: None,
        };
        let h3 = TlHeader {
            frame_type: 0,
            session_id: 1,
            frag_mode: FragMode::Last,
            seq_num: None,
        };
        assert_eq!(r.push(h1, b"hello "), None);
        assert_eq!(r.push(h2, b"oplus "), None);
        assert_eq!(r.push(h3, b"world"), Some(b"hello oplus world".to_vec()));
    }

    #[test]
    fn session_mgmt_create_service_roundtrip() {
        let mut req_bytes = vec![0x01, 0x00, 0x0a, 0x00, 0x01];
        req_bytes.extend_from_slice(b"app:oshare.mac.agent;");
        req_bytes.extend_from_slice(&2u16.to_be_bytes()); // 2 channels
        req_bytes.extend_from_slice(&10u16.to_be_bytes());
        req_bytes.extend_from_slice(&11u16.to_be_bytes());
        req_bytes.extend_from_slice(&104u16.to_be_bytes());
        req_bytes.extend_from_slice(&110u16.to_be_bytes());
        req_bytes.extend_from_slice(&[0, 0, 0, 0]); // qos
        let req = session_mgmt::CreateServiceRequest::parse(&req_bytes).unwrap();
        assert_eq!(req.peer_agent_id, 10);
        assert_eq!(req.local_agent_id, 1);
        assert_eq!(req.profile_id, "app:oshare.mac.agent");
        assert_eq!(req.session_ids, vec![10, 11]);
        assert_eq!(req.channel_ids, vec![104, 110]);

        let reply = session_mgmt::build_create_service_reply(
            req.local_agent_id,
            req.peer_agent_id,
            &req.profile_id,
            0,
            &req.session_ids,
        );
        assert_eq!(reply[0], 0x02);
        assert_eq!(u16::from_be_bytes([reply[1], reply[2]]), 1);
        assert_eq!(u16::from_be_bytes([reply[3], reply[4]]), 10);
    }
}
