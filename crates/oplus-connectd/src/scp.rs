use prost::Message;

/// `ScpWrapData.msg_type` enum values recovered from `ScpMessageType`.
pub mod msg_type {
    pub const HELLO: i32 = 0;
    pub const SYNC: i32 = 1;
    pub const SYNC_SECURE: i32 = 2;
    pub const UKEY2_INIT: i32 = 3;
    pub const UKEY2_FINISHED: i32 = 4;
    pub const OOBKEY_BUILD: i32 = 5;
    pub const OOBKEY_PROCESS: i32 = 6;
    pub const DISCONNECT: i32 = 65535;
}

/// `ScpKeyType` values.
#[allow(dead_code)]
pub mod key_type {
    pub const EMPTY: i32 = 0;
    pub const UKEY2: i32 = 1;
    pub const OOBKEY: i32 = 2;
    pub const BOTH: i32 = 3;
}

#[derive(Clone, PartialEq, Message)]
pub struct ScpWrapData {
    #[prost(int32, tag = "1")]
    pub msg_type: i32,
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScpHelloData {
    #[prost(int32, tag = "1")]
    pub seq_id: i32,
    #[prost(string, tag = "2")]
    pub channel_name: String,
    #[prost(string, tag = "3")]
    pub package_name: String,
    #[prost(string, tag = "4")]
    pub field4: String,
    #[prost(string, tag = "5")]
    pub field5: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScpCustomPort {
    #[prost(int32, tag = "1")]
    pub port: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScpSyncData {
    #[prost(string, tag = "1")]
    pub device_name: String,
    #[prost(int32, tag = "2")]
    pub key_type: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub custom_data: Vec<u8>,
    #[prost(int32, tag = "4")]
    pub device_type: i32,
    #[prost(int32, tag = "5")]
    pub active_trigger_mode: i32,
    #[prost(string, tag = "6")]
    pub model_id: String,
    #[prost(int32, tag = "7")]
    pub link_type: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScpSyncSecure {
    #[prost(string, tag = "1")]
    pub device_id: String,
    #[prost(bytes = "vec", tag = "2")]
    pub ksc: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ksc_alias: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ScpDisconnectData {
    #[prost(int32, tag = "1")]
    pub seq_id: i32,
    #[prost(int32, tag = "2")]
    pub disconnect_code: i32,
    #[prost(string, tag = "3")]
    pub disconnect_reason: String,
}

#[derive(Debug, Clone)]
pub struct ScpFrame {
    pub b0: u8,
    pub b1: u8,
    pub flags_or_type: u16,
    pub reserved: u16,
    pub session_id: u32,
    pub payload: Vec<u8>,
}

impl ScpFrame {
    pub const HEADER_LEN: usize = 12;

    pub fn parse(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.len() < Self::HEADER_LEN {
            return None;
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let payload_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let total = Self::HEADER_LEN + payload_len;
        if buf.len() < total {
            return None;
        }
        let flags_or_type = u16::from_be_bytes([buf[4], buf[5]]);
        let reserved = u16::from_be_bytes([buf[6], buf[7]]);
        let session_id = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let payload = buf[Self::HEADER_LEN..total].to_vec();
        Some((
            Self {
                b0,
                b1,
                flags_or_type,
                reserved,
                session_id,
                payload,
            },
            total,
        ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.push(self.b0);
        out.push(self.b1);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.flags_or_type.to_be_bytes());
        out.extend_from_slice(&self.reserved.to_be_bytes());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

pub fn build_hello_response(req_frame: &ScpFrame, req_hello: &ScpHelloData) -> Vec<u8> {
    let resp_hello = ScpHelloData {
        seq_id: req_hello.seq_id.wrapping_add(1),
        channel_name: req_hello.channel_name.clone(),
        package_name: req_hello.package_name.clone(),
        field4: String::new(),
        field5: String::new(),
    };
    let wrap = ScpWrapData {
        msg_type: msg_type::HELLO,
        data: resp_hello.encode_to_vec(),
    };
    let frame = ScpFrame {
        b0: req_frame.b0,
        b1: req_frame.b1 | 0x04, // set isServer = true (bit 2)
        flags_or_type: req_frame.flags_or_type,
        reserved: 0,
        session_id: req_frame.session_id,
        payload: wrap.encode_to_vec(),
    };
    frame.encode()
}

pub fn build_encrypted_wrap_frame(
    req_frame: &ScpFrame,
    msg_type: i32,
    data: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Vec<u8> {
    let _ = (msg_type, data);
    let frame = ScpFrame {
        b0: req_frame.b0,
        b1: req_frame.b1 | 0x0c, // isPayloadEncrypted (0x08) | isServer (0x04)
        flags_or_type: 0,
        reserved: 0,
        session_id: req_frame.session_id,
        payload: ciphertext,
    };
    frame.encode()
}

pub fn build_wrap_frame(req_frame: &ScpFrame, msg_type: i32, data: Vec<u8>) -> Vec<u8> {
    let wrap = ScpWrapData { msg_type, data };
    let frame = ScpFrame {
        b0: req_frame.b0,
        b1: req_frame.b1 | 0x04, // isServer = true
        flags_or_type: 0,
        reserved: 0,
        session_id: req_frame.session_id,
        payload: wrap.encode_to_vec(),
    };
    frame.encode()
}
