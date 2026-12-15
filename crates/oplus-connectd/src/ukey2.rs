use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use prost::Message;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

// Google UKEY2 / SecureMessage protobuf definitions
#[derive(Clone, PartialEq, Message)]
pub struct Ukey2Message {
    #[prost(int32, optional, tag = "1")]
    pub message_type: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub message_data: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CipherCommitment {
    #[prost(int32, optional, tag = "1")]
    pub handshake_cipher: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub commitment: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Ukey2ClientInit {
    #[prost(int32, optional, tag = "1")]
    pub version: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub random: Option<Vec<u8>>,
    #[prost(message, repeated, tag = "3")]
    pub cipher_commitments: Vec<CipherCommitment>,
    #[prost(string, optional, tag = "4")]
    pub next_protocol: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Ukey2ServerInit {
    #[prost(int32, optional, tag = "1")]
    pub version: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub random: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "3")]
    pub handshake_cipher: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub public_key: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Ukey2ClientFinished {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub public_key: Option<Vec<u8>>,
    /// OPPO custom extension (Lp3/c;->IVSPEC_FIELD_NUMBER = 2): 16-byte random IV spec;
    /// first 12 bytes are used as the AES-256-GCM nonce for SCP encrypted frames.
    #[prost(bytes = "vec", optional, tag = "2")]
    pub iv_spec: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct EcP256PublicKey {
    #[prost(bytes = "vec", required, tag = "1")]
    pub x: Vec<u8>,
    #[prost(bytes = "vec", required, tag = "2")]
    pub y: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GenericPublicKey {
    #[prost(int32, required, tag = "1")]
    pub key_type: i32, // 1 = EC_P256
    #[prost(message, optional, tag = "2")]
    pub ec_p256_public_key: Option<EcP256PublicKey>,
}

const MSG_CLIENT_INIT: i32 = 2;
const MSG_SERVER_INIT: i32 = 3;
const MSG_CLIENT_FINISH: i32 = 4;
const CIPHER_P256_SHA512: i32 = 100;

/// Encode a 32-byte big-endian unsigned integer as Java BigInteger two's-complement bytes.
fn to_twos_complement(be32: &[u8]) -> Vec<u8> {
    let first_nz = be32.iter().position(|&b| b != 0).unwrap_or(be32.len());
    if first_nz == be32.len() {
        return vec![0];
    }
    let slice = &be32[first_nz..];
    if slice[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(slice.len() + 1);
        out.push(0x00);
        out.extend_from_slice(slice);
        out
    } else {
        slice.to_vec()
    }
}

/// Convert Java BigInteger two's-complement bytes into a 32-byte big-endian unsigned coordinate.
fn from_twos_complement(bytes: &[u8]) -> Result<[u8; 32]> {
    let trimmed = if bytes.len() == 33 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 32 {
        bail!("P-256 coordinate too long: {} bytes", bytes.len());
    }
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Ok(out)
}

pub struct Ukey2Server {
    secret: EphemeralSecret,
    client_commitment: Vec<u8>,
    raw_client_init: Vec<u8>,
    raw_server_init: Vec<u8>,
}

pub struct Ukey2SessionKeys {
    pub auth_string: [u8; 32],
    pub next_protocol_secret: [u8; 32],
    pub client_key: [u8; 32],
    pub server_key: [u8; 32],
    pub iv: [u8; 12],
}

impl Ukey2SessionKeys {
    pub fn decrypt_scp(&self, ciphertext: &[u8]) -> Result<(Vec<u8>, &'static str)> {
        let nonce = Nonce::from_slice(&self.iv);
        let c_client = Aes256Gcm::new_from_slice(&self.client_key).unwrap();
        if let Ok(pt) = c_client.decrypt(nonce, ciphertext) {
            return Ok((pt, "client_key"));
        }
        let c_server = Aes256Gcm::new_from_slice(&self.server_key).unwrap();
        if let Ok(pt) = c_server.decrypt(nonce, ciphertext) {
            return Ok((pt, "server_key"));
        }
        bail!("AES-256-GCM decrypt failed with both client_key and server_key")
    }

    pub fn encrypt_scp(&self, plaintext: &[u8], use_server_key: bool) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(&self.iv);
        let key = if use_server_key {
            &self.server_key
        } else {
            &self.client_key
        };
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| anyhow!("AES-256-GCM encrypt failed"))
    }
}

impl Ukey2Server {
    pub fn handle_client_init(raw_client_init: &[u8]) -> Result<(Self, Vec<u8>)> {
        let msg = Ukey2Message::decode(raw_client_init)?;
        if msg.message_type != Some(MSG_CLIENT_INIT) {
            bail!("Expected UKEY2 CLIENT_INIT (2), got {:?}", msg.message_type);
        }
        let init_data = msg.message_data.ok_or_else(|| anyhow!("Missing message_data"))?;
        let client_init = Ukey2ClientInit::decode(init_data.as_slice())?;
        tracing::info!(
            "  UKEY2 ClientInit: ver={:?}, next_protocol={:?}, commitments={}",
            client_init.version,
            client_init.next_protocol,
            client_init.cipher_commitments.len()
        );

        let commitment = client_init
            .cipher_commitments
            .iter()
            .find(|c| c.handshake_cipher == Some(CIPHER_P256_SHA512))
            .and_then(|c| c.commitment.clone())
            .ok_or_else(|| anyhow!("Client did not offer P256_SHA512"))?;

        let secret = EphemeralSecret::random(&mut OsRng);
        let public = PublicKey::from(&secret);
        let point = public.to_encoded_point(false);
        let x = to_twos_complement(point.x().ok_or_else(|| anyhow!("No x"))?.as_slice());
        let y = to_twos_complement(point.y().ok_or_else(|| anyhow!("No y"))?.as_slice());

        let gpk = GenericPublicKey {
            key_type: 1,
            ec_p256_public_key: Some(EcP256PublicKey { x, y }),
        };

        let mut random = vec![0u8; 32];
        OsRng.fill_bytes(&mut random);

        let server_init = Ukey2ServerInit {
            version: Some(1),
            random: Some(random),
            handshake_cipher: Some(CIPHER_P256_SHA512),
            public_key: Some(gpk.encode_to_vec()),
        };

        let server_msg = Ukey2Message {
            message_type: Some(MSG_SERVER_INIT),
            message_data: Some(server_init.encode_to_vec()),
        };
        let raw_server_init = server_msg.encode_to_vec();

        let state = Self {
            secret,
            client_commitment: commitment,
            raw_client_init: raw_client_init.to_vec(),
            raw_server_init: raw_server_init.clone(),
        };
        Ok((state, raw_server_init))
    }

    pub fn handle_client_finished(self, raw_client_finished: &[u8]) -> Result<Ukey2SessionKeys> {
        let digest = Sha512::digest(raw_client_finished);
        if digest.as_slice() != self.client_commitment.as_slice() {
            bail!("UKEY2 ClientFinished SHA-512 commitment mismatch!");
        }

        let msg = Ukey2Message::decode(raw_client_finished)?;
        if msg.message_type != Some(MSG_CLIENT_FINISH) {
            bail!("Expected UKEY2 CLIENT_FINISH (4), got {:?}", msg.message_type);
        }
        let finish_data = msg.message_data.ok_or_else(|| anyhow!("Missing message_data"))?;
        let finished = Ukey2ClientFinished::decode(finish_data.as_slice())?;
        let gpk_bytes = finished.public_key.ok_or_else(|| anyhow!("Missing client public_key"))?;
        let gpk = GenericPublicKey::decode(gpk_bytes.as_slice())?;
        let ec = gpk.ec_p256_public_key.ok_or_else(|| anyhow!("Missing ec_p256_public_key"))?;

        let x = from_twos_complement(&ec.x)?;
        let y = from_twos_complement(&ec.y)?;
        let encoded = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
        let peer_pub = Option::<PublicKey>::from(PublicKey::from_encoded_point(&encoded))
            .ok_or_else(|| anyhow!("Invalid peer P-256 public key"))?;

        let shared = self.secret.diffie_hellman(&peer_pub);
        let ikm = Sha256::digest(shared.raw_secret_bytes());

        let mut info = Vec::with_capacity(self.raw_client_init.len() + self.raw_server_init.len());
        info.extend_from_slice(&self.raw_client_init);
        info.extend_from_slice(&self.raw_server_init);

        let hk_auth = Hkdf::<Sha256>::new(Some(b"UKEY2 v1 auth"), &ikm);
        let mut auth_string = [0u8; 32];
        hk_auth
            .expand(&info, &mut auth_string)
            .map_err(|_| anyhow!("HKDF auth_string expand failed"))?;

        let hk_next = Hkdf::<Sha256>::new(Some(b"UKEY2 v1 next"), &ikm);
        let mut next_protocol_secret = [0u8; 32];
        hk_next
            .expand(&info, &mut next_protocol_secret)
            .map_err(|_| anyhow!("HKDF next_protocol_secret expand failed"))?;

        // Google UKEY2 D2DConnectionContextV1 key derivation:
        // salt = SHA-256("D2D"), info = "client" / "server"
        let d2d_salt = Sha256::digest(b"D2D");
        let hk_d2d = Hkdf::<Sha256>::new(Some(&d2d_salt), &next_protocol_secret);
        let mut client_key = [0u8; 32];
        let mut server_key = [0u8; 32];
        hk_d2d
            .expand(b"client", &mut client_key)
            .map_err(|_| anyhow!("HKDF client_key expand failed"))?;
        hk_d2d
            .expand(b"server", &mut server_key)
            .map_err(|_| anyhow!("HKDF server_key expand failed"))?;

        let mut iv = [0u8; 12];
        if let Some(iv_spec) = finished.iv_spec.as_deref() {
            if iv_spec.len() < 12 {
                bail!("Ukey2ClientFinished iv_spec too short: {} bytes", iv_spec.len());
            }
            iv.copy_from_slice(&iv_spec[..12]);
            tracing::info!("  UKEY2 ClientFinished iv_spec ({}B) -> GCM IV={}", iv_spec.len(), hex::encode(iv));
        } else {
            tracing::warn!("  Ukey2ClientFinished missing iv_spec; falling back to auth_string[..12]");
            iv.copy_from_slice(&auth_string[..12]);
        }

        Ok(Ukey2SessionKeys {
            auth_string,
            next_protocol_secret,
            client_key,
            server_key,
            iv,
        })
    }
}

/// Client-side UKEY2 handshake (for outbound PC -> Phone SCP auto-reconnect on `:10152`).
pub struct Ukey2Client {
    secret: EphemeralSecret,
    raw_client_init: Vec<u8>,
    raw_client_finished: Vec<u8>,
    iv: [u8; 12],
}

impl Ukey2Client {
    /// Start a client UKEY2 handshake, returning `(state, raw_client_init_bytes)`.
    pub fn start() -> Result<(Self, Vec<u8>)> {
        let secret = EphemeralSecret::random(&mut OsRng);
        let public = PublicKey::from(&secret);
        let point = public.to_encoded_point(false);
        let x = to_twos_complement(point.x().ok_or_else(|| anyhow!("No x"))?.as_slice());
        let y = to_twos_complement(point.y().ok_or_else(|| anyhow!("No y"))?.as_slice());

        let gpk = GenericPublicKey {
            key_type: 1,
            ec_p256_public_key: Some(EcP256PublicKey { x, y }),
        };

        let mut iv_spec = vec![0u8; 16];
        OsRng.fill_bytes(&mut iv_spec);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_spec[..12]);

        let finished = Ukey2ClientFinished {
            public_key: Some(gpk.encode_to_vec()),
            iv_spec: Some(iv_spec),
        };
        let finish_msg = Ukey2Message {
            message_type: Some(MSG_CLIENT_FINISH),
            message_data: Some(finished.encode_to_vec()),
        };
        let raw_client_finished = finish_msg.encode_to_vec();
        let commitment = Sha512::digest(&raw_client_finished).to_vec();

        let mut random = vec![0u8; 32];
        OsRng.fill_bytes(&mut random);

        let client_init = Ukey2ClientInit {
            version: Some(1),
            random: Some(random),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(CIPHER_P256_SHA512),
                commitment: Some(commitment),
            }],
            next_protocol: Some("AES_256_CBC-HMAC_SHA256".to_string()),
        };
        let init_msg = Ukey2Message {
            message_type: Some(MSG_CLIENT_INIT),
            message_data: Some(client_init.encode_to_vec()),
        };
        let raw_client_init = init_msg.encode_to_vec();

        Ok((
            Self {
                secret,
                raw_client_init: raw_client_init.clone(),
                raw_client_finished,
                iv,
            },
            raw_client_init,
        ))
    }

    /// Process the server's `Ukey2ServerInit`, returning `(raw_client_finished, session_keys)`.
    pub fn handle_server_init(self, raw_server_init: &[u8]) -> Result<(Vec<u8>, Ukey2SessionKeys)> {
        let msg = Ukey2Message::decode(raw_server_init)?;
        if msg.message_type != Some(MSG_SERVER_INIT) {
            bail!("Expected UKEY2 SERVER_INIT (3), got {:?}", msg.message_type);
        }
        let data = msg.message_data.ok_or_else(|| anyhow!("Missing ServerInit message_data"))?;
        let srv_init = Ukey2ServerInit::decode(data.as_slice())?;
        let gpk_bytes = srv_init.public_key.ok_or_else(|| anyhow!("Missing server public_key"))?;
        let gpk = GenericPublicKey::decode(gpk_bytes.as_slice())?;
        let ec = gpk.ec_p256_public_key.ok_or_else(|| anyhow!("Missing server ec_p256_public_key"))?;

        let x = from_twos_complement(&ec.x)?;
        let y = from_twos_complement(&ec.y)?;
        let encoded = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
        let peer_pub = Option::<PublicKey>::from(PublicKey::from_encoded_point(&encoded))
            .ok_or_else(|| anyhow!("Invalid server P-256 public key"))?;

        let shared = self.secret.diffie_hellman(&peer_pub);
        let ikm = Sha256::digest(shared.raw_secret_bytes());

        let mut info = Vec::with_capacity(self.raw_client_init.len() + raw_server_init.len());
        info.extend_from_slice(&self.raw_client_init);
        info.extend_from_slice(raw_server_init);

        let hk_auth = Hkdf::<Sha256>::new(Some(b"UKEY2 v1 auth"), &ikm);
        let mut auth_string = [0u8; 32];
        hk_auth
            .expand(&info, &mut auth_string)
            .map_err(|_| anyhow!("HKDF auth_string expand failed"))?;

        let hk_next = Hkdf::<Sha256>::new(Some(b"UKEY2 v1 next"), &ikm);
        let mut next_protocol_secret = [0u8; 32];
        hk_next
            .expand(&info, &mut next_protocol_secret)
            .map_err(|_| anyhow!("HKDF next_protocol_secret expand failed"))?;

        let d2d_salt = Sha256::digest(b"D2D");
        let hk_d2d = Hkdf::<Sha256>::new(Some(&d2d_salt), &next_protocol_secret);
        let mut client_key = [0u8; 32];
        let mut server_key = [0u8; 32];
        hk_d2d
            .expand(b"client", &mut client_key)
            .map_err(|_| anyhow!("HKDF client_key expand failed"))?;
        hk_d2d
            .expand(b"server", &mut server_key)
            .map_err(|_| anyhow!("HKDF server_key expand failed"))?;

        Ok((
            self.raw_client_finished,
            Ukey2SessionKeys {
                auth_string,
                next_protocol_secret,
                client_key,
                server_key,
                iv: self.iv,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ukey2_client_server_roundtrip_keys_match() {
        let (cli, client_init) = Ukey2Client::start().unwrap();
        let (srv, server_init) = Ukey2Server::handle_client_init(&client_init).unwrap();
        let (client_finished, cli_keys) = cli.handle_server_init(&server_init).unwrap();
        let srv_keys = srv.handle_client_finished(&client_finished).unwrap();

        assert_eq!(cli_keys.auth_string, srv_keys.auth_string);
        assert_eq!(cli_keys.next_protocol_secret, srv_keys.next_protocol_secret);
        assert_eq!(cli_keys.client_key, srv_keys.client_key);
        assert_eq!(cli_keys.server_key, srv_keys.server_key);
        assert_eq!(cli_keys.iv, srv_keys.iv);

        let ct = cli_keys.encrypt_scp(b"reconnect interact hello", false).unwrap();
        let (pt, which) = srv_keys.decrypt_scp(&ct).unwrap();
        assert_eq!(pt, b"reconnect interact hello");
        assert_eq!(which, "client_key");
    }
}
