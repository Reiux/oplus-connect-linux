# O+ Connect (ColorOS 17 / v17.100.15) Clean-Room Wire Protocol Specification

All wire formats below were independently reverse-engineered from `AccessoryFramework` / `OPSynergy` / macOS `O+Connect Service` and **live-verified** against an unmodified ColorOS 17 device (`PKG110`).

---

## 1. Port Map

| Port | Proto | Role |
| :--- | :--- | :--- |
| `10150` (`0x27a6`) | TCP/UDP | LAN TCP Probe |
| `10151` (`0x27a7`) | UDP | LAN Discovery (`AnnouncePacket` / `QueryPacket` / `SenselessPacket`) |
| `10152` (`0x27a8`) | TCP | **SCP LAN Pairing Server** (PC listens; phone connects) |
| `10153` (`0x27a9`) | TCP | **CloudProbe** (phone listens for 2s right after `PairAction::ACCEPT`; PC connects to verify bidirectional LAN reachability) |
| `10155` (`0x27ab`) | TCP | Heartbeat Server |
| `46888` (`0xb728`) | TCP | **OAF DataTrans Primary** (fallbacks: `47888` / `0xbb10`, `48888` / `0xbef8`) |

---

## 2. QR Pairing Payload

- **CN URL:** `https://pc-assistant-cn.allawnfs.com/h5/index.html?param=<JSON>`
- **Global URLs:** `https://pc-assistant-{sg,eu,us,in}.allawnofs.com/h5/index.html?param=<JSON>`
- **JSON Schema:**
```json
{
  "lan_connect": {
    "addr": "192.168.1.138:10152",
    "ssid": "WIFI_SSID",
    "dvd": "001122334455",
    "d_type": 11,
    "name": "Miyabi",
    "model": "93CA67",
    "ver": 1,
    "acc": "000000",
    "cp": "mac",
    "lang": "en-US"
  }
}
```
- **Constraints:** `addr` must include `:port`; `dvd` is 6 bytes (12 hex chars); `model` is 3 bytes hex (`93CA67`=MacBook, `4D6B3B`=iMac, `B5339A`=PC); `d_type` is `6` (PC), `11` (MACBOOK), or `12` (IMAC).

---

## 3. SCP Pairing Channel (`10152/tcp`)

### 12-Byte Header
- `b0`: `(ver=4 << 4) | serviceType(0)` → `0x40`
- `b1`: `(payloadType=3 << 4) | (isEncrypted << 3) | (isServer << 2) | (structType & 0x03)`
  - `0x30`: client plaintext protobuf (`ScpWrapData`)
  - `0x34`: server plaintext protobuf (`ScpWrapData`)
  - `0x38`: client encrypted protobuf (`ScpWrapData`)
  - `0x3c`: server encrypted protobuf (`ScpWrapData`)
  - `0x39`: client encrypted raw/interact (`structType = 1`)
  - `0x3d`: server encrypted raw/interact (`structType = 1`)
- `b2..4`: `payload_len` (`u16` BE)
- `b4..6`: `flags` (`0x0002` on `HELLO`, `0x0000` otherwise)
- `b6..8`: `0x0000`
- `b8..12`: `session_id` / `agentAddress` (`u32` BE, e.g. `0x7b08ad12`)

### Handshake Sequence
1. `HELLO` (`msg_type=0`): Server echoes `channel_name`/`package_name` with `seq_id = client.seq_id.wrapping_add(1)` and `isServer=1`.
2. `SYNC` (`msg_type=1`): Exchange `ScpSyncData` (`key_type=1` = UKEY2).
3. `UKEY2_INIT` (`msg_type=3`): Client sends `Ukey2ClientInit` (P256-SHA512); Server replies `Ukey2ServerInit`.
4. `UKEY2_FINISHED` (`msg_type=4`): Client sends `Ukey2ClientFinished` containing **OPPO's custom extension `bytes iv_spec = 2` (16 random bytes)**. Server verifies SHA-512 commitment, derives `client_key` via `D2DConnectionContextV1` (`HKDF-SHA256(salt=SHA256("D2D"), ikm=next_protocol_secret, info="client")`), takes `iv = iv_spec[0..12]`, and sends empty `UKEY2_FINISHED` ACK (`msg_type=4, data=[]`).
5. `SYNC_SECURE` (`msg_type=2`, AES-256-GCM with `client_key` + `iv_spec[0..12]` on both sides): Phone sends `device_id`, 16-byte `ksc`, and 6-byte `ksc_alias`. Server persists `ksc` and replies with encrypted `SYNC_SECURE`.
6. `INTERACT` (`structType=1`, encrypted): Phone sends `"interact hello"` (or `"reconnect interact hello"`); Server replies `"accept"`.
7. **CloudProbe (`10153/tcp`)**: Server connects to `phone_ip:10153` within 2s to prove bidirectional LAN reachability.

---

## 4. OAF DataTrans Channel (`46888/tcp`)

### TCP Framing
- `[2B BE payload_len][payload]` (no CRC-16 when `EPI` feature key `0x01 == 0`; when `0x01 == 1`, CRC-16/ARC poly `0xA001` init `0x0000` follows both length and payload).

### Phase A: EPI (Endpoint Info)
1. Server immediately sends `EPI_OFFER` (`MsgType=1`, `ProtocolVersion=10`, 36B ASCII `PeerId`, `SapLayerModes=0x00`, 11 feature params including `0x01=0x00` no-CRC, `0x0a=0x0b` MACBOOK, `0x0c=serviceCount`).
2. Phone replies `EPI_ANSWER` (`MsgType=2`).

### Phase B: KSC Mutual Authentication
1. Phone sends `KSC AuthRequest` (`38B`): `[0x10, ver=0x02, qc(8B), tc_be(8B), rc(8B), device_id(6B), ksc_alias(6B)]`.
2. Server computes `Rs = HMAC-SHA512(ksc, qc || qs || ts_le64)[0..8]` and sends `KSC AuthResponse` (`27B`): `[0x11, ver=0x02, status=0x00, qs(8B), ts_be(8B), Rs(8B)]`.
3. Phone verifies `Rs`, sends `KSC AuthConfirm` (`11B`): `[0x12, ver=0x02, status=0x00, Rc_2(8B)]`, and enters `ACCESSORY_STATE_CONNECTED`.

### Phase C: OAF Transport Layer (TL) & Capex (`sessionId = 1`)
- With `SapLayerModes = 0x00`, every post-auth frame begins with a **2-byte TL header**:
  - `b0 = ((frame_type & 0x01) << 4) | ((session_id >> 6) & 0x0F)`
  - `b1 = ((session_id & 0x3F) << 2) | (frag_mode & 0x03)`
- Reserved `session_id`s: `1 = Capex`, `2 = Session Mgmt`, `3/8/9 = Reserved/DataBus`.
- **Capex (`sessionId = 1`, TL header `0x00 0x04`):**
  - `Query (0x01)`: `[0x01, query_type=0x03, checksum_be(4B), profile_count(1B), (profile_id + ';')*]`
  - `Response (0x02)`: `[0x02, query_type, checksum_be(4B)?, app_count_be(2B), (app_id; app_name; prof_count_be(2B) [agent_id(2B) profile_id; ver(2B) role(1B) timeout(2B)]*)*]`
  - `Confirm (0x04)`: `[0x04, confirm_id_be(2B), status(1B)]`
