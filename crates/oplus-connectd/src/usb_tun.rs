//! Official O+ Connect `usbtun_ipv4` / `vgate0` virtual IP tunnel over USB ADB.
//!
//! Protocol (verified from macOS `O+Connect Service` + live ColorOS 17 `com.heytap.accessory`):
//! 1. `adb forward tcp:10157 tcp:10157` (`ip_sync`) and `adb forward tcp:10156 tcp:10156` (`usb_tunnel`).
//! 2. Connect to `127.0.0.1:10157`, send raw 15-byte `IpSyncPacket`:
//!      `[version=1, pc_ip(4B: 172.31.1.1), action=0(Sync), pc_pdid(6B), account_digest(3B)]`
//!    and read back the phone's 15-byte `IpSyncPacket` containing `phone_ip` (e.g. `172.31.228.54`)
//!    and `action=1(SyncAck)`.
//! 3. Open Linux `/dev/net/tun` (`oplus_usb0`, `IFF_TUN | IFF_NO_PI`), assign `172.31.1.1/16` UP.
//! 4. Connect to `127.0.0.1:10156` and bidirectionally forward raw IPv4 packets framed as
//!    `[len: u16 LE][ipv4_packet]`.
//!
//! Requires `CAP_NET_ADMIN` on `oplus-connectd` (`sudo setcap cap_net_admin+ep target/release/oplus-connectd`).

use anyhow::{anyhow, Context, Result};
use std::fs::OpenOptions;
use std::net::Ipv4Addr;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tracing::{info, warn};

const TUN_DEV_NAME: &str = "oplus_usb0";
const PC_TUN_IP: [u8; 4] = [172, 31, 192, 1];
const PC_PDID: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

const TUNSETIFF: u64 = 0x4004_54ca;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCSIFMTU: u64 = 0x8922;
const IFF_UP: i16 = 0x0001;
const IFF_RUNNING: i16 = 0x0040;
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
const AF_INET: u16 = 2;
const SOCK_DGRAM: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0x800;

#[repr(C)]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: i16,
    _pad: [u8; 22],
}

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
struct IfReqAddr {
    ifr_name: [u8; 16],
    ifr_addr: SockAddrIn,
    _pad: [u8; 8],
}

#[repr(C)]
struct IfReqMtu {
    ifr_name: [u8; 16],
    ifr_mtu: i32,
    _pad: [u8; 20],
}

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
}

pub struct UsbTunHandle {
    pub pc_ip: Ipv4Addr,
    pub phone_ip: Ipv4Addr,
    shutdown_tx: watch::Sender<bool>,
}

impl UsbTunHandle {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn open_linux_tun(ifname: &str) -> Result<std::fs::File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .context("Failed to open /dev/net/tun")?;

    let mut ifr = IfReqFlags {
        ifr_name: [0u8; 16],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    let bytes = ifname.as_bytes();
    let n = bytes.len().min(15);
    ifr.ifr_name[..n].copy_from_slice(&bytes[..n]);

    let rc = unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, &mut ifr as *mut IfReqFlags) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!(
            "TUNSETIFF({ifname}) failed: {err} (grant CAP_NET_ADMIN via `sudo setcap cap_net_admin+ep target/release/oplus-connectd`)"
        ));
    }

    // Set O_NONBLOCK for tokio AsyncFd
    unsafe {
        let flags = fcntl(file.as_raw_fd(), F_GETFL);
        if flags >= 0 {
            fcntl(file.as_raw_fd(), F_SETFL, flags | O_NONBLOCK);
        }
    }
    Ok(file)
}

async fn configure_tun_interface(ifname: &str, pc_ip: Ipv4Addr) -> Result<()> {
    let sock = unsafe { socket(AF_INET as i32, SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(anyhow!("socket(AF_INET) failed: {}", std::io::Error::last_os_error()));
    }
    let mut name = [0u8; 16];
    let nb = ifname.as_bytes();
    name[..nb.len().min(15)].copy_from_slice(&nb[..nb.len().min(15)]);

    let set_addr = |req: u64, octets: [u8; 4]| -> Result<()> {
        let mut ifr = IfReqAddr {
            ifr_name: name,
            ifr_addr: SockAddrIn {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: octets,
                sin_zero: [0; 8],
            },
            _pad: [0; 8],
        };
        let rc = unsafe { ioctl(sock, req, &mut ifr as *mut IfReqAddr) };
        if rc < 0 {
            Err(anyhow!("ioctl 0x{req:x} failed: {}", std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    };

    let res = (|| -> Result<()> {
        set_addr(SIOCSIFADDR, pc_ip.octets())?;
        set_addr(SIOCSIFNETMASK, [255, 255, 192, 0])?;
        let mut mtu = IfReqMtu {
            ifr_name: name,
            ifr_mtu: 1500,
            _pad: [0; 20],
        };
        let _ = unsafe { ioctl(sock, SIOCSIFMTU, &mut mtu as *mut IfReqMtu) };
        let mut fl = IfReqFlags {
            ifr_name: name,
            ifr_flags: IFF_UP | IFF_RUNNING,
            _pad: [0; 22],
        };
        let rc = unsafe { ioctl(sock, SIOCSIFFLAGS, &mut fl as *mut IfReqFlags) };
        if rc < 0 {
            return Err(anyhow!("SIOCSIFFLAGS(UP) failed: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    })();

    unsafe { close(sock); }
    res
}

async fn find_usb_adb_serial() -> Option<String> {
    let out = tokio::process::Command::new("adb")
        .arg("devices")
        .output()
        .await
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1] == "device" && !parts[0].contains(':') {
            return Some(parts[0].to_string());
        }
    }
    None
}

async fn run_ip_sync(pc_ip: [u8; 4]) -> Result<Ipv4Addr> {
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        TcpStream::connect("127.0.0.1:10157"),
    )
    .await
    .map_err(|_| anyhow!("ip_sync connect timeout on 127.0.0.1:10157"))??;
    let _ = stream.set_nodelay(true);

    // 15-byte IpSyncPacket: [ver=1, ip(4), action=0(Sync), pdid(6), digest(3)]
    let mut req = [0u8; 15];
    req[0] = 1;
    req[1..5].copy_from_slice(&pc_ip);
    req[5] = 0; // Sync
    req[6..12].copy_from_slice(&PC_PDID);
    req[12..15].copy_from_slice(&[0, 0, 0]);

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(32);
    let mut tmp = [0u8; 32];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while resp.len() < 12 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(anyhow!("ip_sync reply timeout on 127.0.0.1:10157 (got {}B)", resp.len()));
        }
        match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => resp.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Err(anyhow!("ip_sync reply timeout on 127.0.0.1:10157 (got {}B)", resp.len())),
        }
    }
    if resp.len() < 12 {
        return Err(anyhow!("ip_sync reply too short: {}B (hex={})", resp.len(), hex::encode(&resp)));
    }

    let ver = resp[0];
    let phone_ip = Ipv4Addr::new(resp[1], resp[2], resp[3], resp[4]);
    let action = resp[5];
    info!(
        "USB ip_sync OK ({}B): ver={ver}, phone_tun_ip={phone_ip}, action={action}, pdid={}",
        resp.len(),
        hex::encode(&resp[6..12]).to_uppercase()
    );
    if action != 1 {
        return Err(anyhow!("ip_sync unexpected action={action} (expected SyncAck=1)"));
    }
    Ok(phone_ip)
}

fn nonblock_read(fd: RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    let n = unsafe { read(fd, buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn nonblock_write(fd: RawFd, buf: &[u8]) -> std::io::Result<usize> {
    let n = unsafe { write(fd, buf.as_ptr(), buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

/// Start the official `usbtun_ipv4` / `vgate0` tunnel over ADB ports `10157` (`ip_sync`) and `10156` (`usb_tunnel`).
pub async fn start_usb_tun() -> Result<UsbTunHandle> {
    let serial = find_usb_adb_serial()
        .await
        .ok_or_else(|| anyhow!("No USB ADB device attached"))?;

    // 1. Ensure ADB forwards for 10157 (ip_sync) and 10156 (usb_tunnel)
    for port in [10157u16, 10156u16] {
        let out = tokio::process::Command::new("adb")
            .args(["-s", &serial, "forward", &format!("tcp:{port}"), &format!("tcp:{port}")])
            .output()
            .await?;
        if !out.status.success() {
            return Err(anyhow!(
                "adb forward {port} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    // 2. Open & configure Linux TUN device BEFORE ip_sync so we fail fast if CAP_NET_ADMIN is missing
    let pc_ip = Ipv4Addr::from(PC_TUN_IP);
    let tun_file = open_linux_tun(TUN_DEV_NAME)?;
    configure_tun_interface(TUN_DEV_NAME, pc_ip).await?;
    info!("USB TUN interface `{TUN_DEV_NAME}` UP at {pc_ip}/16");

    // 3. Perform 15-byte `ip_sync` handshake on :10157 to activate phone's `vgate0` TUN fd
    let phone_ip = run_ip_sync(PC_TUN_IP).await?;

    // Brief pause for phone's VpnService/TUN fd to attach to `10156`
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // 4. Connect to :10156 (`usb_tunnel`)
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        TcpStream::connect("127.0.0.1:10156"),
    )
    .await
    .map_err(|_| anyhow!("usb_tunnel connect timeout on 127.0.0.1:10156"))??;
    let _ = tcp.set_nodelay(true);
    let (mut tcp_rd, mut tcp_wr) = tcp.into_split();

    let tun_async = Arc::new(AsyncFd::new(tun_file)?);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Task A: TUN -> TCP :10156 (`[len: u16 LE][raw IPv4 packet]`)
    let tun_r = tun_async.clone();
    let mut stop_a = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        let mut frame = Vec::with_capacity(65538);
        loop {
            tokio::select! {
                _ = stop_a.changed() => break,
                guard_res = tun_r.readable() => {
                    let Ok(mut guard) = guard_res else { break; };
                    match guard.try_io(|inner| nonblock_read(inner.as_raw_fd(), &mut buf)) {
                        Ok(Ok(n)) if n > 0 && n <= u16::MAX as usize => {
                            frame.clear();
                            frame.extend_from_slice(&(n as u16).to_le_bytes());
                            frame.extend_from_slice(&buf[..n]);
                            if let Err(e) = tcp_wr.write_all(&frame).await {
                                warn!("usb_tun TCP write error: {e}");
                                break;
                            }
                        }
                        Ok(Ok(_)) => continue,
                        Ok(Err(e)) => {
                            warn!("usb_tun TUN read error: {e}");
                            break;
                        }
                        Err(_would_block) => continue,
                    }
                }
            }
        }
        info!("usb_tun egress task ended");
    });

    // Task B: TCP :10156 (`[len: u16 LE][raw IPv4 packet]`) -> TUN
    let tun_w = tun_async.clone();
    let mut stop_b = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut tcp_rd = BufReader::with_capacity(65536, tcp_rd);
        let mut len_buf = [0u8; 2];
        let mut pkt = vec![0u8; 65536];
        loop {
            tokio::select! {
                _ = stop_b.changed() => break,
                res = tcp_rd.read_exact(&mut len_buf) => {
                    if res.is_err() {
                        info!("usb_tun TCP :10156 closed by phone");
                        break;
                    }
                    let n = u16::from_le_bytes(len_buf) as usize;
                    if n == 0 || n > pkt.len() {
                        warn!("usb_tun invalid frame len={n}");
                        break;
                    }
                    if tcp_rd.read_exact(&mut pkt[..n]).await.is_err() {
                        break;
                    }
                    loop {
                        let Ok(mut guard) = tun_w.writable().await else { return; };
                        match guard.try_io(|inner| nonblock_write(inner.as_raw_fd(), &pkt[..n])) {
                            Ok(Ok(_)) => break,
                            Ok(Err(e)) => {
                                warn!("usb_tun TUN write error: {e}");
                                return;
                            }
                            Err(_would_block) => continue,
                        }
                    }
                }
            }
        }
        info!("usb_tun ingress task ended");
    });

    info!("*** USB TUNNEL ACTIVE: {pc_ip} ({TUN_DEV_NAME}) <-> {phone_ip} (phone vgate0) ***");
    Ok(UsbTunHandle {
        pc_ip,
        phone_ip,
        shutdown_tx,
    })
}
