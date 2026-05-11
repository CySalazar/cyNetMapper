//! Raw-socket TCP probe used when privileged evasion is requested
//! (decoy / fragmentation / source-IP spoofing / bad checksum).
//!
//! The application-layer `TcpProbe` (`tcp.rs`) handles the common case via a
//! standard `tokio::net::TcpStream::connect`. When the policy enables raw
//! sockets, this module is used instead: it forges a SYN packet per decoy
//! source IP via [`cynetmapper_core::packet_forge::build_syn`] and waits a
//! bounded amount of time for a SYN-ACK from the real target.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cynetmapper_core::{
    error::Result,
    packet_forge::build_syn,
    policy::ScanPolicy,
    raw_socket::{await_ipv4_match, RawTcpChannel},
    types::{IpAddr, PortState},
};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::{TcpFlags, TcpPacket};
use pnet::packet::Packet;
use tracing::{debug, warn};

/// Probe a single TCP port using a raw socket and the evasion knobs encoded
/// in `policy`.  Only IPv4 is supported for stage 4.
///
/// Decoys: emits one SYN per decoy address. The real source is included in
/// the shuffled list returned by `EvasionManager::get_decoy_addresses`, so
/// the responding SYN-ACK will land in our socket like any other inbound
/// packet for that 4-tuple.
///
/// Returns `Open` on SYN-ACK, `Closed` on RST, `Filtered` on timeout / other
/// failure.
pub async fn probe_port_raw(
    target: IpAddr,
    port: u16,
    real_source: IpAddr,
    probe_timeout: Duration,
    policy: Arc<ScanPolicy>,
) -> Result<PortState> {
    let (target_v4, real_source_v4) = match (target, real_source) {
        (IpAddr::V4(t), IpAddr::V4(s)) => (t, s),
        _ => {
            warn!("raw TCP probe requested for non-IPv4 target; falling back to Filtered");
            return Ok(PortState::Filtered);
        }
    };

    // Build the decoy list and pick the source port up front; both are
    // captured by value into the blocking closure below.
    let decoys = policy.decoy_addresses(target, real_source);
    let src_port = policy.random_source_port().unwrap_or_else(|| {
        // The application-layer path would let the kernel pick. Without that
        // luxury here, use the upper half of the ephemeral range.
        32768 + (rand::random::<u16>() / 2)
    });

    // Run the (potentially blocking) raw I/O in spawn_blocking — pnet's
    // TransportSender does sync send_to. The policy `Arc` is moved into the
    // task so the evasion manager (still inside it) outlives the SYN forge.
    let policy_for_blocking = Arc::clone(&policy);
    let res = tokio::task::spawn_blocking(move || -> Result<PortState> {
        let mut chan = RawTcpChannel::open_ipv4(4096)?;
        let evasion = policy_for_blocking.evasion();

        // 1. Send one SYN per decoy. Each SYN sets its IP source to that
        //    decoy address so the target sees the scan as coming from N
        //    addresses simultaneously (classic nmap -D behavior).
        for src in &decoys {
            let src_v4 = match src {
                IpAddr::V4(v4) => *v4,
                IpAddr::V6(_) => continue, // skip IPv6 decoys when probing v4
            };
            let pkt = build_syn(src_v4, target_v4, src_port, port, evasion);
            if let Err(e) = chan.send_ipv4(&pkt, target) {
                debug!("decoy SYN to {} via src={} failed: {:?}", target, src_v4, e);
            }
        }

        // 2. Wait for a TCP reply *from the real target* with our local port.
        let deadline_started = Instant::now();
        let _ = deadline_started; // silence unused on platforms where logging is off
        let outcome = await_ipv4_match(&mut chan.receiver, probe_timeout, |ip_pkt: &Ipv4Packet| {
            if ip_pkt.get_source() != target_v4 {
                return false;
            }
            let payload = ip_pkt.payload();
            if let Some(tcp) = TcpPacket::new(payload) {
                tcp.get_source() == port
                    && tcp.get_destination() == src_port
                    && (tcp.get_flags() & (TcpFlags::SYN | TcpFlags::ACK | TcpFlags::RST)) != 0
            } else {
                false
            }
        })?;

        let _ = real_source_v4; // already captured in `decoys`
        let state = match outcome {
            None => PortState::Filtered,
            Some((_, raw)) => {
                let ip_pkt = Ipv4Packet::new(&raw).unwrap();
                let tcp = TcpPacket::new(ip_pkt.payload()).unwrap();
                let flags = tcp.get_flags();
                if flags & TcpFlags::RST != 0 {
                    PortState::Closed
                } else if flags & (TcpFlags::SYN | TcpFlags::ACK) == (TcpFlags::SYN | TcpFlags::ACK)
                {
                    PortState::Open
                } else {
                    PortState::Filtered
                }
            }
        };
        Ok(state)
    })
    .await
    .map_err(|e| cynetmapper_core::error::Error::Internal {
        message: format!("raw probe join error: {}", e),
    })?;

    res
}

/// Best-effort guess of the local source IP that the kernel would pick for
/// outbound packets to `target`. Stage 4 uses this only as the "real source"
/// for the decoy shuffle; it doesn't have to match the IP the SYN-ACK comes
/// back to (the kernel routes by interface anyway).
pub fn guess_local_source_ipv4(target: Ipv4Addr) -> Ipv4Addr {
    // We open a UDP socket connected to the target to ask the kernel which
    // local IP it would use.
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect((target, 9)).is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    return v4;
                }
            }
        }
    }
    Ipv4Addr::UNSPECIFIED
}
