//! Raw-socket I/O for privileged evasion (decoy / fragmentation /
//! source-IP spoofing / bad checksum).
//!
//! This module wraps `pnet`'s `transport_channel` API.  The pieces are kept
//! deliberately small so the probes crate can layer protocol-specific
//! behaviour (`RawTcpProbe`) on top without leaking pnet types into the
//! cynetmapper public API more than necessary.
//!
//! Privilege detection lives in [`crate::policy::detect_privileges`]; this
//! module assumes the caller has already confirmed that the process can open
//! raw sockets.

use std::time::Duration;

use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::Packet;
use pnet::transport::{
    transport_channel, TransportChannelType, TransportReceiver, TransportSender,
};

use crate::error::{Error, Result};
use crate::types::IpAddr;

/// Errors produced by the raw-socket layer.
#[derive(Debug, thiserror::Error)]
pub enum RawSocketError {
    #[error("failed to open raw transport channel: {0}")]
    Open(String),

    #[error("packet send failed: {0}")]
    Send(String),

    #[error("packet receive failed: {0}")]
    Receive(String),

    #[error("unsupported address family for raw sockets")]
    UnsupportedAddressFamily,
}

impl From<RawSocketError> for Error {
    fn from(e: RawSocketError) -> Self {
        Error::Internal {
            message: e.to_string(),
        }
    }
}

/// Holds the transport sender + receiver used by a privileged probe.
pub struct RawTcpChannel {
    pub sender: TransportSender,
    pub receiver: TransportReceiver,
}

impl RawTcpChannel {
    /// Open a layer-3 IPv4 + TCP raw channel.
    ///
    /// IPv6 is intentionally left out of stage 4 — pnet's IPv6 layer-3 support
    /// has caveats and the typical evasion techniques (decoys / IP spoofing /
    /// fragmentation) are routinely defeated by IPv6-aware middleboxes anyway.
    pub fn open_ipv4(buffer_size: usize) -> Result<Self> {
        let channel_type = TransportChannelType::Layer3(IpNextHeaderProtocols::Tcp);
        let (sender, receiver) = transport_channel(buffer_size, channel_type)
            .map_err(|e| RawSocketError::Open(e.to_string()))?;
        Ok(Self { sender, receiver })
    }

    /// Send a fully-formed IPv4 packet (caller is responsible for header
    /// fields, including source IP and checksum).
    pub fn send_ipv4(&mut self, packet_bytes: &[u8], dst: IpAddr) -> Result<usize> {
        let dst_std: std::net::IpAddr = dst.into();
        let pkt = Ipv4Packet::new(packet_bytes).ok_or_else(|| {
            RawSocketError::Send("could not parse IPv4 packet for send".into())
        })?;
        self.sender
            .send_to(pkt, dst_std)
            .map_err(|e| RawSocketError::Send(e.to_string()).into())
    }
}

/// Read the next IPv4+TCP packet matching `predicate` from the receiver,
/// bounded by `deadline`. Returns `None` on deadline.
///
/// Useful for waiting for a SYN-ACK reply from the real target without
/// blocking forever when the response is dropped (e.g. filtered ports).
pub fn await_ipv4_match<F>(
    rx: &mut TransportReceiver,
    deadline: Duration,
    mut predicate: F,
) -> Result<Option<(std::net::IpAddr, Vec<u8>)>>
where
    F: FnMut(&Ipv4Packet) -> bool,
{
    use pnet::transport::ipv4_packet_iter;
    let mut iter = ipv4_packet_iter(rx);
    let start = std::time::Instant::now();

    // `next_with_timeout` is not exposed; loop with a small slice timeout.
    let slice = Duration::from_millis(50);
    while start.elapsed() < deadline {
        match iter.next_with_timeout(slice) {
            Ok(Some((pkt, addr))) => {
                if predicate(&pkt) {
                    return Ok(Some((addr, pkt.packet().to_vec())));
                }
            }
            Ok(None) => continue,
            Err(e) => return Err(RawSocketError::Receive(e.to_string()).into()),
        }
    }
    Ok(None)
}
