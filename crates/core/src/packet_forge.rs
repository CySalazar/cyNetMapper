//! IPv4 + TCP packet forging for privileged evasion.
//!
//! `EvasionManager` provides the *policy* (which decoys to use, whether to
//! fragment, what TTL to set, ...).  This module turns that policy into the
//! actual bytes that go on the wire via [`crate::raw_socket::RawTcpChannel`].

use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::{checksum as ipv4_checksum, MutableIpv4Packet};
use pnet::packet::tcp::{ipv4_checksum as tcp_ipv4_checksum, MutableTcpPacket, TcpFlags};

use crate::evasion::EvasionManager;

const IPV4_HEADER_LEN: usize = 20;
const TCP_HEADER_LEN: usize = 20;
const SYN_PACKET_LEN: usize = IPV4_HEADER_LEN + TCP_HEADER_LEN;

/// Build a SYN packet for `dst:port` from `src` with evasion knobs applied
/// according to `evasion`.
///
/// The returned buffer is exactly `SYN_PACKET_LEN` bytes and is ready to be
/// handed to `RawTcpChannel::send_ipv4`.
///
/// Evasion knobs honored:
///   - random TCP sequence number (if `randomize_tcp_seq`),
///   - random IP ID (if `randomize_ip_id`),
///   - custom TTL (if `custom_ttl` is set, else 64),
///   - bad TCP checksum (if `bad_checksum`),
///   - fragmentation flag/offset (if `fragment_packets` and a
///     `fragment_size` is set).
pub fn build_syn(
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    evasion: &EvasionManager,
) -> Vec<u8> {
    let mut buf = vec![0u8; SYN_PACKET_LEN];

    // ---- IPv4 header ----
    {
        let mut ip = MutableIpv4Packet::new(&mut buf[..IPV4_HEADER_LEN + TCP_HEADER_LEN])
            .expect("IPv4 buffer too small (BUG)");
        ip.set_version(4);
        ip.set_header_length(5); // 20 bytes / 4
        ip.set_total_length(SYN_PACKET_LEN as u16);
        ip.set_identification(evasion.get_random_ip_id().unwrap_or(0));
        // Fragmentation: more-fragments flag + offset 0 when requested.
        if evasion.get_fragment_size().is_some() {
            // 0x2000 in the flags+offset field == "More Fragments" set,
            // offset 0. Real fragmentation would need multiple packets; this
            // sets MF on the first one (still useful to make DPI middleboxes
            // unhappy).
            ip.set_flags(0b001);
        } else {
            ip.set_flags(0b010); // Don't Fragment
        }
        ip.set_fragment_offset(0);
        ip.set_ttl(evasion.get_custom_ttl().unwrap_or(64));
        ip.set_next_level_protocol(IpNextHeaderProtocols::Tcp);
        ip.set_source(src);
        ip.set_destination(dst);
        // Checksum computed last after all header fields are set.
        let cksum = ipv4_checksum(&ip.to_immutable());
        ip.set_checksum(cksum);
    }

    // ---- TCP header ----
    {
        let mut tcp = MutableTcpPacket::new(&mut buf[IPV4_HEADER_LEN..])
            .expect("TCP buffer too small (BUG)");
        tcp.set_source(src_port);
        tcp.set_destination(dst_port);
        tcp.set_sequence(evasion.get_random_tcp_sequence().unwrap_or(0));
        tcp.set_acknowledgement(0);
        tcp.set_data_offset(5); // 20 bytes / 4
        tcp.set_reserved(0);
        tcp.set_flags(TcpFlags::SYN);
        tcp.set_window(65535);
        tcp.set_urgent_ptr(0);

        let cksum = if evasion.use_bad_checksum() {
            // Deliberately wrong.
            0xDEAD
        } else {
            tcp_ipv4_checksum(&tcp.to_immutable(), &src, &dst)
        };
        tcp.set_checksum(cksum);
    }

    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evasion::{EvasionConfig, EvasionConfigBuilder, EvasionManager};
    use pnet::packet::Packet;

    #[test]
    fn build_syn_default_config_is_well_formed() {
        let mgr = EvasionManager::new(EvasionConfig::default());
        let bytes = build_syn(
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv4Addr::new(10, 0, 0, 2),
            54321,
            80,
            &mgr,
        );
        assert_eq!(bytes.len(), SYN_PACKET_LEN);

        let ip = pnet::packet::ipv4::Ipv4Packet::new(&bytes).unwrap();
        assert_eq!(ip.get_version(), 4);
        assert_eq!(ip.get_header_length(), 5);
        assert_eq!(
            ip.get_next_level_protocol(),
            IpNextHeaderProtocols::Tcp
        );
        assert_eq!(ip.get_destination(), std::net::Ipv4Addr::new(10, 0, 0, 2));

        let tcp = pnet::packet::tcp::TcpPacket::new(ip.payload()).unwrap();
        assert_eq!(tcp.get_destination(), 80);
        assert_eq!(tcp.get_flags() & TcpFlags::SYN, TcpFlags::SYN);
    }

    #[test]
    fn build_syn_bad_checksum_is_deliberately_invalid() {
        let cfg = EvasionConfigBuilder::new().with_bad_checksum().build();
        let mgr = EvasionManager::new(cfg);
        let bytes = build_syn(
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv4Addr::new(10, 0, 0, 2),
            12345,
            22,
            &mgr,
        );
        let ip = pnet::packet::ipv4::Ipv4Packet::new(&bytes).unwrap();
        let tcp = pnet::packet::tcp::TcpPacket::new(ip.payload()).unwrap();
        assert_eq!(tcp.get_checksum(), 0xDEAD);
    }

    #[test]
    fn build_syn_with_fragmentation_sets_more_fragments_flag() {
        let cfg = EvasionConfigBuilder::new()
            .with_fragmentation(Some(8))
            .build();
        let mgr = EvasionManager::new(cfg);
        let bytes = build_syn(
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv4Addr::new(10, 0, 0, 2),
            12345,
            22,
            &mgr,
        );
        let ip = pnet::packet::ipv4::Ipv4Packet::new(&bytes).unwrap();
        assert_eq!(ip.get_flags() & 0b001, 0b001, "MF flag must be set");
    }
}
