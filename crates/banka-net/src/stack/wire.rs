use std::net::Ipv4Addr;

use smoltcp::phy::{Checksum, ChecksumCapabilities};
use smoltcp::wire::{
    IPV4_HEADER_LEN, Icmpv4DstUnreachable, Icmpv4Packet, Icmpv4Repr, IpAddress, IpProtocol, Ipv4Packet,
    Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UDP_HEADER_LEN, UdpPacket, UdpRepr,
};

pub(crate) type Mac = [u8; 6];

pub(crate) const ETH_HEADER: usize = 14;
pub(crate) const ETHERTYPE_IPV4: u16 = 0x0800;
pub(crate) const ETHERTYPE_ARP: u16 = 0x0806;
const ARP_LEN: usize = 28;
const TTL: u8 = 64;

/// The guest neither sends nor needs complete L4 checksums. The IPv4 header is always checked
/// by Linux, so that one is generated.
pub(crate) fn checksums() -> ChecksumCapabilities {
    let mut caps = ChecksumCapabilities::ignored();
    caps.ipv4 = Checksum::Tx;
    caps.icmpv4 = Checksum::Tx;
    caps
}

pub(crate) fn write_eth(buf: &mut [u8], src: Mac, dst: Mac, ethertype: u16) {
    buf[..6].copy_from_slice(&dst);
    buf[6..12].copy_from_slice(&src);
    buf[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

pub(crate) fn arp_reply(packet: &[u8], ours: Ipv4Addr, our_mac: Mac) -> Option<Vec<u8>> {
    let p = packet.get(..ARP_LEN)?;
    if p[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || p[24..28] != ours.octets() {
        return None;
    }
    let mut out = vec![0; ETH_HEADER + ARP_LEN];
    let sender: Mac = p[8..14].try_into().ok()?;
    write_eth(&mut out, our_mac, sender, ETHERTYPE_ARP);
    let a = &mut out[ETH_HEADER..];
    a[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    a[8..14].copy_from_slice(&our_mac);
    a[14..18].copy_from_slice(&ours.octets());
    a[18..28].copy_from_slice(&p[8..18]);
    Some(out)
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: IpProtocol, len: usize, f: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let repr =
        Ipv4Repr { src_addr: src, dst_addr: dst, next_header: proto, payload_len: len, hop_limit: TTL };
    let mut out = vec![0; ETH_HEADER + IPV4_HEADER_LEN + len];
    let mut ip = Ipv4Packet::new_unchecked(&mut out[ETH_HEADER..]);
    repr.emit(&mut ip, &checksums());
    f(ip.payload_mut());
    out
}

pub(crate) fn max_udp_payload(mtu: usize) -> usize {
    mtu.saturating_sub(IPV4_HEADER_LEN + UDP_HEADER_LEN)
}

pub(crate) fn udp(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    ipv4(src.0, dst.0, IpProtocol::Udp, UDP_HEADER_LEN + payload.len(), |buf| {
        UdpRepr { src_port: src.1, dst_port: dst.1 }.emit(
            &mut UdpPacket::new_unchecked(buf),
            &IpAddress::Ipv4(src.0),
            &IpAddress::Ipv4(dst.0),
            payload.len(),
            |b| b.copy_from_slice(payload),
            &checksums(),
        );
    })
}

pub(crate) fn tcp_reset(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), seg: &TcpPacket<&[u8]>) -> Vec<u8> {
    let repr = TcpRepr {
        src_port: src.1,
        dst_port: dst.1,
        control: TcpControl::Rst,
        seq_number: if seg.ack() { seg.ack_number() } else { TcpSeqNumber(0) },
        ack_number: (!seg.ack()).then(|| seg.seq_number() + seg.segment_len()),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    ipv4(src.0, dst.0, IpProtocol::Tcp, repr.buffer_len(), |buf| {
        repr.emit(
            &mut TcpPacket::new_unchecked(buf),
            &IpAddress::Ipv4(src.0),
            &IpAddress::Ipv4(dst.0),
            &checksums(),
        );
    })
}

pub(crate) fn echo_reply(ours: Ipv4Addr, guest: Ipv4Addr, packet: &[u8]) -> Option<Vec<u8>> {
    let icmp = Icmpv4Packet::new_checked(packet).ok()?;
    let Ok(Icmpv4Repr::EchoRequest { ident, seq_no, data }) = Icmpv4Repr::parse(&icmp, &checksums()) else {
        return None;
    };
    let reply = Icmpv4Repr::EchoReply { ident, seq_no, data };
    Some(ipv4(ours, guest, IpProtocol::Icmp, reply.buffer_len(), |buf| {
        reply.emit(&mut Icmpv4Packet::new_unchecked(buf), &checksums());
    }))
}

pub(crate) fn unreachable(from: Ipv4Addr, original: &[u8], reason: Icmpv4DstUnreachable) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new_checked(original).ok()?;
    let header = Ipv4Repr {
        src_addr: ip.src_addr(),
        dst_addr: ip.dst_addr(),
        next_header: ip.next_header(),
        payload_len: ip.payload().len(),
        hop_limit: ip.hop_limit(),
    };
    let quoted = ip.payload().get(..8)?;
    let repr = Icmpv4Repr::DstUnreachable { reason, header, data: quoted };
    Some(ipv4(from, ip.src_addr(), IpProtocol::Icmp, repr.buffer_len(), |buf| {
        repr.emit(&mut Icmpv4Packet::new_unchecked(buf), &checksums());
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);
    const GUEST: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);

    #[test]
    fn arp() {
        let mut req = vec![0, 1, 8, 0, 6, 4, 0, 1];
        req.extend([2, 0, 0, 0, 0, 9]);
        req.extend(GUEST.octets());
        req.extend([0; 6]);
        req.extend(GW.octets());
        let r = arp_reply(&req, GW, [2, 0, 0, 0, 0, 1]).unwrap();
        assert_eq!(&r[..14], &[2, 0, 0, 0, 0, 9, 2, 0, 0, 0, 0, 1, 8, 6]);
        assert_eq!(&r[14 + 6..14 + 8], &[0, 2]);
        assert_eq!(&r[14 + 14..14 + 18], &GW.octets());
        assert!(arp_reply(&req, GUEST, [0; 6]).is_none());
        for n in 0..req.len() {
            assert!(arp_reply(&req[..n], GW, [0; 6]).is_none());
        }
    }

    #[test]
    fn unreachable_quotes_the_original() {
        let orig = udp((GUEST, 1000), (GW, 443), b"hello world");
        let e = unreachable(GW, &orig[14..], Icmpv4DstUnreachable::PortUnreachable).unwrap();
        let ip = Ipv4Packet::new_checked(&e[14..]).unwrap();
        assert!(ip.verify_checksum());
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert!(icmp.verify_checksum());
        assert_eq!(&ip.payload()[8 + 20..], &orig[14 + 20..14 + 28]);
        assert!(unreachable(GW, &orig[14..14 + 20], Icmpv4DstUnreachable::PortUnreachable).is_none());
    }
}
