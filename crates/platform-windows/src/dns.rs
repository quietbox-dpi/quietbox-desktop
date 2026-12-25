//! Transparent system-wide port 53 DNS interception via WinDivert, TCP included (`dns_tcp`).
//! Outbound DNS queries are answered through `dns_resolver::Server` and injected back as
//! inbound replies on the same interface, leaving Windows adapter DNS settings untouched.
use crate::{dns_tcp, windivert::{Address, Handle}};
use core_engine::packet::TcpPacket;
use dns_resolver::Server;
use std::{
    io,
    net::IpAddr,
    sync::Arc,
};
use tokio::{
    runtime::Handle as RtHandle,
    sync::{Semaphore, mpsc},
};

const MAX_PACKET: usize = 65535;
const MAX_IN_FLIGHT: usize = 256;
const UDP_PROTO: u8 = 17;

struct ShutdownOnDrop(Handle);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// Builds the WinDivert filter for outgoing DNS, optionally exempting a plain upstream.
pub fn filter(except: Option<IpAddr>) -> String {
    let base = "outbound and !loopback and !impostor and ((udp and udp.DstPort == 53 and udp.PayloadLength >= 12) or (tcp and tcp.DstPort == 53))";
    match except {
        None => base.to_string(),
        Some(IpAddr::V4(v4)) => format!("{base} and (ipv6 or ip.DstAddr != {v4})"),
        Some(IpAddr::V6(v6)) => format!("{base} and (ip or ipv6.DstAddr != {v6})"),
    }
}

pub struct DnsRelay {
    handle: Handle,
    server: Arc<Server>,
}

impl DnsRelay {
    pub fn open(server: Arc<Server>) -> io::Result<Self> {
        // Higher priority (1) than the DPI queue (0) so both handles coexist cleanly.
        let handle = Handle::open(&filter(server.plain_addr()), 1)?;
        Ok(DnsRelay { handle, server })
    }

    /// Runs until dropped.
    pub async fn run(self) -> io::Result<()> {
        let guard = ShutdownOnDrop(self.handle.clone());
        let handle = self.handle;
        let server = self.server;
        let rt = RtHandle::current();
        let limit = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
        let (tcp, packets) = mpsc::channel(MAX_IN_FLIGHT);
        let injector = handle.clone();
        let answer_tcp = dns_tcp::serve(packets, server.clone(), limit.clone(), move |raw, addr| {
            let _ = injector.send(raw, addr);
        });
        let pump = tokio::task::spawn_blocking(move || pump(handle, server, rt, limit, tcp));
        // `pump` owns the channel, so both end together
        let (result, ()) = tokio::join!(pump, answer_tcp);
        drop(guard);
        result.map_err(io::Error::other)?
    }
}

fn pump(handle: Handle, server: Arc<Server>, rt: RtHandle, limit: Arc<Semaphore>, tcp: mpsc::Sender<dns_tcp::Packet>) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    while let Some((n, addr)) = handle.recv(&mut buf)? {
        let raw = &buf[..n];
        if TcpPacket::parse(raw).is_some() {
            let _ = tcp.try_send((raw.to_vec(), addr)); // if full, the client sends it again
            continue;
        }
        let Some(pkt) = parse_udp(raw) else {
            let _ = handle.send(raw, &addr);
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let query = pkt.payload.to_vec();
        let (src, dst, sport, dport) = (pkt.src, pkt.dst, pkt.sport, pkt.dport);
        let handle = handle.clone();
        let server = server.clone();
        rt.spawn(async move {
            let max_udp = client_max_udp_payload(&query);
            let reply = match server.exchange(&query).await {
                Ok(ans) if ans.len() <= max_udp => Some(ans),
                Ok(ans) => Some(truncate_reply(&query, &ans)),
                Err(_) => servfail_reply(&query),
            };
            if let Some(payload) = reply
                && let Some(raw_reply) = build_udp_reply(dst, src, dport, sport, &payload)
            {
                let _ = handle.send(&raw_reply, &inbound(addr, dst.is_ipv6()));
            }
            drop(permit);
        });
    }
    Ok(())
}

/// The address for a reply with finished checksums to a packet captured with `addr`.
pub(crate) fn inbound(mut addr: Address, v6: bool) -> Address {
    addr.set_sniffed(false);
    addr.set_outbound(false);
    addr.set_loopback(false);
    addr.set_impostor(true);
    addr.set_ipv6(v6);
    addr.set_ip_checksum(true);
    addr.set_tcp_checksum(true);
    addr.set_udp_checksum(true);
    addr
}

struct ParsedUdp<'a> {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &'a [u8],
}

fn parse_udp(raw: &[u8]) -> Option<ParsedUdp<'_>> {
    let (src, dst, l4, end) = match raw.first()? >> 4 {
        4 if raw.len() >= 28 => {
            let total = u16::from_be_bytes([raw[2], raw[3]]) as usize;
            let frag = u16::from_be_bytes([raw[6], raw[7]]) & 0x3FFF != 0;
            if raw[9] != UDP_PROTO || frag || total > raw.len() {
                return None;
            }
            let ihl = (raw[0] & 0x0F) as usize * 4;
            if ihl < 20 || ihl + 8 > total {
                return None;
            }
            let src = IpAddr::from(<[u8; 4]>::try_from(&raw[12..16]).ok()?);
            let dst = IpAddr::from(<[u8; 4]>::try_from(&raw[16..20]).ok()?);
            (src, dst, ihl, total)
        }
        6 if raw.len() >= 48 => {
            let plen = u16::from_be_bytes([raw[4], raw[5]]) as usize;
            let total = 40 + plen;
            if total > raw.len() {
                return None;
            }
            let (mut next, mut at) = (raw[6], 40usize);
            while matches!(next, 0 | 43 | 60) {
                next = *raw.get(at)?;
                at += 8 + *raw.get(at + 1)? as usize * 8;
            }
            if next != UDP_PROTO || at + 8 > total {
                return None;
            }
            let src = IpAddr::from(<[u8; 16]>::try_from(&raw[8..24]).ok()?);
            let dst = IpAddr::from(<[u8; 16]>::try_from(&raw[24..40]).ok()?);
            (src, dst, at, total)
        }
        _ => return None,
    };
    let udp_len = u16::from_be_bytes([raw[l4 + 4], raw[l4 + 5]]) as usize;
    if udp_len < 8 || l4 + udp_len > end {
        return None;
    }
    let sport = u16::from_be_bytes([raw[l4], raw[l4 + 1]]);
    let dport = u16::from_be_bytes([raw[l4 + 2], raw[l4 + 3]]);
    Some(ParsedUdp { src, dst, sport, dport, payload: &raw[l4 + 8..l4 + udp_len] })
}

/// Builds a complete IPv4 or IPv6 UDP packet with valid header and UDP checksums.
pub(crate) fn build_udp_reply(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8usize.checked_add(payload.len())?).ok()?;
    let (mut pkt, l4) = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = u16::try_from(20 + udp_len as usize).ok()?;
            let mut p = Vec::with_capacity(total as usize);
            p.extend([0x45, 0]);
            p.extend(total.to_be_bytes());
            p.extend(fastrand::u16(1..).to_be_bytes());
            p.extend([0, 0, 64, UDP_PROTO, 0, 0]);
            p.extend(s.octets());
            p.extend(d.octets());
            let sum = !fold(sum_words(&p));
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            (p, 20usize)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut p = Vec::with_capacity(40 + udp_len as usize);
            p.extend([0x60, 0, 0, 0]);
            p.extend(udp_len.to_be_bytes());
            p.extend([UDP_PROTO, 64]);
            p.extend(s.octets());
            p.extend(d.octets());
            (p, 40usize)
        }
        _ => return None,
    };
    pkt.extend(sport.to_be_bytes());
    pkt.extend(dport.to_be_bytes());
    pkt.extend(udp_len.to_be_bytes());
    pkt.extend([0, 0]);
    pkt.extend(payload);
    let addrs = if pkt[0] >> 4 == 6 { &pkt[8..40] } else { &pkt[12..20] };
    // RFC 768: a computed UDP checksum of 0 must be transmitted as 0xFFFF.
    let sum = match !fold(sum_words(addrs) + sum_words(&pkt[l4..]) + UDP_PROTO as u64 + udp_len as u64) {
        0 => 0xFFFF,
        s => s,
    };
    pkt[l4 + 6..l4 + 8].copy_from_slice(&sum.to_be_bytes());
    Some(pkt)
}

fn sum_words(d: &[u8]) -> u64 {
    d.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u64).sum()
}

fn fold(mut s: u64) -> u16 {
    while s > 0xFFFF {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

/// Returns the end offset of the DNS question section (immediately after QNAME/QTYPE/QCLASS).
fn question_end(msg: &[u8]) -> Option<usize> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let mut at = 12usize;
    for _ in 0..qdcount {
        at = skip_name(msg, at)?;
        at = at.checked_add(4)?;
        if at > msg.len() {
            return None;
        }
    }
    Some(at)
}

fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)?;
        if len == 0 {
            return Some(at + 1);
        }
        if len & 0xC0 == 0xC0 {
            return (at + 2 <= msg.len()).then_some(at + 2);
        }
        at = at.checked_add(1 + len as usize)?;
        if at > msg.len() {
            return None;
        }
    }
}

/// Reads the requester's EDNS0 UDP payload size (RFC 6891), or 512 if absent.
fn client_max_udp_payload(query: &[u8]) -> usize {
    let Some(mut at) = question_end(query) else { return 512 };
    let an = u16::from_be_bytes([query[6], query[7]]) as usize;
    let ns = u16::from_be_bytes([query[8], query[9]]) as usize;
    let ar = u16::from_be_bytes([query[10], query[11]]) as usize;
    for i in 0..(an + ns + ar) {
        let Some(next) = skip_name(query, at) else { break };
        if next + 10 > query.len() {
            break;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rclass = u16::from_be_bytes([query[next + 2], query[next + 3]]);
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        if i >= an + ns && rtype == 41 {
            return (rclass as usize).max(512);
        }
        at = next + 10 + rdlen;
    }
    512
}

/// Builds an RFC 1035 SERVFAIL response preserving the query ID, RD bit and question section.
pub(crate) fn servfail_reply(query: &[u8]) -> Option<Vec<u8>> {
    let end = question_end(query)?;
    let mut out = query[..end].to_vec();
    out[2] = 0x80 | (query[2] & 0x79); // QR=1, keep OPCODE and RD
    out[3] = 0x82; // RA=1, RCODE=SERVFAIL (2)
    out[6..12].fill(0); // AN/NS/AR = 0
    Some(out)
}

/// Returns a minimal truncated (TC=1) reply when the upstream answer exceeds the client's UDP limit.
fn truncate_reply(query: &[u8], answer: &[u8]) -> Vec<u8> {
    let end = question_end(query).unwrap_or(12);
    let mut out = query[..end].to_vec();
    out[2] = (answer[2] | 0x82) & !0x04; // QR=1, TC=1
    out[3] = answer[3];
    out[6..12].fill(0);
    out
}

/// Clears the Windows DNS Client (`Dnscache`) cache so poisoned records are evicted immediately.
#[allow(unsafe_code)]
pub fn flush_cache() {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::FreeLibrary,
        System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
    };
    let name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    // SAFETY: `name` is NUL-terminated UTF-16 and loaded strictly from System32.
    let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return;
    }
    // SAFETY: `DnsFlushResolverCache` takes no arguments and returns BOOL.
    unsafe {
        if let Some(sym) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) {
            let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(sym);
            let _ = f();
        }
        let _ = FreeLibrary(module);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_engine::packet::checksums_ok;

    #[test]
    fn filter_exempts_only_matching_family() {
        let f = filter(None);
        assert!(f.contains("udp.DstPort == 53") && f.contains("tcp.DstPort == 53") && !f.contains("DstAddr"));
        let f4 = filter(Some("8.8.8.8".parse().unwrap()));
        assert!(f4.contains("(ipv6 or ip.DstAddr != 8.8.8.8)"));
        let f6 = filter(Some("2606:4700:4700::1111".parse().unwrap()));
        assert!(f6.contains("(ip or ipv6.DstAddr != 2606:4700:4700::1111)"));
    }

    #[test]
    fn builds_valid_v4_and_v6_udp_replies() {
        let payload = b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00";
        for (src, dst) in [
            ("1.1.1.1".parse().unwrap(), "192.168.1.10".parse().unwrap()),
            ("2606:4700:4700::1111".parse().unwrap(), "2001:db8::1".parse().unwrap()),
        ] {
            let pkt = build_udp_reply(src, dst, 53, 54321, payload).unwrap();
            assert!(checksums_ok(&pkt));
            let parsed = parse_udp(&pkt).unwrap();
            assert_eq!((parsed.src, parsed.dst, parsed.sport, parsed.dport, parsed.payload), (src, dst, 53, 54321, &payload[..]));
        }
    }

    #[test]
    fn edns0_and_servfail_handling() {
        // Query for "a.com" with an EDNS0 OPT record advertising 1232 bytes.
        let mut q = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            1, b'a', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
            0, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0, // OPT, UDP size = 0x04D0 (1232)
        ];
        assert_eq!(client_max_udp_payload(&q), 1232);
        let sf = servfail_reply(&q).unwrap();
        assert_eq!(&sf[0..2], &[0xAB, 0xCD]);
        assert_eq!(sf[2] & 0x81, 0x81); // QR=1, RD=1
        assert_eq!(sf[3] & 0x0F, 2); // SERVFAIL
        assert_eq!(sf.len(), 23); // header + question only
        q[11] = 0; // no additional records
        assert_eq!(client_max_udp_payload(&q[..23]), 512);
    }
}
