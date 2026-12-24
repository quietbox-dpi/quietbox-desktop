//! WinDivert capture/injection loop feeding `core_engine::engine::Engine`.
use crate::windivert::{Address, Handle};
use core_engine::engine::{Engine, OutPacket, Verdict};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Instant,
};

const MAX_PACKET: usize = 65535;
const ERROR_INVALID_PARAMETER: i32 = 87;
const WSAEMSGSIZE: i32 = 10040;

/// The engine in use; `None` lets everything through.
pub type Shared = Arc<Mutex<Option<Engine>>>;

/// Outgoing HTTP/HTTPS, QUIC and Discord voice, plus inbound ICMP Time Exceeded so low-TTL
/// fakes do not disrupt connections.
pub const FILTER: &str = "(outbound and !loopback and !impostor and (\
    (tcp and (tcp.DstPort == 80 or tcp.DstPort == 443) and (tcp.Syn or tcp.Rst or tcp.PayloadLength > 0)) \
    or (udp and (udp.DstPort == 443 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 50100)) and udp.PayloadLength > 0)\
)) or (inbound and !loopback and ((icmp and icmp.Type == 11) or (icmpv6 and icmpv6.Type == 3)))";

struct ShutdownOnDrop(Handle);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

pub struct Queue {
    handle: Handle,
}

impl Queue {
    pub fn open() -> io::Result<Self> {
        Ok(Queue { handle: Handle::open(FILTER, 0)? })
    }

    /// Runs until the returned future is dropped or WinDivert reports an unrecoverable error.
    pub async fn run(self, engine: Shared) -> io::Result<()> {
        let guard = ShutdownOnDrop(self.handle.clone());
        let handle = self.handle;
        let result = tokio::task::spawn_blocking(move || pump(handle, engine))
            .await
            .map_err(io::Error::other)?;
        drop(guard);
        result
    }
}

fn pump(handle: Handle, engine: Shared) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_PACKET];
    let mut out: Vec<OutPacket> = Vec::with_capacity(16);
    while let Some((n, addr)) = handle.recv(&mut buf)? {
        let raw = &buf[..n];
        if !addr.outbound() {
            if !is_desync_icmp_error(raw) {
                let _ = handle.send(raw, &addr);
            }
            continue;
        }
        let verdict = match &mut *engine.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(e) => e.process(raw, Instant::now(), &mut out),
            None => Verdict::Pass,
        };
        if verdict == Verdict::Pass {
            let _ = handle.send(raw, &addr);
            out.clear();
            continue;
        }
        // WFP tracks outbound UDP flows at ALE above WinDivert's network layer, so no opener
        // packet is needed here as on Linux conntrack.
        for pkt in out.drain(..) {
            let _ = send_crafted(&handle, &pkt, &addr);
        }
    }
    Ok(())
}

/// Injects a packet built by `core-engine`. Marking all checksum bits valid prevents WinDivert
/// and NIC offloading from recalculating and "fixing" intentional `badsum` fakes.
fn send_crafted(handle: &Handle, pkt: &OutPacket, template: &Address) -> io::Result<()> {
    let mut addr = *template;
    addr.set_sniffed(false);
    addr.set_outbound(true);
    addr.set_loopback(false);
    addr.set_impostor(true);
    addr.set_ipv6(pkt.data.first().is_some_and(|b| b >> 4 == 6));
    addr.set_ip_checksum(true);
    addr.set_tcp_checksum(true);
    addr.set_udp_checksum(true);
    match (handle.send(&pkt.data, &addr), &pkt.fallback) {
        (Err(e), Some(fb)) if matches!(e.raw_os_error(), Some(WSAEMSGSIZE | ERROR_INVALID_PARAMETER)) => {
            handle.send(fb, &addr)
        }
        (r, _) => r,
    }
}

/// True if an inbound ICMP/ICMPv6 Time Exceeded quotes one of the ports we send low-TTL fakes to.
/// Leaves unrelated diagnostics such as `tracert` intact.
fn is_desync_icmp_error(raw: &[u8]) -> bool {
    let embedded = match raw.first().map(|b| b >> 4) {
        Some(4) if raw.len() >= 28 => {
            let ihl = (raw[0] & 0x0F) as usize * 4;
            if ihl < 20 || raw[9] != 1 || raw.len() < ihl + 8 || raw[ihl] != 11 {
                return false;
            }
            &raw[ihl + 8..]
        }
        Some(6) if raw.len() >= 48 => {
            if raw[6] != 58 || raw[40] != 3 {
                return false;
            }
            &raw[48..]
        }
        _ => return false,
    };
    let (proto, l4) = match embedded.first().map(|b| b >> 4) {
        Some(4) if embedded.len() >= 24 => {
            let ihl = (embedded[0] & 0x0F) as usize * 4;
            if ihl < 20 || embedded.len() < ihl + 4 {
                return false;
            }
            (embedded[9], &embedded[ihl..])
        }
        Some(6) if embedded.len() >= 44 => (embedded[6], &embedded[40..]),
        _ => return false,
    };
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    match proto {
        6 => matches!(dport, 80 | 443),
        17 => dport == 443 || (19294..=19344).contains(&dport) || (50000..=50100).contains(&dport),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icmp_v4_time_exceeded(inner_proto: u8, inner_dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 20 + 8 + 20 + 8];
        p[0] = 0x45;
        p[9] = 1; // ICMP
        p[20] = 11; // Time Exceeded
        p[28] = 0x45; // embedded IPv4
        p[28 + 9] = inner_proto;
        p[28 + 20 + 2..28 + 20 + 4].copy_from_slice(&inner_dport.to_be_bytes());
        p
    }

    fn icmp_v6_time_exceeded(inner_proto: u8, inner_dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40 + 8 + 40 + 8];
        p[0] = 0x60;
        p[6] = 58; // ICMPv6
        p[40] = 3; // Time Exceeded
        p[48] = 0x60; // embedded IPv6
        p[48 + 6] = inner_proto;
        p[48 + 40 + 2..48 + 40 + 4].copy_from_slice(&inner_dport.to_be_bytes());
        p
    }

    #[test]
    fn filters_only_desync_icmp_errors() {
        assert!(is_desync_icmp_error(&icmp_v4_time_exceeded(6, 443)));
        assert!(is_desync_icmp_error(&icmp_v4_time_exceeded(6, 80)));
        assert!(is_desync_icmp_error(&icmp_v4_time_exceeded(17, 443)));
        assert!(is_desync_icmp_error(&icmp_v4_time_exceeded(17, 50050)));
        assert!(is_desync_icmp_error(&icmp_v6_time_exceeded(6, 443)));
        assert!(!is_desync_icmp_error(&icmp_v4_time_exceeded(1, 0))); // tracert ICMP
        assert!(!is_desync_icmp_error(&icmp_v4_time_exceeded(17, 33434))); // tracert UDP
        assert!(!is_desync_icmp_error(&icmp_v6_time_exceeded(6, 22)));
        assert!(!is_desync_icmp_error(&[0x45; 10]));
    }
}
