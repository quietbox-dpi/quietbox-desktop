//! NFQUEUE loop feeding the engine, and raw sockets for what it injects.
use crate::firewall::{MARK, MARK_TRACKED, QUEUE};
use core_engine::{engine::{Engine, OutPacket, Verdict}, packet::{self, UdpPacket}};
use socket2::{Domain, Protocol, Socket, Type};
use std::{io, net::SocketAddr, sync::{Arc, Mutex}, time::Instant};
use tokio::io::unix::AsyncFd;

const IPPROTO_RAW: i32 = 255;
const EMSGSIZE: i32 = 90;
const ENOBUFS: i32 = 105;

/// The engine in use; `None` lets everything through.
pub type Shared = Arc<Mutex<Option<Engine>>>;

pub struct Queue {
    queue: AsyncFd<nfq::Queue>,
    replacements: Sockets,
    openers: Sockets,
}

struct Sockets {
    v4: Socket,
    /// Absent where IPv6 is disabled.
    v6: Option<Socket>,
}

fn raw_socket(domain: Domain, mark: u32) -> io::Result<Socket> {
    let s = Socket::new(domain, Type::RAW, Some(Protocol::from(IPPROTO_RAW)))?;
    s.set_mark(mark)?;
    Ok(s)
}

/// Replacing the first packet of a UDP flow leaves conntrack without an entry, and a stateful
/// firewall would then refuse the replies. This packet makes the entry and dies at the first
/// router. zapret turns the original into such a packet, but newer kernels check what we change.
fn opener(raw: &[u8]) -> Option<OutPacket> {
    let p = UdpPacket::parse(raw)?;
    Some(OutPacket { data: p.build(1, p.ip_id(), true, &[])?, fallback: None })
}

impl Queue {
    pub fn open() -> io::Result<Self> {
        let mut queue = nfq::Queue::open()?;
        queue.bind(QUEUE)?;
        queue.set_fail_open(QUEUE, true)?;
        queue.set_queue_max_len(QUEUE, 4096)?;
        queue.set_recv_enobufs(false)?;
        queue.set_nonblocking(true);
        // SAFETY: nfq::Queue owns its socket, never replaces it, and is only dropped with the AsyncFd.
        #[allow(unsafe_code)]
        let queue = unsafe { AsyncFd::register(queue) }?;
        Ok(Queue { queue, replacements: Sockets::open(MARK)?, openers: Sockets::open(MARK_TRACKED)? })
    }

    /// Runs until dropped.
    pub async fn run(mut self, engine: Shared) -> io::Result<()> {
        let mut out = vec![];
        loop {
            let received = match self.queue.readable_mut().await?.try_io(|q| q.get_mut().recv()) {
                Ok(r) => r,
                Err(_) => continue, // nothing left to read
            };
            let mut msg = match received {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(ENOBUFS) => continue,
                Err(e) => return Err(e),
            };
            let verdict = match &mut *engine.lock().unwrap_or_else(|e| e.into_inner()) {
                Some(e) => e.process(msg.get_payload(), Instant::now(), &mut out),
                None => Verdict::Pass,
            };
            if verdict == Verdict::Drop && let Some(p) = opener(msg.get_payload()) {
                let _ = self.openers.send(&p);
            }
            for p in out.drain(..) {
                // TCP and QUIC retransmit what could not be sent
                let _ = self.replacements.send(&p);
            }
            msg.set_verdict(if verdict == Verdict::Drop { nfq::Verdict::Drop } else { nfq::Verdict::Accept });
            self.queue.get_mut().verdict(msg)?;
        }
    }
}

impl Sockets {
    fn open(mark: u32) -> io::Result<Self> {
        Ok(Sockets { v4: raw_socket(Domain::IPV4, mark)?, v6: raw_socket(Domain::IPV6, mark).ok() })
    }

    fn send(&self, p: &OutPacket) -> io::Result<()> {
        let dst = packet::addrs(&p.data).ok_or(io::ErrorKind::InvalidData)?.1;
        let socket = if dst.is_ipv6() { self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)? } else { &self.v4 };
        let to = SocketAddr::new(dst, 0).into();
        match (socket.send_to(&p.data, &to), &p.fallback) {
            (Err(e), Some(f)) if e.raw_os_error() == Some(EMSGSIZE) => socket.send_to(f, &to),
            (r, _) => r,
        }
        .map(|_| ())
    }
}
