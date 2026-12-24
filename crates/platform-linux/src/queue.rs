//! NFQUEUE loop feeding the engine, and raw sockets for what it injects.
use crate::firewall::{MARK, QUEUE};
use core_engine::{engine::{Engine, OutPacket, Verdict}, packet::TcpPacket};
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
    v4: Socket,
    /// Absent where IPv6 is disabled.
    v6: Option<Socket>,
}

fn raw_socket(domain: Domain) -> io::Result<Socket> {
    let s = Socket::new(domain, Type::RAW, Some(Protocol::from(IPPROTO_RAW)))?;
    s.set_mark(MARK)?;
    Ok(s)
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
        Ok(Queue { queue, v4: raw_socket(Domain::IPV4)?, v6: raw_socket(Domain::IPV6).ok() })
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
            for p in out.drain(..) {
                // TCP retransmits what could not be sent
                let _ = self.send(&p);
            }
            msg.set_verdict(if verdict == Verdict::Drop { nfq::Verdict::Drop } else { nfq::Verdict::Accept });
            self.queue.get_mut().verdict(msg)?;
        }
    }

    fn send(&self, p: &OutPacket) -> io::Result<()> {
        let dst = TcpPacket::parse(&p.data).ok_or(io::ErrorKind::InvalidData)?.addrs().1;
        let socket = if dst.is_ipv6() { self.v6.as_ref().ok_or(io::ErrorKind::Unsupported)? } else { &self.v4 };
        let to = SocketAddr::new(dst, 0).into();
        match (socket.send_to(&p.data, &to), &p.fallback) {
            (Err(e), Some(f)) if e.raw_os_error() == Some(EMSGSIZE) => socket.send_to(f, &to),
            (r, _) => r,
        }
        .map(|_| ())
    }
}
