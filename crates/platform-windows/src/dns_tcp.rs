//! DNS over TCP for `dns::DnsRelay`. Windows retries over TCP when an answer is too long for UDP. The
//! connection ends in a userspace TCP stack here, so no port has to be opened on this computer.
use crate::{dns::{inbound, servfail_reply}, windivert::Address};
use core_engine::packet::{ACK, SYN, TcpPacket};
use dns_resolver::Server;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address},
};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::{Semaphore, mpsc}, task::JoinSet, time::sleep};

const MAX_SESSIONS: usize = 128;
const IDLE: Duration = Duration::from_secs(15);
/// Fits every link, IPv6 requires at least this.
const MTU: usize = 1280;

/// Client and DNS server.
type Flow = (SocketAddr, SocketAddr);

/// A packet and where it was captured or has to be injected.
pub(crate) type Packet = (Vec<u8>, Address);

#[derive(Default)]
struct Wire {
    rx: Option<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let r = f(&mut packet);
        self.0.push_back(packet);
        r
    }
}

impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.rx.take()?), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        // offloading leaves the checksums of captured packets unfinished, so they are not verified
        c.checksum = ChecksumCapabilities::ignored();
        c.checksum.ipv4 = Checksum::Tx;
        c.checksum.tcp = Checksum::Tx;
        c
    }
}

struct Session {
    /// Tells an answer for an earlier connection on the same ports apart.
    id: u64,
    handle: SocketHandle,
    /// Where the client's last packet came from, for the replies.
    addr: Address,
    seen: Instant,
    received: Vec<u8>,
    unsent: Vec<u8>,
    /// Queries without an answer yet.
    waiting: usize,
}

struct Stack {
    wire: Wire,
    iface: Interface,
    sockets: SocketSet<'static>,
    sessions: HashMap<Flow, Session>,
    epoch: Instant,
    next_id: u64,
}

impl Stack {
    fn new() -> Self {
        let mut wire = Wire::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = fastrand::u64(..); // for unpredictable sequence numbers
        let mut iface = Interface::new(config, &mut wire, SmolInstant::ZERO);
        // Accept packets to any server: they must be routed to an address of our own. These are
        // reserved for documentation.
        let (v4, v6) = (Ipv4Address::new(192, 0, 2, 1), Ipv6Address::new(0x2001, 0xDB8, 0, 0, 0, 0, 0, 1));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(v4.into(), 32)).expect("room for two addresses");
            a.push(IpCidr::new(v6.into(), 128)).expect("room for two addresses");
        });
        iface.routes_mut().add_default_ipv4_route(v4).expect("room for two routes");
        iface.routes_mut().add_default_ipv6_route(v6).expect("room for two routes");
        Stack { wire, iface, sockets: SocketSet::new(vec![]), sessions: HashMap::new(), epoch: Instant::now(), next_id: 0 }
    }

    fn poll_iface(&mut self) {
        let now = SmolInstant::from_millis(self.epoch.elapsed().as_millis() as i64);
        self.iface.poll(now, &mut self.wire, &mut self.sockets);
    }

    /// Handles a packet of a client. Unknown connections are reset by the stack.
    fn receive(&mut self, raw: Vec<u8>, addr: Address, out: &mut Vec<Packet>) {
        let Some(p) = TcpPacket::parse(&raw) else { return };
        let ((src, dst), (sport, dport)) = (p.addrs(), p.ports());
        let flow = (SocketAddr::new(src, sport), SocketAddr::new(dst, dport));
        if let Some(s) = self.sessions.get_mut(&flow) {
            (s.addr, s.seen) = (addr, Instant::now());
        } else if p.flags() & (SYN | ACK) == SYN && self.sessions.len() < MAX_SESSIONS {
            let buffer = |size| SocketBuffer::new(vec![0; size]);
            let mut socket = Socket::new(buffer(4096), buffer(16 * 1024));
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(IDLE.as_secs())));
            if socket.listen(IpListenEndpoint { addr: Some(IpAddress::from(dst)), port: dport }).is_ok() {
                self.next_id += 1;
                let handle = self.sockets.add(socket);
                self.sessions.insert(flow, Session { id: self.next_id, handle, addr, seen: Instant::now(), received: vec![], unsent: vec![], waiting: 0 });
            }
        }
        self.wire.rx = Some(raw);
        self.poll_iface();
        self.collect(Some(addr), out);
    }

    /// `None` closes the connection.
    fn answer(&mut self, flow: Flow, id: u64, answer: Option<Vec<u8>>) {
        let Some(s) = self.sessions.get_mut(&flow).filter(|s| s.id == id) else { return };
        s.waiting -= 1;
        s.seen = Instant::now();
        match answer.and_then(|a| Some((u16::try_from(a.len()).ok()?, a))) {
            Some((len, a)) => {
                s.unsent.extend(len.to_be_bytes());
                s.unsent.extend(a);
            }
            None => self.sockets.get_mut::<Socket>(s.handle).abort(),
        }
    }

    /// Moves data in and out of the connections and returns the new queries.
    fn poll(&mut self, out: &mut Vec<Packet>) -> Vec<(Flow, u64, Vec<u8>)> {
        self.poll_iface();
        let mut queries = vec![];
        for (&flow, s) in &mut self.sessions {
            let socket = self.sockets.get_mut::<Socket>(s.handle);
            while socket.can_recv() {
                let received = &mut s.received;
                if socket.recv(|d| { received.extend_from_slice(d); (d.len(), ()) }).is_err() {
                    break;
                }
            }
            while let Some((len, rest)) = s.received.split_first_chunk::<2>() {
                let len = u16::from_be_bytes(*len) as usize;
                let Some(query) = rest.get(..len) else { break };
                queries.push((flow, s.id, query.to_vec()));
                s.received.drain(..2 + len);
                s.waiting += 1;
            }
            if socket.can_send() && let Ok(n) = socket.send_slice(&s.unsent) {
                s.unsent.drain(..n);
            }
            let idle = s.waiting == 0 && s.unsent.is_empty();
            // `Listen` after a packet means that the stack refused it
            if socket.state() == State::Listen || (s.seen.elapsed() > IDLE * 2 && !idle) {
                socket.abort();
            } else if idle && (socket.state() == State::CloseWait || s.seen.elapsed() > IDLE) {
                socket.close();
            }
        }
        self.poll_iface();
        self.collect(None, out);
        let sockets = &mut self.sockets;
        self.sessions.retain(|_, s| {
            let open = sockets.get::<Socket>(s.handle).state() != State::Closed;
            if !open {
                sockets.remove(s.handle);
            }
            open
        });
        queries
    }

    /// Takes the packets to send. `other` is for those outside of a session, which are resets.
    fn collect(&mut self, other: Option<Address>, out: &mut Vec<Packet>) {
        for raw in self.wire.tx.drain(..) {
            let Some(p) = TcpPacket::parse(&raw) else { continue };
            let ((server, client), (sport, dport)) = (p.addrs(), p.ports());
            let flow = (SocketAddr::new(client, dport), SocketAddr::new(server, sport));
            if let Some(addr) = self.sessions.get(&flow).map(|s| s.addr).or(other) {
                out.push((raw, inbound(addr, client.is_ipv6())));
            }
        }
    }

    /// How long nothing has to be done unless something arrives.
    fn pause(&mut self) -> Duration {
        if self.sessions.is_empty() {
            return Duration::from_secs(3600);
        }
        let now = SmolInstant::from_millis(self.epoch.elapsed().as_millis() as i64);
        let next = self.iface.poll_delay(now, &self.sockets).map_or(Duration::MAX, Duration::from);
        next.clamp(Duration::from_millis(1), Duration::from_secs(1)) // the latter for idle connections
    }
}

/// Answers the queries in captured TCP packets through `server` until the channel closes. `send`
/// injects the replies.
pub(crate) async fn serve(
    mut packets: mpsc::Receiver<Packet>,
    server: Arc<Server>,
    limit: Arc<Semaphore>,
    send: impl Fn(&[u8], &Address),
) {
    let mut stack = Stack::new();
    let mut lookups = JoinSet::new();
    let mut out = vec![];
    loop {
        let pause = stack.pause();
        tokio::select! {
            p = packets.recv() => match p {
                Some((raw, addr)) => stack.receive(raw, addr, &mut out),
                None => return,
            },
            Some(Ok((flow, id, answer))) = lookups.join_next() => stack.answer(flow, id, answer),
            _ = sleep(pause) => {}
        }
        for (flow, id, query) in stack.poll(&mut out) {
            let (server, limit) = (server.clone(), limit.clone());
            lookups.spawn(async move {
                let _permit = limit.acquire_owned().await;
                let answer = server.exchange(&query).await.ok().or_else(|| servfail_reply(&query));
                (flow, id, answer)
            });
        }
        for (raw, addr) in out.drain(..) {
            send(&raw, &addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_engine::packet::{RST, checksums_ok};
    use tokio::{net::UdpSocket, time::timeout};

    fn outgoing() -> Address {
        let mut a = Address::default();
        a.set_outbound(true);
        a.data[0] = 7; // interface
        a
    }

    /// Starts `serve`; returns its input and output.
    fn start(upstream: SocketAddr) -> (mpsc::Sender<Packet>, mpsc::UnboundedReceiver<Packet>) {
        let (tx, rx) = mpsc::channel(64);
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let server = Arc::new(upstream.to_string().parse().unwrap());
        tokio::spawn(serve(rx, server, Arc::new(Semaphore::new(4)), move |raw, addr| { let _ = out_tx.send((raw.to_vec(), *addr)); }));
        (tx, out_rx)
    }

    /// Sends `data` from `client` to port 53 of `server`, closes that side at once if `fin`, and
    /// returns what came back until `len` bytes did.
    async fn talk(client: IpAddress, server: IpAddress, data: &[u8], len: usize, fin: bool, upstream: SocketAddr) -> Vec<u8> {
        let (tx, mut rx) = start(upstream);
        let mut wire = Wire::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut wire, SmolInstant::ZERO);
        iface.update_ip_addrs(|a| a.push(IpCidr::new(client, 0)).unwrap());
        let mut sockets = SocketSet::new(vec![]);
        let mut socket = Socket::new(SocketBuffer::new(vec![0; 8192]), SocketBuffer::new(vec![0; 8192]));
        socket.connect(iface.context(), (server, 53), 50000).unwrap();
        let handle = sockets.add(socket);
        let (epoch, mut sent, mut got) = (Instant::now(), false, vec![]);
        loop {
            iface.poll(SmolInstant::from_millis(epoch.elapsed().as_millis() as i64), &mut wire, &mut sockets);
            for mut raw in std::mem::take(&mut wire.tx) {
                let l4 = if raw[0] >> 4 == 6 { 40 } else { 20 };
                raw[l4 + 16] ^= 0x55; // as offloading leaves it
                tx.send((raw, outgoing())).await.unwrap();
            }
            let socket = sockets.get_mut::<Socket>(handle);
            if socket.can_send() && !sent {
                assert_eq!(socket.send_slice(data).unwrap(), data.len());
                if fin {
                    socket.close();
                }
                sent = true;
                continue;
            }
            while socket.can_recv() {
                socket.recv(|d| { got.extend_from_slice(d); (d.len(), ()) }).unwrap();
            }
            if got.len() >= len && (!fin || !socket.may_recv()) {
                return got;
            }
            if let Ok(Some((raw, addr))) = timeout(Duration::from_millis(20), rx.recv()).await {
                assert!(checksums_ok(&raw) && !addr.outbound());
                assert_eq!((addr.if_idx(), addr.ipv6()), (7, raw[0] >> 4 == 6));
                wire.rx = Some(raw);
            }
        }
    }

    const LONG: usize = 5000;

    /// Answers with the query and `LONG` more bytes.
    async fn upstream() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, peer) = s.recv_from(&mut buf).await.unwrap();
                s.send_to(&[&buf[..n], &[9; LONG]].concat(), peer).await.unwrap();
            }
        });
        addr
    }

    #[tokio::test]
    async fn long_answers_arrive_complete() {
        let query = |id: u8| [&[0, 17, id, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..], &[0, 0, 1, 0, 1]].concat();
        let up = upstream().await;
        for (client, server) in [
            (IpAddress::v4(192, 168, 1, 10), IpAddress::v4(192, 168, 1, 1)),
            (IpAddress::v6(0x2a00, 0, 0, 0, 0, 0, 0, 2), IpAddress::v6(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
        ] {
            for fin in [false, true] {
                // two queries on one connection, answered in any order
                let data = [query(1), query(2)].concat();
                let work = talk(client, server, &data, 2 * (2 + 17 + LONG), fin, up);
                let got = timeout(Duration::from_secs(10), work).await.expect("no complete answer");
                let mut ids = vec![];
                for a in got.chunks(2 + 17 + LONG) {
                    assert_eq!(a[..2], (17 + LONG as u16).to_be_bytes());
                    assert_eq!(a[4..19], query(1)[4..]);
                    assert!(a[19..].iter().all(|&b| b == 9));
                    ids.push(a[2]);
                }
                ids.sort();
                assert_eq!(ids, [1, 2]);
            }
        }
    }

    #[tokio::test]
    async fn unknown_connections_are_reset() {
        let (tx, mut rx) = start("127.0.0.1:9".parse().unwrap());
        let mut raw = vec![0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 1, 1, 1, 1];
        raw.extend([0xC0, 0, 0, 53, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, ACK as u8, 1, 0, 0, 0, 0, 0]);
        tx.send((raw, outgoing())).await.unwrap();
        let (reply, addr) = timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap();
        assert!(TcpPacket::parse(&reply).unwrap().flags() & RST != 0 && !addr.outbound());
    }
}
