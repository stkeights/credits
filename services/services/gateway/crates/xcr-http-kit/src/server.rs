// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Dual-surface TCP listener intake (`GatewayListeners`, `Surface`, `Incoming`, `Intake`) with
//! slowloris eviction and per-IP connection slot caps.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::http1_framing::{
    HEADER_DEADLINE, HttpReadPartsOutcome, REQUEST_DEADLINE, WRITE_DEADLINE, http_response_bytes,
    read_http_request_parts_since, write_all_within,
};

/// Which listener a request came in by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Surface {
    /// The public listener: the shop's customers, from anywhere, often through a reverse proxy.
    Public,
    /// The wallet listener: the wallet's owner, on this computer.
    Wallet,
}

/// The sockets a gateway serves: a public one, a wallet one, or both. They are never the same
/// socket.
#[derive(Debug)]
pub struct GatewayListeners {
    public: Option<TcpListener>,
    wallet: Option<TcpListener>,
}

impl GatewayListeners {
    /// A gateway for customers only, with no wallet page.
    pub fn public_only(public: TcpListener) -> Self {
        Self {
            public: Some(public),
            wallet: None,
        }
    }

    /// A gateway for its owner only (a personal wallet). `wallet` must be bound to loopback.
    pub fn wallet_only(wallet: TcpListener) -> Self {
        Self {
            public: None,
            wallet: Some(wallet),
        }
    }

    /// A shop's gateway and its owner's wallet page, each on its own socket. `wallet` must be
    /// bound to loopback.
    pub fn both(public: TcpListener, wallet: TcpListener) -> Self {
        Self {
            public: Some(public),
            wallet: Some(wallet),
        }
    }

    /// The address of the public listener, if there is one.
    pub fn public_addr(&self) -> Option<SocketAddr> {
        self.public.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// The address of the wallet listener, if there is one.
    pub fn wallet_addr(&self) -> Option<SocketAddr> {
        self.wallet.as_ref().and_then(|l| l.local_addr().ok())
    }

    /// `InvalidInput` for a wallet listener that is not bound to a loopback address.
    fn check(&self) -> io::Result<()> {
        if let Some(wallet) = &self.wallet
            && !wallet.local_addr()?.ip().to_canonical().is_loopback()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the wallet listener must be bound to a loopback address (127.0.0.1 or ::1)",
            ));
        }
        Ok(())
    }
}

/// How many connections a listener serves at once, and how long each may take.
#[derive(Clone, Copy, Debug)]
pub struct IntakeLimits {
    /// Largest request (head and body) in bytes.
    pub max_request_bytes: usize,
    /// Connections open at once, in all.
    pub max_connections: usize,
    /// Connections open at once from one address that is not this computer.
    pub max_connections_per_remote_ip: usize,
    pub header_within: Duration,
    pub request_within: Duration,
    pub write_within: Duration,
}

impl IntakeLimits {
    /// The gateway's limits, for requests of up to `max_request_bytes`.
    pub fn new(max_request_bytes: usize) -> Self {
        Self {
            max_request_bytes,
            max_connections: 128,
            max_connections_per_remote_ip: 16,
            header_within: HEADER_DEADLINE,
            request_within: REQUEST_DEADLINE,
            write_within: WRITE_DEADLINE,
        }
    }

    /// The same for the wallet listener, which has one user: fewer connections.
    fn for_wallet(max_request_bytes: usize) -> Self {
        Self {
            max_connections: 32,
            ..Self::new(max_request_bytes)
        }
    }
}

const LINGER: Duration = Duration::from_millis(500);
const LINGER_MAX_BYTES: usize = 256 * 1024;

fn busy_response() -> Vec<u8> {
    http_response_bytes(
        "503 Service Unavailable",
        "application/json",
        "Retry-After: 2\r\n",
        br#"{"accepted":false,"error":"too many open connections"}"#,
    )
}

struct Slots {
    max: usize,
    max_per_remote_ip: usize,
    counts: Mutex<SlotCounts>,
    changed: Condvar,
}

#[derive(Default)]
struct SlotCounts {
    total: usize,
    per_remote_ip: HashMap<IpAddr, usize>,
    reading: VecDeque<(u64, Option<IpAddr>, TcpStream)>,
    evicted: HashSet<u64>,
    next_id: u64,
}

impl SlotCounts {
    fn release(&mut self, remote_ip: Option<IpAddr>) {
        self.total = self.total.saturating_sub(1);
        if let Some(ip) = remote_ip
            && let Some(n) = self.per_remote_ip.get_mut(&ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_remote_ip.remove(&ip);
            }
        }
    }
}

struct Permit {
    slots: Arc<Slots>,
    remote_ip: Option<IpAddr>,
    id: u64,
}

impl Slots {
    fn new(limits: &IntakeLimits) -> Arc<Self> {
        Arc::new(Self {
            max: limits.max_connections,
            max_per_remote_ip: limits.max_connections_per_remote_ip,
            counts: Mutex::new(SlotCounts::default()),
            changed: Condvar::new(),
        })
    }

    fn acquire(self: &Arc<Self>, peer_ip: IpAddr, stream: Option<&TcpStream>) -> Option<Permit> {
        let ip = peer_ip.to_canonical();
        let remote_ip = (!ip.is_loopback()).then_some(ip);
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ip) = remote_ip
            && c.per_remote_ip.get(&ip).copied().unwrap_or(0) >= self.max_per_remote_ip
        {
            return None;
        }
        if c.total >= self.max {
            let (oldest, oldest_ip, socket) = c.reading.pop_front()?;
            let _ = socket.shutdown(Shutdown::Both);
            c.release(oldest_ip);
            c.evicted.insert(oldest);
        }
        if let Some(ip) = remote_ip {
            *c.per_remote_ip.entry(ip).or_insert(0) += 1;
        }
        c.total += 1;
        let id = c.next_id;
        c.next_id = c.next_id.wrapping_add(1);
        if let Some(socket) = stream.and_then(|s| s.try_clone().ok()) {
            c.reading.push_back((id, remote_ip, socket));
        }
        Some(Permit {
            slots: Arc::clone(self),
            remote_ip,
            id,
        })
    }

    #[cfg(test)]
    fn open(&self) -> usize {
        self.counts.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    fn wait_until_idle(&self, within: Duration) {
        let c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self
            .changed
            .wait_timeout_while(c, within, |c| c.total > 0)
            .unwrap_or_else(|e| e.into_inner());
    }
}

impl Permit {
    fn request_read(&self) -> bool {
        let mut c = self.slots.counts.lock().unwrap_or_else(|e| e.into_inner());
        if c.evicted.contains(&self.id) {
            return false;
        }
        if let Some(at) = c.reading.iter().position(|(id, ..)| *id == self.id) {
            c.reading.remove(at);
        }
        true
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut c = self.slots.counts.lock().unwrap_or_else(|e| e.into_inner());
        if !c.evicted.remove(&self.id) {
            if let Some(at) = c.reading.iter().position(|(id, ..)| *id == self.id) {
                c.reading.remove(at);
            }
            c.release(self.remote_ip);
        }
        self.slots.changed.notify_all();
    }
}

enum Reply {
    Response(Vec<u8>),
    TakeOver(Box<dyn FnOnce(TcpStream) + Send>),
}

/// The way to answer one request. Dropping it without an answer closes the connection.
pub struct Conn {
    reply: Option<mpsc::Sender<Reply>>,
}

impl Conn {
    /// Answers the request. Returns at once: the connection's own thread does the writing.
    pub fn respond(&mut self, status: &str, content_type: &str, extra_headers: &str, body: &[u8]) {
        if let Some(reply) = self.reply.take() {
            let bytes = http_response_bytes(status, content_type, extra_headers, body);
            let _ = reply.send(Reply::Response(bytes));
        }
    }

    /// Hands the connection to `serve`, which runs on the connection's own thread and writes
    /// the answer itself.
    pub fn take_over(mut self, serve: impl FnOnce(TcpStream) + Send + 'static) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(Reply::TakeOver(Box::new(serve)));
        }
    }
}

/// A complete, well-formed request, and the way to answer it.
pub struct Incoming {
    /// The raw request: head, blank line, body (lossy UTF-8 for text routes).
    pub request: String,
    /// Exact raw binary bytes of the HTTP request body (after `\r\n\r\n`).
    pub body: Vec<u8>,
    pub peer: SocketAddr,
    /// The listener it came in by.
    pub surface: Surface,
    pub conn: Conn,
}

/// Cooperative shutdown signal checked by server loops.
///
/// Combines a per-instance atomic flag (useful in tests and programmatic stops) with an optional
/// process-wide static flag set by an async-signal-safe OS termination handler.
///
/// # Examples
///
/// ```
/// use xcr_http_kit::ShutdownSignal;
///
/// let stop = ShutdownSignal::new();
/// assert!(!stop.is_triggered());
/// stop.trigger();
/// assert!(stop.is_triggered());
/// ```
#[derive(Clone, Debug, Default)]
pub struct ShutdownSignal {
    instance: Arc<AtomicBool>,
    global: Option<&'static AtomicBool>,
}

impl ShutdownSignal {
    /// Creates a fresh per-instance shutdown signal initially untriggered.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps an existing shared atomic flag.
    pub fn from_arc(instance: Arc<AtomicBool>) -> Self {
        Self {
            instance,
            global: None,
        }
    }

    /// Creates a shutdown signal that observes both a per-instance flag and a process-wide
    /// static flag (such as an OS signal latch).
    pub fn with_global(global: &'static AtomicBool) -> Self {
        Self {
            instance: Arc::new(AtomicBool::new(false)),
            global: Some(global),
        }
    }

    /// Triggers this instance's shutdown signal.
    pub fn trigger(&self) {
        self.instance.store(true, Ordering::Release);
    }

    /// Returns `true` once either the per-instance flag or the attached global flag is set.
    pub fn is_triggered(&self) -> bool {
        self.instance.load(Ordering::Acquire)
            || self.global.is_some_and(|g| g.load(Ordering::Acquire))
    }
}

#[derive(Default)]
struct QueueState {
    wallet: VecDeque<Incoming>,
    public: VecDeque<Incoming>,
    closed: bool,
}

#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl Queue {
    fn push(&self, incoming: Incoming) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !s.closed {
            match incoming.surface {
                Surface::Wallet => s.wallet.push_back(incoming),
                Surface::Public => s.public.push_back(incoming),
            }
            self.ready.notify_one();
        }
    }

    fn pop(&self) -> Incoming {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(incoming) = s.wallet.pop_front().or_else(|| s.public.pop_front()) {
                return incoming;
            }
            s = self.ready.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn pop_timeout(&self, timeout: Duration) -> Option<Incoming> {
        let deadline = Instant::now() + timeout;
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(incoming) = s.wallet.pop_front().or_else(|| s.public.pop_front()) {
                return Some(incoming);
            }
            if s.closed {
                return None;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let (guard, wait_res) = self
                .ready
                .wait_timeout(s, left)
                .unwrap_or_else(|e| e.into_inner());
            s = guard;
            if wait_res.timed_out() && s.wallet.is_empty() && s.public.is_empty() {
                return None;
            }
        }
    }

    fn close(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.closed = true;
        s.wallet.clear();
        s.public.clear();
        self.ready.notify_all();
    }
}

struct Served {
    slots: Arc<Slots>,
    wake_addr: SocketAddr,
    acceptor: Option<thread::JoinHandle<()>>,
}

/// Listeners being served: their connections are read on their own threads, and the complete
/// requests come out of [`Self::next`]. Dropping it stops listening and closes the listeners.
pub struct Intake {
    queue: Arc<Queue>,
    stop: Arc<AtomicBool>,
    served: Vec<Served>,
}

impl Intake {
    /// Starts serving one public `listener` with the gateway's limits ([`IntakeLimits::new`]).
    pub fn start(listener: TcpListener, max_request_bytes: usize) -> io::Result<Self> {
        Self::start_with(listener, IntakeLimits::new(max_request_bytes))
    }

    pub fn start_with(listener: TcpListener, limits: IntakeLimits) -> io::Result<Self> {
        let mut intake = Self::idle();
        intake.serve(listener, Surface::Public, limits)?;
        Ok(intake)
    }

    /// Starts serving a gateway's listeners, each with its own connection limit.
    pub fn start_gateway(
        listeners: GatewayListeners,
        max_request_bytes: usize,
    ) -> io::Result<Self> {
        listeners.check()?;
        if listeners.public.is_none() && listeners.wallet.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a gateway needs a public listener, a wallet listener, or both",
            ));
        }
        let mut intake = Self::idle();
        if let Some(wallet) = listeners.wallet {
            let limits = IntakeLimits::for_wallet(max_request_bytes);
            intake.serve(wallet, Surface::Wallet, limits)?;
        }
        if let Some(public) = listeners.public {
            let limits = IntakeLimits::new(max_request_bytes);
            intake.serve(public, Surface::Public, limits)?;
        }
        Ok(intake)
    }

    fn idle() -> Self {
        Self {
            queue: Arc::new(Queue::default()),
            stop: Arc::new(AtomicBool::new(false)),
            served: Vec::new(),
        }
    }

    fn serve(
        &mut self,
        listener: TcpListener,
        surface: Surface,
        limits: IntakeLimits,
    ) -> io::Result<()> {
        listener.set_nonblocking(false)?;
        let wake_addr = wake_address(listener.local_addr()?);
        let slots = Slots::new(&limits);
        let acceptor = {
            let (queue, stop) = (Arc::clone(&self.queue), Arc::clone(&self.stop));
            let slots = Arc::clone(&slots);
            thread::Builder::new()
                .name("xcr-http-accept".into())
                .spawn(move || accept_loop(&listener, surface, limits, &queue, &stop, &slots))?
        };
        self.served.push(Served {
            slots,
            wake_addr,
            acceptor: Some(acceptor),
        });
        Ok(())
    }

    /// The next complete request, waiting for one if need be. The wallet listener's come first.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&self) -> Incoming {
        self.queue.pop()
    }

    /// Waits up to `timeout` for the next complete request, returning `None` on timeout or once
    /// the queue is closed so callers can poll cooperative shutdown signals cleanly.
    pub fn next_timeout(&self, timeout: Duration) -> Option<Incoming> {
        self.queue.pop_timeout(timeout)
    }

    #[cfg(test)]
    fn open_connections(&self) -> usize {
        self.served.iter().map(|s| s.slots.open()).sum()
    }
}

impl Drop for Intake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.queue.close();
        for served in &mut self.served {
            let woke =
                TcpStream::connect_timeout(&served.wake_addr, Duration::from_secs(1)).is_ok();
            if let Some(acceptor) = served.acceptor.take()
                && woke
            {
                let _ = acceptor.join();
            }
        }
        for served in &self.served {
            served.slots.wait_until_idle(Duration::from_secs(2));
        }
    }
}

fn wake_address(local: SocketAddr) -> SocketAddr {
    let ip = match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, local.port())
}

#[derive(Default)]
struct TurnedAway(VecDeque<(Instant, TcpStream)>);

impl TurnedAway {
    const MAX: usize = 64;

    fn keep(&mut self, stream: TcpStream) {
        let _ = stream.shutdown(Shutdown::Write);
        if self.0.len() == Self::MAX {
            self.0.pop_front();
        }
        self.0.push_back((Instant::now(), stream));
    }

    fn forget_expired(&mut self) {
        while self
            .0
            .front()
            .is_some_and(|(since, _)| since.elapsed() >= LINGER)
        {
            self.0.pop_front();
        }
    }
}

fn accept_loop(
    listener: &TcpListener,
    surface: Surface,
    limits: IntakeLimits,
    queue: &Arc<Queue>,
    stop: &AtomicBool,
    slots: &Arc<Slots>,
) {
    let mut turned_away = TurnedAway::default();
    loop {
        let accepted = listener.accept();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok((mut stream, peer)) = accepted else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        // The read budget starts here, not when the connection thread is scheduled.
        let accepted_at = Instant::now();
        turned_away.forget_expired();
        let Some(permit) = slots.acquire(peer.ip(), Some(&stream)) else {
            let _ = stream.set_nonblocking(true);
            let _ = stream.write(&busy_response());
            turned_away.keep(stream);
            continue;
        };
        let queue = Arc::clone(queue);
        let _ = thread::Builder::new()
            .name("xcr-http-conn".into())
            .spawn(move || {
                serve_connection(stream, peer, surface, limits, &queue, &permit, accepted_at)
            });
    }
}

fn serve_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    surface: Surface,
    limits: IntakeLimits,
    queue: &Queue,
    permit: &Permit,
    accepted_at: Instant,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let outcome = read_http_request_parts_since(
        &mut stream,
        limits.max_request_bytes,
        limits.header_within,
        limits.request_within,
        accepted_at,
    );
    if !permit.request_read() {
        return;
    }
    let (request, body) = match outcome {
        HttpReadPartsOutcome::Empty => return,
        HttpReadPartsOutcome::Reject(status, why) => {
            let body = format!(r#"{{"accepted":false,"error":"{why}"}}"#);
            let bytes = http_response_bytes(status, "application/json", "", body.as_bytes());
            if write_all_within(&mut stream, &bytes, limits.write_within).is_ok() {
                close_politely(stream);
            }
            return;
        }
        HttpReadPartsOutcome::Request { mut head, body } => {
            head.push_str(&String::from_utf8_lossy(&body));
            (head, body)
        }
    };
    let (reply, answer) = mpsc::channel();
    queue.push(Incoming {
        request,
        body,
        peer,
        surface,
        conn: Conn { reply: Some(reply) },
    });
    match answer.recv() {
        Ok(Reply::Response(bytes)) => {
            if write_all_within(&mut stream, &bytes, limits.write_within).is_ok() {
                close_politely(stream);
            }
        }
        Ok(Reply::TakeOver(serve)) => serve(stream),
        Err(_) => {}
    }
}

fn close_politely(mut stream: TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let end = Instant::now() + LINGER;
    let mut sink = [0u8; 4_096];
    let mut thrown_away = 0usize;
    while thrown_away < LINGER_MAX_BYTES {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(n) => thrown_away += n,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn limits() -> IntakeLimits {
        IntakeLimits {
            max_request_bytes: 8_192,
            max_connections: 8,
            max_connections_per_remote_ip: 8,
            header_within: MS(400),
            request_within: MS(800),
            write_within: MS(400),
        }
    }

    fn echo_gateway(limits: IntakeLimits) -> (SocketAddr, thread::JoinHandle<Duration>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let intake = Intake::start_with(listener, limits).unwrap();
        let gateway = thread::spawn(move || {
            let mut slowest = Duration::ZERO;
            loop {
                let Incoming {
                    request, mut conn, ..
                } = intake.next();
                let line = request.lines().next().unwrap_or("").to_owned();
                let t = Instant::now();
                if line.contains(" /big ") {
                    conn.respond("200 OK", "text/plain", "", &vec![b'x'; 64 << 20]);
                } else {
                    conn.respond("200 OK", "text/plain", "", line.as_bytes());
                }
                slowest = slowest.max(t.elapsed());
                if line.contains(" /stop ") {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while intake.open_connections() > 0 && Instant::now() < deadline {
                        thread::sleep(MS(10));
                    }
                    assert_eq!(intake.open_connections(), 0);
                    return slowest;
                }
            }
        });
        (addr, gateway)
    }

    fn get(addr: SocketAddr, target: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn slow_clients_do_not_hold_up_anyone_else() {
        let (addr, gateway) = echo_gateway(limits());

        let silent = TcpStream::connect(addr).unwrap();
        let mut mid_head = TcpStream::connect(addr).unwrap();
        mid_head.write_all(b"GET / HTTP/1.1\r\nHost: a").unwrap();
        let mut mid_body = TcpStream::connect(addr).unwrap();
        mid_body
            .write_all(b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc")
            .unwrap();
        let mut no_reader = TcpStream::connect(addr).unwrap();
        no_reader
            .write_all(b"GET /big HTTP/1.1\r\nHost: a\r\n\r\n")
            .unwrap();
        thread::sleep(MS(50));

        for i in 0..20 {
            let t = Instant::now();
            let answer = get(addr, &format!("/quick-{i}"));
            assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
            assert!(answer.ends_with(&format!("GET /quick-{i} HTTP/1.1")));
            assert!(t.elapsed() < MS(300), "{:?}", t.elapsed());
        }

        let read_all = |mut s: TcpStream| {
            let mut out = String::new();
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.read_to_string(&mut out);
            out
        };
        assert_eq!(read_all(silent), "");
        let answer = read_all(mid_head);
        assert!(
            answer.starts_with("HTTP/1.1 408 Request Timeout"),
            "{answer}"
        );
        let answer = read_all(mid_body);
        assert!(
            answer.starts_with("HTTP/1.1 408 Request Timeout"),
            "{answer}"
        );

        assert!(get(addr, "/stop").starts_with("HTTP/1.1 200 OK"));
        let slowest_hand_over = gateway.join().unwrap();
        assert!(slowest_hand_over < MS(300), "{slowest_hand_over:?}");
        drop(no_reader);
    }

    #[test]
    fn a_full_listener_makes_room_by_closing_the_connection_that_waited_longest() {
        let (addr, gateway) = echo_gateway(IntakeLimits {
            max_connections: 3,
            header_within: Duration::from_secs(3),
            request_within: Duration::from_secs(3),
            ..limits()
        });
        let mut holders: Vec<TcpStream> = Vec::new();
        for _ in 0..3 {
            holders.push(TcpStream::connect(addr).unwrap());
            thread::sleep(MS(30));
        }
        thread::sleep(MS(100));
        for i in 0..5 {
            let t = Instant::now();
            let answer = get(addr, &format!("/served-{i}"));
            assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
            assert!(t.elapsed() < MS(500), "{:?}", t.elapsed());
        }
        for mut h in holders {
            let _ = h.set_read_timeout(Some(MS(500)));
            let mut out = String::new();
            let _ = h.read_to_string(&mut out);
            assert_eq!(out, "");
        }
        assert!(get(addr, "/stop").starts_with("HTTP/1.1 200 OK"));
        gateway.join().unwrap();
    }

    #[test]
    fn connections_over_the_limit_are_turned_away_when_every_slot_holds_a_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let intake = Intake::start_with(
            listener,
            IntakeLimits {
                max_connections: 3,
                ..limits()
            },
        )
        .unwrap();
        let holders: Vec<TcpStream> = (0..3)
            .map(|i| {
                let mut s = TcpStream::connect(addr).unwrap();
                s.write_all(format!("GET /held-{i} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
                    .unwrap();
                s
            })
            .collect();
        thread::sleep(MS(150));
        assert_eq!(intake.open_connections(), 3);
        for _ in 0..5 {
            let t = Instant::now();
            let answer = get(addr, "/");
            assert!(
                answer.starts_with("HTTP/1.1 503 Service Unavailable"),
                "{answer}"
            );
            assert!(answer.contains("Retry-After: 2"));
            assert!(t.elapsed() < MS(500), "{:?}", t.elapsed());
        }
        assert_eq!(intake.open_connections(), 3);
        drop(holders);
        drop(intake);
    }

    #[test]
    fn a_connection_closed_to_make_room_never_reaches_the_gateway() {
        let slots = Slots::new(&IntakeLimits {
            max_connections: 1,
            ..limits()
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let a = TcpStream::connect(addr).unwrap();
        let b = TcpStream::connect(addr).unwrap();
        let first = slots
            .acquire("127.0.0.1".parse().unwrap(), Some(&a))
            .unwrap();
        let second = slots
            .acquire("127.0.0.1".parse().unwrap(), Some(&b))
            .unwrap();
        assert_eq!(slots.open(), 1);
        assert!(!first.request_read());
        drop(first);
        assert_eq!(slots.open(), 1);
        assert!(second.request_read());
        let c = TcpStream::connect(addr).unwrap();
        assert!(
            slots
                .acquire("127.0.0.1".parse().unwrap(), Some(&c))
                .is_none()
        );
        drop(second);
        assert_eq!(slots.open(), 0);
    }

    #[test]
    fn one_remote_address_cannot_take_every_slot() {
        let slots = Slots::new(&IntakeLimits {
            max_connections: 6,
            max_connections_per_remote_ip: 2,
            ..limits()
        });
        let remote: IpAddr = "203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let a = slots.acquire(remote, None).unwrap();
        let _b = slots.acquire(remote, None).unwrap();
        assert!(slots.acquire(remote, None).is_none());
        assert!(slots.acquire(mapped, None).is_none());
        let _c = slots.acquire(other, None).unwrap();
        let local: Vec<Permit> = (0..3)
            .map(|_| slots.acquire("127.0.0.1".parse().unwrap(), None).unwrap())
            .collect();
        assert_eq!(slots.open(), 6);
        assert!(slots.acquire("127.0.0.1".parse().unwrap(), None).is_none());
        assert!(slots.acquire(other, None).is_none());
        drop(local);
        drop(a);
        assert_eq!(slots.open(), 2);
        assert!(slots.acquire(remote, None).is_some());
    }

    #[test]
    fn a_malformed_request_is_answered_without_reaching_the_gateway() {
        let (addr, gateway) = echo_gateway(limits());
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 501 Not Implemented"),
            "{answer}"
        );

        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nContent-Length: 100000\r\n\r\n")
            .unwrap();
        let _ = s.write_all(&[b'x'; 50_000]);
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 413 Payload Too Large"),
            "{answer}"
        );

        assert!(get(addr, "/stop").ends_with("GET /stop HTTP/1.1"));
        gateway.join().unwrap();
    }

    #[test]
    fn a_connection_can_be_taken_over_and_stopping_closes_the_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let intake = Intake::start_with(listener, limits()).unwrap();
        let client = thread::spawn(move || get(addr, "/stream"));
        let Incoming {
            conn,
            peer,
            surface,
            ..
        } = intake.next();
        assert!(peer.ip().is_loopback());
        assert_eq!(surface, Surface::Public);
        conn.take_over(|mut stream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nstreamed");
        });
        assert!(client.join().unwrap().ends_with("streamed"));

        let client = thread::spawn(move || get(addr, "/dropped"));
        drop(intake.next());
        assert_eq!(client.join().unwrap(), "");

        drop(intake);
        assert!(TcpStream::connect_timeout(&addr, MS(500)).is_err());
        TcpListener::bind(addr).unwrap();
    }

    #[test]
    fn each_request_is_marked_with_the_listener_it_came_in_by_and_the_wallet_goes_first() {
        let public = TcpListener::bind("127.0.0.1:0").unwrap();
        let wallet = TcpListener::bind("127.0.0.1:0").unwrap();
        let listeners = GatewayListeners::both(public, wallet);
        let (public_addr, wallet_addr) = (
            listeners.public_addr().unwrap(),
            listeners.wallet_addr().unwrap(),
        );
        assert_ne!(public_addr, wallet_addr);
        let intake = Intake::start_gateway(listeners, 8_192).unwrap();

        let clients: Vec<_> = (0..3)
            .map(|i| thread::spawn(move || get(public_addr, &format!("/customer-{i}"))))
            .collect();
        thread::sleep(MS(200));
        let owner = thread::spawn(move || {
            let mut s = TcpStream::connect(wallet_addr).unwrap();
            s.write_all(format!("GET /owner HTTP/1.1\r\nHost: {public_addr}\r\n\r\n").as_bytes())
                .unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        });
        thread::sleep(MS(200));

        let mut order = Vec::new();
        for _ in 0..4 {
            let Incoming {
                request,
                surface,
                mut conn,
                ..
            } = intake.next();
            let target = request.split(' ').nth(1).unwrap().to_owned();
            order.push((surface, target.starts_with("/owner")));
            conn.respond(
                "200 OK",
                "text/plain",
                "",
                format!("{surface:?}").as_bytes(),
            );
        }
        assert_eq!(
            order,
            [
                (Surface::Wallet, true),
                (Surface::Public, false),
                (Surface::Public, false),
                (Surface::Public, false)
            ]
        );
        assert!(owner.join().unwrap().ends_with("Wallet"));
        for c in clients {
            assert!(c.join().unwrap().ends_with("Public"));
        }
    }

    #[test]
    fn the_wallet_listener_must_be_on_loopback_and_a_gateway_needs_a_listener() {
        let err = |listeners| match Intake::start_gateway(listeners, 8_192) {
            Err(e) => e,
            Ok(_) => panic!("started"),
        };
        for exposed in ["0.0.0.0:0", "[::]:0"] {
            let Ok(wallet) = TcpListener::bind(exposed) else {
                continue;
            };
            let e = err(GatewayListeners::wallet_only(wallet));
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{exposed}");
            assert!(e.to_string().contains("loopback"), "{e}");
            let public = TcpListener::bind("127.0.0.1:0").unwrap();
            let wallet = TcpListener::bind(exposed).unwrap();
            let e = err(GatewayListeners::both(public, wallet));
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{exposed}");
        }
        let none = GatewayListeners {
            public: None,
            wallet: None,
        };
        assert_eq!(err(none).kind(), io::ErrorKind::InvalidInput);

        let any = TcpListener::bind("0.0.0.0:0").unwrap();
        drop(Intake::start_gateway(GatewayListeners::public_only(any), 8_192).unwrap());
        for loopback in ["127.0.0.1:0", "127.0.0.2:0", "[::1]:0"] {
            let Ok(wallet) = TcpListener::bind(loopback) else {
                continue;
            };
            drop(Intake::start_gateway(GatewayListeners::wallet_only(wallet), 8_192).unwrap());
        }
    }

    #[test]
    fn the_accept_deadline_is_five_seconds_for_the_whole_request() {
        let limits = IntakeLimits::new(1_024);
        assert_eq!(limits.header_within, Duration::from_secs(5));
        assert_eq!(limits.request_within, Duration::from_secs(5));
        let wallet = IntakeLimits::for_wallet(1_024);
        assert_eq!(wallet.header_within, Duration::from_secs(5));
        assert_eq!(wallet.request_within, Duration::from_secs(5));
    }

    #[test]
    fn slow_or_oversized_headers_are_rejected_on_accept() {
        let (addr, gateway) = echo_gateway(IntakeLimits {
            max_request_bytes: 32 * 1024,
            header_within: MS(200),
            request_within: MS(200),
            ..limits()
        });

        let answer = get(addr, "/ready");
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");

        let mut slow = TcpStream::connect(addr).unwrap();
        let mut reader = slow.try_clone().unwrap();
        let started = Instant::now();
        let writer = thread::spawn(move || {
            for b in b"GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: abcdefghij" {
                if slow.write_all(&[*b]).is_err() {
                    break;
                }
                thread::sleep(MS(20));
            }
        });
        let _ = reader.set_read_timeout(Some(Duration::from_secs(2)));
        let mut answer = String::new();
        let _ = reader.read_to_string(&mut answer);
        writer.join().unwrap();
        assert!(
            answer.starts_with("HTTP/1.1 408 Request Timeout"),
            "{answer}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );

        let mut line = TcpStream::connect(addr).unwrap();
        let over = format!(
            "GET /line HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(8 * 1024)
        );
        line.write_all(over.as_bytes()).unwrap();
        let _ = line.set_read_timeout(Some(Duration::from_secs(2)));
        let mut answer = String::new();
        let _ = line.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "{answer}"
        );
        assert!(answer.contains("8 KiB"), "{answer}");

        let mut many = TcpStream::connect(addr).unwrap();
        let mut req = String::from("GET /many HTTP/1.1\r\n");
        for i in 0..65 {
            req.push_str(&format!("X-H{i}: v\r\n"));
        }
        req.push_str("\r\n");
        many.write_all(req.as_bytes()).unwrap();
        let _ = many.set_read_timeout(Some(Duration::from_secs(2)));
        let mut answer = String::new();
        let _ = many.read_to_string(&mut answer);
        assert!(
            answer.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
            "{answer}"
        );
        assert!(answer.contains("too many header lines"), "{answer}");

        assert!(get(addr, "/stop").starts_with("HTTP/1.1 200 OK"));
        gateway.join().unwrap();
    }
}
