//! Independent relay process with clean TCP deframing and deterministic impairment.

use crate::algorithms::MurmurCrc;
use crate::config;
use crate::rng::{bounded_index, make_rng};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::Rng;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use wis::WSTcpLike;

const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(8);
const RELAY_STOP_GRACE: Duration = Duration::from_millis(150);

/// Whether this relay accepts an incoming TCP link or connects to the other relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayKind {
    /// Connects to the other relay's listening TCP socket.
    Connect,
    /// Listens for the other relay's TCP connection.
    Listen,
}

/// Transport addresses and runtime parameters for one relay process.
pub struct RelayParams {
    /// Process role name used for configuration and deterministic impairment seeds.
    pub role_name: &'static str,
    /// TCP connection direction for the clean relay link.
    pub kind: RelayKind,
    /// Local UDP bind address used to receive from and deliver to the endpoint.
    pub udp_bind: SocketAddr,
    /// Endpoint UDP address receiving impaired packets.
    pub peer_udp: SocketAddr,
    /// Other relay's TCP address.
    pub tcp_addr: SocketAddr,
    /// Overall safety timeout for the process.
    pub timeout: Duration,
}

/// Per-process success report printed by a relay.
#[derive(Debug)]
pub struct RelayReport {
    /// Process role name.
    pub role: &'static str,
    /// Raw UDP packets forwarded into the clean TCP link.
    pub forwarded_to_tcp: u64,
    /// Protocol packets extracted from the clean TCP stream.
    pub deframed_from_tcp: u64,
    /// Packets delivered cleanly before any impairment.
    pub clean: u64,
    /// Packets with exactly one byte corrupted before delivery.
    pub corrupted: u64,
    /// Packets dropped before delivery.
    pub dropped: u64,
    /// Packet decisions that scheduled an exact delayed duplicate.
    pub duplicated: u64,
    /// Total UDP datagrams sent to the endpoint, including delayed duplicates.
    pub delivered_to_endpoint: u64,
}

impl fmt::Display for RelayReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "REPORT role={} forwarded_to_tcp={} deframed_from_tcp={} clean={} corrupted={} dropped={} duplicated={} delivered_to_endpoint={}",
            self.role,
            self.forwarded_to_tcp,
            self.deframed_from_tcp,
            self.clean,
            self.corrupted,
            self.dropped,
            self.duplicated,
            self.delivered_to_endpoint
        )
    }
}

#[derive(Clone, Copy)]
enum Decision {
    Clean,
    Corrupted,
    Dropped,
    Duplicated,
}

struct ImpairmentResult {
    outputs: Vec<Vec<u8>>,
    decision: Decision,
}

struct PendingDuplicate {
    remaining: usize,
    bytes: Vec<u8>,
}

struct RelayImpairment {
    rng: ChaCha20Rng,
    pending: Vec<PendingDuplicate>,
}

impl RelayImpairment {
    fn new(role: &str) -> Self {
        Self {
            rng: make_rng("relay-impairment", role.as_bytes()),
            pending: Vec::new(),
        }
    }

    fn process(&mut self, packet: &[u8]) -> Result<ImpairmentResult, String> {
        if packet.is_empty() {
            return Err("cannot impair an empty packet".to_string());
        }
        let bucket = bounded_index(u64::from(self.rng.next_u32()), 100)?;
        let mut outputs = Vec::new();
        let mut new_duplicate: Option<PendingDuplicate> = None;
        let decision;

        if bucket < 10 {
            let mut corrupted = packet.to_vec();
            let index = bounded_index(self.rng.next_u64(), corrupted.len())?;
            let byte = corrupted
                .get_mut(index)
                .ok_or_else(|| "corruption index is out of range".to_string())?;
            *byte ^= 0xff;
            outputs.push(corrupted);
            decision = Decision::Corrupted;
        } else if bucket < 20 {
            decision = Decision::Dropped;
        } else if bucket < 30 {
            outputs.push(packet.to_vec());
            let roll = bounded_index(u64::from(self.rng.next_u32()), 6)?;
            let delay = roll
                .checked_add(2)
                .ok_or_else(|| "duplicate delay overflow".to_string())?;
            new_duplicate = Some(PendingDuplicate {
                remaining: delay,
                bytes: packet.to_vec(),
            });
            decision = Decision::Duplicated;
        } else {
            outputs.push(packet.to_vec());
            decision = Decision::Clean;
        }

        let mut ready = Vec::new();
        let mut still_pending = Vec::with_capacity(self.pending.len().saturating_add(1));
        for mut duplicate in self.pending.drain(..) {
            duplicate.remaining = duplicate
                .remaining
                .checked_sub(1)
                .ok_or_else(|| "duplicate countdown underflow".to_string())?;
            if duplicate.remaining == 0 {
                ready.push(duplicate.bytes);
            } else {
                still_pending.push(duplicate);
            }
        }
        self.pending = still_pending;
        if let Some(duplicate) = new_duplicate {
            self.pending.push(duplicate);
        }
        outputs.extend(ready);
        Ok(ImpairmentResult { outputs, decision })
    }
}

struct RelayCounters {
    forwarded_to_tcp: u64,
    deframed_from_tcp: u64,
    clean: u64,
    corrupted: u64,
    dropped: u64,
    duplicated: u64,
    delivered_to_endpoint: u64,
}

impl RelayCounters {
    fn new() -> Self {
        Self {
            forwarded_to_tcp: 0,
            deframed_from_tcp: 0,
            clean: 0,
            corrupted: 0,
            dropped: 0,
            duplicated: 0,
            delivered_to_endpoint: 0,
        }
    }

    fn record(&mut self, result: &ImpairmentResult) {
        self.deframed_from_tcp = self.deframed_from_tcp.saturating_add(1);
        match result.decision {
            Decision::Clean => self.clean = self.clean.saturating_add(1),
            Decision::Corrupted => self.corrupted = self.corrupted.saturating_add(1),
            Decision::Dropped => self.dropped = self.dropped.saturating_add(1),
            Decision::Duplicated => self.duplicated = self.duplicated.saturating_add(1),
        }
    }
}

/// Runs one relay process until idle after traffic, or an error/timeout.
pub async fn run(params: RelayParams) -> Result<RelayReport, String> {
    let config = config::load(params.role_name)?;
    let crc_seed = config
        .seeds
        .crc
        .as_deref()
        .ok_or_else(|| "missing CRC seed".to_string())?
        .to_vec();
    let scheme = config.connect_param.sheme().clone();
    let mtu = config.connect_param.mtu();

    tokio::time::timeout(
        params.timeout,
        relay_transport(
            params.role_name,
            params.kind,
            params.udp_bind,
            params.peer_udp,
            params.tcp_addr,
            mtu,
            scheme,
            crc_seed,
        ),
    )
    .await
    .map_err(|_| format!("relay {} timed out", params.role_name))?
}

struct RelayStop {
    rx: tokio::sync::watch::Receiver<bool>,
    _tx: tokio::sync::watch::Sender<bool>,
}

fn relay_stop_channel() -> RelayStop {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let keep_tx = stop_tx.clone();
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut input = [0u8; 64];
        loop {
            match stdin.read(&mut input).await {
                Ok(0) | Err(_) => break,
                Ok(len) => {
                    let line = input.get(..len).unwrap_or(&[]);
                    if line.starts_with(b"stop") {
                        let _ = stop_tx.send(true);
                        break;
                    }
                },
            }
        }
    });
    RelayStop {
        rx: stop_rx,
        _tx: keep_tx,
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_transport(
    role: &'static str,
    kind: RelayKind,
    udp_bind: SocketAddr,
    peer_udp: SocketAddr,
    tcp_addr: SocketAddr,
    mtu: usize,
    scheme: wis::PackScheme,
    crc_seed: Vec<u8>,
) -> Result<RelayReport, String> {
    let udp = UdpSocket::bind(udp_bind)
        .await
        .map_err(|error| format!("relay bind UDP {udp_bind}: {error}"))?;
    let tcp = open_relay_tcp(kind, tcp_addr).await?;
    tcp.set_nodelay(true)
        .map_err(|error| format!("TCP set_nodelay: {error}"))?;
    let (reader, writer) = tcp.into_split();
    let splitter = WSTcpLike::<MurmurCrc>::new(mtu, scheme, Some(&crc_seed))
        .map_err(|error| format!("WSTcpLike::new: {error:?}"))?;
    let impairment = RelayImpairment::new(role);
    let mut counters = RelayCounters::new();
    relay_loop(
        &udp,
        peer_udp,
        reader,
        writer,
        splitter,
        impairment,
        &mut counters,
    )
    .await?;
    Ok(RelayReport {
        role,
        forwarded_to_tcp: counters.forwarded_to_tcp,
        deframed_from_tcp: counters.deframed_from_tcp,
        clean: counters.clean,
        corrupted: counters.corrupted,
        dropped: counters.dropped,
        duplicated: counters.duplicated,
        delivered_to_endpoint: counters.delivered_to_endpoint,
    })
}

#[allow(clippy::too_many_arguments)]
async fn relay_loop(
    udp: &UdpSocket,
    peer_udp: SocketAddr,
    mut reader: OwnedReadHalf,
    mut writer: OwnedWriteHalf,
    mut splitter: WSTcpLike<MurmurCrc>,
    mut impairment: RelayImpairment,
    counters: &mut RelayCounters,
) -> Result<(), String> {
    let mut udp_buf = vec![0u8; 65_535];
    let mut tcp_buf = vec![0u8; 8192];
    let mut last_activity: Option<Instant> = None;
    let mut stop_deadline: Option<Instant> = None;
    let mut stop = relay_stop_channel();

    loop {
        if stop_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }
        let idle_sleep = idle_future(last_activity);
        let stop_sleep = stop_future(stop_deadline);
        tokio::select! {
            _ = stop.rx.changed() => {
                if *stop.rx.borrow() {
                    stop_deadline.get_or_insert(Instant::now() + RELAY_STOP_GRACE);
                }
            }
            _ = stop_sleep => break,
            result = udp.recv_from(&mut udp_buf) => {
                if forward_udp_datagram(result, &udp_buf, &mut writer, counters).await? {
                    last_activity = Some(Instant::now());
                }
            }
            result = reader.read(&mut tcp_buf) => {
                let len = result.map_err(|error| format!("relay TCP read: {error}"))?;
                if len == 0 {
                    if relay_tcp_closed_gracefully(last_activity, stop_deadline) {
                        break;
                    }
                    return Err("clean relay TCP stream closed unexpectedly".to_string());
                }
                let bytes = tcp_buf
                    .get(..len)
                    .ok_or_else(|| "relay TCP read length out of range".to_string())?;
                if handle_tcp_bytes(bytes, &mut splitter, &mut impairment, udp, peer_udp, counters)
                    .await?
                {
                    last_activity = Some(Instant::now());
                }
            }
            _ = idle_sleep => break,
        }
    }
    Ok(())
}

fn relay_tcp_closed_gracefully(
    last_activity: Option<Instant>,
    stop_deadline: Option<Instant>,
) -> bool {
    let idle_long_enough = last_activity.is_some_and(|at| {
        at.elapsed() >= RELAY_IDLE_TIMEOUT.saturating_sub(Duration::from_millis(250))
    });
    stop_deadline.is_some() || idle_long_enough
}

async fn forward_udp_datagram(
    result: Result<(usize, SocketAddr), std::io::Error>,
    udp_buf: &[u8],
    writer: &mut OwnedWriteHalf,
    counters: &mut RelayCounters,
) -> Result<bool, String> {
    let (len, _source) = result.map_err(|error| format!("relay UDP receive: {error}"))?;
    let bytes = udp_buf
        .get(..len)
        .ok_or_else(|| "relay UDP length out of range".to_string())?;
    if bytes.is_empty() {
        return Ok(false);
    }
    writer
        .write_all(bytes)
        .await
        .map_err(|error| format!("relay TCP write: {error}"))?;
    counters.forwarded_to_tcp = counters.forwarded_to_tcp.saturating_add(1);
    Ok(true)
}

async fn handle_tcp_bytes(
    bytes: &[u8],
    splitter: &mut WSTcpLike<MurmurCrc>,
    impairment: &mut RelayImpairment,
    udp: &UdpSocket,
    peer_udp: SocketAddr,
    counters: &mut RelayCounters,
) -> Result<bool, String> {
    let mut packets = Vec::new();
    splitter
        .split_byte_stream_as_iter(bytes, |packet| {
            packets.push(packet.to_vec());
            Ok(())
        })
        .map_err(|error| format!("relay WSTcpLike deframing failed: {error:?}"))?;
    let active = !packets.is_empty();
    for packet in packets {
        let outcome = impairment.process(&packet)?;
        counters.record(&outcome);
        for output in outcome.outputs {
            let sent = udp
                .send_to(&output, peer_udp)
                .await
                .map_err(|error| format!("relay UDP send to {peer_udp}: {error}"))?;
            if sent != output.len() {
                return Err(format!(
                    "relay UDP short send: {sent} of {} bytes",
                    output.len()
                ));
            }
            counters.delivered_to_endpoint = counters.delivered_to_endpoint.saturating_add(1);
        }
    }
    Ok(active)
}

async fn open_relay_tcp(kind: RelayKind, tcp_addr: SocketAddr) -> Result<TcpStream, String> {
    match kind {
        RelayKind::Listen => {
            let listener = TcpListener::bind(tcp_addr)
                .await
                .map_err(|error| format!("relay TCP bind {tcp_addr}: {error}"))?;
            let (stream, _peer) = listener
                .accept()
                .await
                .map_err(|error| format!("relay TCP accept: {error}"))?;
            Ok(stream)
        },
        RelayKind::Connect => loop {
            match TcpStream::connect(tcp_addr).await {
                Ok(stream) => return Ok(stream),
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        },
    }
}

async fn idle_future(last_activity: Option<Instant>) {
    match last_activity {
        Some(at) => {
            let elapsed = at.elapsed();
            if elapsed < RELAY_IDLE_TIMEOUT {
                tokio::time::sleep(RELAY_IDLE_TIMEOUT.saturating_sub(elapsed)).await;
            }
        },
        None => std::future::pending::<()>().await,
    }
}

async fn stop_future(deadline: Option<Instant>) {
    match deadline {
        Some(at) => {
            let now = Instant::now();
            if now < at {
                tokio::time::sleep(at.duration_since(now)).await;
            }
        },
        None => std::future::pending::<()>().await,
    }
}
