//! Full endpoint event loop for nodes A and B.

use crate::algorithms::{
    ChaChaNoncer, ChaChaRandomer, KeyMaterial, MurmurCrc, TrickySelector, UserFieldGen,
};
use crate::cipher::ChaChaCipher;
use crate::config;
use crate::files::{FILE_COUNT, FILE_SIZE, generate_file};
use crate::handshake::MlKemHandshake;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use wis::validation::ValidatedAlgorithms;
use wis::{
    ConnectionConfig, Crcser, FakeMode, Identified, Ids, MyRole, Rcc, SendResult, WTypeErr,
    WakeDeadline, WakeState, WsConnection, parse_packet_with_scheme,
};

/// Concrete connection type used by the example endpoints.
pub type AppConnection = WsConnection<
    ChaChaNoncer,
    UserFieldGen,
    ChaChaCipher,
    ChaChaRandomer,
    MurmurCrc,
    MlKemHandshake,
    TrickySelector,
    (),
    KeyMaterial,
>;

const METAL_ID: u64 = 42;
const ID_CONNECT: u64 = 7001;

/// Connection and transport parameters for one full node process.
pub struct NodeParams {
    /// Process role name, also used for configuration seed derivation.
    pub process_role: &'static str,
    /// Handshake role of this endpoint.
    pub role: MyRole,
    /// File sender label expected for inbound files.
    pub expected_sender: &'static str,
    /// Local sender/receiver identifiers.
    pub local_ids: Ids,
    /// Sender/receiver identifiers expected on inbound packets.
    pub peer_ids: Ids,
    /// Local UDP bind address.
    pub udp_bind: SocketAddr,
    /// UDP address of the relay feeding this endpoint.
    pub relay_udp: SocketAddr,
    /// Overall safety timeout for the process.
    pub timeout: Duration,
}

/// Per-process success report printed by a node.
#[derive(Debug)]
pub struct NodeReport {
    /// Process role name.
    pub role: &'static str,
    /// Handshake role label.
    pub handshake_role: &'static str,
    /// Number of files queued and sent.
    pub sent_files: usize,
    /// Number of inbound files verified.
    pub verified_files: usize,
    /// Total inbound file bytes verified.
    pub verified_bytes: usize,
    /// Number of outbound protocol packets sent.
    pub sent_packets: u64,
    /// Number of inbound datagrams rejected during public parsing.
    pub parse_rejected: u64,
    /// Number of authenticated-receive damaged packets.
    pub receive_damaged: u64,
    /// Number of inbound packets routed away by identity.
    pub foreign_packets: u64,
    /// Whether the close lifecycle completed.
    pub closed: bool,
}

impl fmt::Display for NodeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "REPORT role={} handshake_role={} sent_files={} verified_files={} verified_bytes={} sent_packets={} parse_rejected={} receive_damaged={} foreign_packets={} closed={}",
            self.role,
            self.handshake_role,
            self.sent_files,
            self.verified_files,
            self.verified_bytes,
            self.sent_packets,
            self.parse_rejected,
            self.receive_damaged,
            self.foreign_packets,
            self.closed
        )
    }
}

struct NodeState {
    params_role: &'static str,
    expected_sender: &'static str,
    local_next_file: usize,
    received_files: usize,
    verified_bytes: usize,
    kill_called: bool,
    sent_packets: u64,
    fback_packets: u64,
    resend_packets: u64,
    recv_accepted: u64,
    recv_data_packets: u64,
    recv_fback_packets: u64,
    parse_rejected: u64,
    receive_damaged: u64,
    foreign_packets: u64,
    last_new_data_at: Option<f32>,
}

impl NodeState {
    fn new(params_role: &'static str, expected_sender: &'static str) -> Self {
        Self {
            params_role,
            expected_sender,
            local_next_file: 0,
            received_files: 0,
            verified_bytes: 0,
            kill_called: false,
            sent_packets: 0,
            fback_packets: 0,
            resend_packets: 0,
            recv_accepted: 0,
            recv_data_packets: 0,
            recv_fback_packets: 0,
            parse_rejected: 0,
            receive_damaged: 0,
            foreign_packets: 0,
            last_new_data_at: None,
        }
    }

    fn absorb_files(&mut self, mut files: Vec<Vec<u8>>) -> Result<(), String> {
        for file in files.drain(..) {
            if self.received_files >= FILE_COUNT {
                return Err("received more files than expected".to_string());
            }
            let expected = generate_file(self.expected_sender, self.received_files)?;
            if file.len() != FILE_SIZE || file != expected {
                return Err(format!(
                    "file {} content verification failed (len {})",
                    self.received_files,
                    file.len()
                ));
            }
            self.received_files = self
                .received_files
                .checked_add(1)
                .ok_or_else(|| "received file counter overflow".to_string())?;
            self.verified_bytes = self
                .verified_bytes
                .checked_add(FILE_SIZE)
                .ok_or_else(|| "verified byte counter overflow".to_string())?;
        }
        Ok(())
    }

    fn describe(&self) -> String {
        format!(
            "local_files={} received_files={} sent_packets={} fback_packets={} resend_packets={} recv_accepted={} recv_data={} recv_fback={} parse_rejected={} receive_damaged={} foreign_packets={} kill_called={}",
            self.local_next_file,
            self.received_files,
            self.sent_packets,
            self.fback_packets,
            self.resend_packets,
            self.recv_accepted,
            self.recv_data_packets,
            self.recv_fback_packets,
            self.parse_rejected,
            self.receive_damaged,
            self.foreign_packets,
            self.kill_called
        )
    }

    fn maybe_paste_next(&mut self, conn: &mut AppConnection) -> Result<bool, String> {
        if self.local_next_file >= FILE_COUNT
            || !conn.handshake_is_end()
            || !conn.check_paste_file()
        {
            return Ok(false);
        }
        let bytes = generate_file(self.params_role, self.local_next_file)?;
        conn.paste_file(Rcc::new(bytes.into_boxed_slice()))
            .map_err(|error| format!("paste_file {}: {error}", self.local_next_file))?;
        self.local_next_file = self
            .local_next_file
            .checked_add(1)
            .ok_or_else(|| "local file counter overflow".to_string())?;
        Ok(true)
    }

    fn maybe_kill(&mut self, conn: &mut AppConnection) -> Result<bool, String> {
        if self.kill_called
            || self.local_next_file != FILE_COUNT
            || self.received_files != FILE_COUNT
            || !conn.handshake_is_end()
            || !conn.check_paste_file()
        {
            return Ok(false);
        }
        conn.kill().map_err(|error| format!("kill: {error}"))?;
        self.kill_called = true;
        Ok(true)
    }
}

/// Runs one full endpoint process until its close lifecycle finishes.
pub async fn run(params: NodeParams) -> Result<NodeReport, String> {
    let config = config::load(params.process_role)?;
    let validated =
        ValidatedAlgorithms::<MlKemHandshake, MurmurCrc, ChaChaCipher, KeyMaterial>::validate(
            &config.connect_param,
            &config.default_enc_key,
            &config.seeds,
        )
        .map_err(|error| format!("ValidatedAlgorithms::validate: {error:?}"))?;

    let identified = Identified {
        my_metall_id: METAL_ID,
        my_s_r_id: Some(params.local_ids),
        id_conn: Some((ID_CONNECT, params.role)),
    };
    let mut conn = AppConnection::new(&validated, params.role, &identified)
        .map_err(|error| format!("WsConnection::new: {error:?}"))?;
    let socket = UdpSocket::bind(params.udp_bind)
        .await
        .map_err(|error| format!("bind UDP {}: {error}", params.udp_bind))?;

    let state = tokio::time::timeout(
        params.timeout,
        run_lifecycle(&mut conn, &config, &socket, &params),
    )
    .await
    .map_err(|_| format!("node {} timed out", params.process_role))??;

    Ok(NodeReport {
        role: params.process_role,
        handshake_role: if params.role.is_initiator() {
            "initiator"
        } else {
            "passive"
        },
        sent_files: state.local_next_file,
        verified_files: state.received_files,
        verified_bytes: state.verified_bytes,
        sent_packets: state.sent_packets,
        parse_rejected: state.parse_rejected,
        receive_damaged: state.receive_damaged,
        foreign_packets: state.foreign_packets,
        closed: true,
    })
}

async fn run_lifecycle(
    conn: &mut AppConnection,
    config: &ConnectionConfig,
    socket: &UdpSocket,
    params: &NodeParams,
) -> Result<NodeState, String> {
    let mut state = NodeState::new(params.process_role, params.expected_sender);
    if let Err(error) = event_loop(conn, config, socket, params, &mut state).await {
        return Err(format!(
            "{} [role={} state: {}]",
            error,
            params.process_role,
            state.describe()
        ));
    }
    validate_final_state(conn, state)
}

fn validate_final_state(conn: &AppConnection, state: NodeState) -> Result<NodeState, String> {
    if !state.kill_called || !conn.is_closed() {
        return Err("connection loop ended without completed close lifecycle".to_string());
    }
    if state.local_next_file != FILE_COUNT || state.received_files != FILE_COUNT {
        return Err("connection closed before all files were sent and verified".to_string());
    }
    if state.verified_bytes != crate::files::total_verified_bytes()? {
        return Err("connection closed before all file bytes were verified".to_string());
    }
    Ok(state)
}

async fn event_loop(
    conn: &mut AppConnection,
    config: &ConnectionConfig,
    socket: &UdpSocket,
    params: &NodeParams,
    state: &mut NodeState,
) -> Result<(), String> {
    let start = Instant::now();
    let crc_seed = config
        .seeds
        .crc
        .as_deref()
        .ok_or_else(|| "missing CRC seed".to_string())?;
    let mut crc_gen = MurmurCrc::new(crc_seed)?;
    let mut buffer = vec![0u8; 65_535];
    loop {
        let now = elapsed_seconds(start);
        pump_connection(conn, socket, params.relay_udp, now, state)?;
        if conn.is_closed() {
            return Ok(());
        }

        let wake = conn.next_wake_in(now);
        let delay = wake_delay(&wake);
        match wait_for_event(socket, &mut buffer, delay).await? {
            IncomingEvent::Timer => {},
            IncomingEvent::Datagram { len, source } => {
                if source != params.relay_udp {
                    state.foreign_packets = state.foreign_packets.saturating_add(1);
                    continue;
                }
                let now = elapsed_seconds(start);
                let packet = buffer
                    .get_mut(..len)
                    .ok_or_else(|| "received UDP datagram length is invalid".to_string())?;
                handle_datagram(conn, config, params, state, &mut crc_gen, packet, now)?;
            },
        }
    }
}

fn pump_connection(
    conn: &mut AppConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
    now: f32,
    state: &mut NodeState,
) -> Result<(), String> {
    let mut new_data_available = true;

    loop {
        let wake = conn.next_wake_in(now);
        let closed = conn.poll_close(now);
        state.absorb_files(conn.get_files())?;
        if closed {
            flush_terminal_fbacks(conn, socket, peer, now, state)?;
            return Ok(());
        }

        if state.maybe_paste_next(conn)? || state.maybe_kill(conn)? {
            continue;
        }

        if wake.send
            && new_data_available
            && new_data_send_allowed(&wake, state.last_new_data_at, now)
        {
            new_data_available = false;
            match send_data_once(conn, socket, peer, now)? {
                SendAttempt::Sent => {
                    state.sent_packets = state.sent_packets.saturating_add(1);
                    state.last_new_data_at = Some(now);
                    continue;
                },
                SendAttempt::Nothing => {},
                SendAttempt::Backpressured => {
                    state.last_new_data_at = Some(now);
                },
            }
        }

        if is_due(wake.fback) {
            let result = conn
                .send_fback(
                    FakeMode::Random,
                    |packet| send_udp_packet(socket, peer, packet),
                    now,
                )
                .map_err(|error| format!("send_fback: {error}"))?;
            if result.is_sent() {
                state.sent_packets = state.sent_packets.saturating_add(1);
                state.fback_packets = state.fback_packets.saturating_add(1);
                continue;
            }
        }

        if is_due(wake.resend) {
            let result = conn
                .send_resending(|packet| send_udp_packet(socket, peer, packet), now)
                .map_err(|error| format!("send_resending: {error}"))?;
            if result.is_sent() {
                state.sent_packets = state.sent_packets.saturating_add(1);
                state.resend_packets = state.resend_packets.saturating_add(1);
                continue;
            }
        }

        break;
    }
    Ok(())
}

fn flush_terminal_fbacks(
    conn: &mut AppConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
    now: f32,
    state: &mut NodeState,
) -> Result<(), String> {
    for _ in 0..1024 {
        let wake = conn.next_wake_in(now);
        let _closed = conn.poll_close(now);
        if wake.fback == WakeDeadline::None {
            return Ok(());
        }
        let result = conn
            .send_fback(
                FakeMode::Random,
                |packet| send_udp_packet(socket, peer, packet),
                now,
            )
            .map_err(|error| format!("send_fback terminal: {error}"))?;
        if !result.is_sent() {
            return Ok(());
        }
        state.sent_packets = state.sent_packets.saturating_add(1);
        state.fback_packets = state.fback_packets.saturating_add(1);
    }
    Err("too many terminal fback sends while closing".to_string())
}

const MIN_NEW_DATA_INTERVAL_SECS: f32 = 0.002;

fn new_data_send_allowed(wake: &WakeState, last_new_data_at: Option<f32>, now: f32) -> bool {
    if wake.resend == WakeDeadline::None {
        return true;
    }
    match last_new_data_at {
        Some(last) => now - last >= MIN_NEW_DATA_INTERVAL_SECS,
        None => true,
    }
}

enum SendAttempt {
    Sent,
    Nothing,
    Backpressured,
}

fn send_data_once(
    conn: &mut AppConnection,
    socket: &UdpSocket,
    peer: SocketAddr,
    now: f32,
) -> Result<SendAttempt, String> {
    let result = conn.send_data(
        FakeMode::Random,
        |packet| send_udp_packet(socket, peer, packet),
        now,
    );
    match result {
        Ok(SendResult::Nothing) => Ok(SendAttempt::Nothing),
        Ok(_) => Ok(SendAttempt::Sent),
        Err(WTypeErr::WorkTimeErr(message)) if message == "wait_queue is full" => {
            Ok(SendAttempt::Backpressured)
        },
        Err(error) => Err(format!("send_data: {error}")),
    }
}

fn send_udp_packet(socket: &UdpSocket, peer: SocketAddr, packet: &[u8]) -> Result<(), String> {
    match socket.try_send_to(packet, peer) {
        Ok(sent) if sent == packet.len() => Ok(()),
        Ok(sent) => Err(format!(
            "short UDP send: sent {sent} bytes out of {}",
            packet.len()
        )),
        Err(error) => Err(format!("UDP send failed: {error}")),
    }
}

fn handle_datagram(
    conn: &mut AppConnection,
    config: &ConnectionConfig,
    params: &NodeParams,
    state: &mut NodeState,
    crc_gen: &mut MurmurCrc,
    packet: &mut [u8],
    now: f32,
) -> Result<(), String> {
    let ttl = config
        .connect_param
        .ttl_max_start_cost()
        .ok_or_else(|| "TTL policy missing from configuration".to_string())?;
    let parsed = match parse_packet_with_scheme(
        METAL_ID,
        packet,
        config.connect_param.sheme(),
        Some(crc_gen),
        Some((&ttl, false)),
        now,
    ) {
        Ok(parsed) => parsed,
        Err(WTypeErr::PackageDamaged(_)) | Err(WTypeErr::LenSizeErr(_)) => {
            state.parse_rejected = state.parse_rejected.saturating_add(1);
            return Ok(());
        },
        Err(error) => return Err(format!("parse_packet_with_scheme: {error}")),
    };

    let expected = Identified {
        my_metall_id: METAL_ID,
        my_s_r_id: Some(params.peer_ids),
        id_conn: Some((ID_CONNECT, peer_role(params.role))),
    };
    if parsed.identified != expected {
        state.foreign_packets = state.foreign_packets.saturating_add(1);
        return Ok(());
    }

    match conn.recv_data(parsed) {
        Ok(outcome) => {
            state.recv_accepted = state.recv_accepted.saturating_add(1);
            if outcome.fback_processed {
                state.recv_fback_packets = state.recv_fback_packets.saturating_add(1);
            } else {
                state.recv_data_packets = state.recv_data_packets.saturating_add(1);
            }
            Ok(())
        },
        Err(WTypeErr::PackageDamaged(_)) => {
            state.receive_damaged = state.receive_damaged.saturating_add(1);
            Ok(())
        },
        Err(error) => Err(format!("recv_data: {error}")),
    }
}

fn peer_role(local_role: MyRole) -> MyRole {
    match local_role {
        MyRole::Initiator => MyRole::Passive,
        MyRole::Passive => MyRole::Initiator,
    }
}

enum IncomingEvent {
    Timer,
    Datagram { len: usize, source: SocketAddr },
}

async fn wait_for_event(
    socket: &UdpSocket,
    buffer: &mut [u8],
    delay: Option<f32>,
) -> Result<IncomingEvent, String> {
    tokio::select! {
        result = socket.recv_from(buffer) => {
            let (len, source) = result.map_err(|error| format!("UDP receive failed: {error}"))?;
            Ok(IncomingEvent::Datagram { len, source })
        },
        _ = timer_from_wake(delay) => Ok(IncomingEvent::Timer),
    }
}

async fn timer_from_wake(delay: Option<f32>) {
    match delay {
        Some(seconds) => tokio::time::sleep(Duration::from_secs_f32(seconds)).await,
        None => std::future::pending::<()>().await,
    }
}

fn wake_delay(wake: &WakeState) -> Option<f32> {
    let mut result: Option<f32> = None;
    for deadline in [wake.fback, wake.resend, wake.close] {
        let candidate = match deadline {
            WakeDeadline::None => continue,
            WakeDeadline::Overdue => Some(0.0),
            WakeDeadline::Some(remaining) => {
                if remaining > 0.0 && remaining.is_finite() {
                    Some(remaining.min(3600.0))
                } else {
                    Some(0.0)
                }
            },
        };
        if let Some(value) = candidate {
            result = Some(match result {
                Some(current) => current.min(value),
                None => value,
            });
        }
    }
    result
}

fn is_due(deadline: WakeDeadline) -> bool {
    match deadline {
        WakeDeadline::Overdue => true,
        WakeDeadline::Some(remaining) => remaining <= 0.0,
        WakeDeadline::None => false,
    }
}

fn elapsed_seconds(start: Instant) -> f32 {
    start.elapsed().as_secs_f32()
}
