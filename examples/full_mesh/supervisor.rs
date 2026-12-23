//! Supervisor that launches and monitors the four independent role processes.

use std::fmt;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::Path;
use std::process::ExitStatus;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinSet;

const NODE_TIMEOUT_SECS: u64 = 90;
const RELAY_TIMEOUT_SECS: u64 = 100;
const SUPERVISOR_TIMEOUT_SECS: u64 = 110;

/// Loopback addresses reserved for the four processes.
struct MeshAddresses {
    node_a: SocketAddr,
    node_b: SocketAddr,
    relay_e: SocketAddr,
    relay_d: SocketAddr,
    relay_tcp: SocketAddr,
}

/// Summary report printed by the supervisor after all children succeed.
#[derive(Debug)]
pub struct SupervisorReport {
    /// Number of child roles that exited successfully.
    pub completed_processes: usize,
}

impl fmt::Display for SupervisorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "REPORT role=supervisor completed_processes={} roles=node-a,node-b,relay-e,relay-d",
            self.completed_processes
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChildRole {
    NodeA,
    NodeB,
    RelayE,
    RelayD,
}

impl ChildRole {
    fn is_node(self) -> bool {
        matches!(self, Self::NodeA | Self::NodeB)
    }

    fn label(self) -> &'static str {
        match self {
            Self::NodeA => "node-a",
            Self::NodeB => "node-b",
            Self::RelayE => "relay-e",
            Self::RelayD => "relay-d",
        }
    }
}

/// Runs the supervisor with its built-in safety timeout.
pub async fn run() -> Result<SupervisorReport, String> {
    tokio::time::timeout(Duration::from_secs(SUPERVISOR_TIMEOUT_SECS), supervise())
        .await
        .map_err(|_| "supervisor timed out waiting for child processes".to_string())?
}

async fn supervise() -> Result<SupervisorReport, String> {
    let addresses = reserve_addresses()?;
    let executable =
        std::env::current_exe().map_err(|error| format!("locate example executable: {error}"))?;

    let mut tasks: JoinSet<Result<(ChildRole, ExitStatus), String>> = JoinSet::new();
    // Start D first so its TCP listener is available; E retries connections anyway.
    let spawn_order = [
        (ChildRole::RelayD, build_relay_d_args(&addresses)),
        (ChildRole::RelayE, build_relay_e_args(&addresses)),
        (ChildRole::NodeB, build_node_b_args(&addresses)),
        (ChildRole::NodeA, build_node_a_args(&addresses)),
    ];
    let mut relay_controls: Vec<(ChildRole, ChildStdin)> = Vec::new();
    for (role, args) in spawn_order {
        let mut child = spawn_role(&executable, role, args, !role.is_node())?;
        if !role.is_node() {
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| format!("{} stdin pipe was not created", role.label()))?;
            relay_controls.push((role, stdin));
        }
        tasks.spawn(async move {
            let status = child
                .wait()
                .await
                .map_err(|error| format!("wait for {}: {error}", role.label()))?;
            Ok((role, status))
        });
    }

    let mut completed = 0usize;
    let mut completed_nodes = 0usize;
    while completed < 4 {
        let joined = tasks
            .join_next()
            .await
            .ok_or_else(|| "child task set ended before all roles completed".to_string())?;
        let (role, status) = match joined {
            Ok(result) => result?,
            Err(error) => {
                abort_children(&mut tasks).await;
                return Err(format!("child task join failed: {error}"));
            },
        };
        if !status.success() {
            abort_children(&mut tasks).await;
            return Err(format!("{} exited with status {status}", role.label()));
        }
        if role.is_node() {
            completed_nodes = completed_nodes
                .checked_add(1)
                .ok_or_else(|| "completed node counter overflow".to_string())?;
            if completed_nodes == 2 {
                stop_relays(&mut relay_controls).await;
            }
        }
        completed = completed
            .checked_add(1)
            .ok_or_else(|| "completed process counter overflow".to_string())?;
    }

    Ok(SupervisorReport {
        completed_processes: completed,
    })
}

async fn stop_relays(controls: &mut Vec<(ChildRole, ChildStdin)>) {
    for (relay, mut stdin) in controls.drain(..) {
        if let Err(error) = stdin.write_all(b"stop\n").await {
            eprintln!("stop signal for {} not delivered: {error}", relay.label());
        }
    }
}

async fn abort_children(tasks: &mut JoinSet<Result<(ChildRole, ExitStatus), String>>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

fn reserve_addresses() -> Result<MeshAddresses, String> {
    let a = UdpSocket::bind("127.0.0.1:0")
        .map_err(|error| format!("probe node-a UDP port: {error}"))?;
    let b = UdpSocket::bind("127.0.0.1:0")
        .map_err(|error| format!("probe node-b UDP port: {error}"))?;
    let e = UdpSocket::bind("127.0.0.1:0")
        .map_err(|error| format!("probe relay-e UDP port: {error}"))?;
    let d = UdpSocket::bind("127.0.0.1:0")
        .map_err(|error| format!("probe relay-d UDP port: {error}"))?;
    let tcp = TcpListener::bind("127.0.0.1:0")
        .map_err(|error| format!("probe relay TCP port: {error}"))?;

    let addresses = MeshAddresses {
        node_a: a
            .local_addr()
            .map_err(|error| format!("node-a address: {error}"))?,
        node_b: b
            .local_addr()
            .map_err(|error| format!("node-b address: {error}"))?,
        relay_e: e
            .local_addr()
            .map_err(|error| format!("relay-e address: {error}"))?,
        relay_d: d
            .local_addr()
            .map_err(|error| format!("relay-d address: {error}"))?,
        relay_tcp: tcp
            .local_addr()
            .map_err(|error| format!("relay TCP address: {error}"))?,
    };
    drop((a, b, e, d, tcp));
    Ok(addresses)
}

fn spawn_role(
    executable: &Path,
    role: ChildRole,
    args: Vec<String>,
    pipe_stdin: bool,
) -> Result<Child, String> {
    let mut command = Command::new(executable);
    command
        .arg(role.label())
        .args(args)
        .stdin(if pipe_stdin {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true);
    command
        .spawn()
        .map_err(|error| format!("spawn {}: {error}", role.label()))
}

fn build_node_a_args(addresses: &MeshAddresses) -> Vec<String> {
    vec![
        "--udp-bind".to_string(),
        addresses.node_a.to_string(),
        "--relay-udp".to_string(),
        addresses.relay_e.to_string(),
        "--timeout-secs".to_string(),
        NODE_TIMEOUT_SECS.to_string(),
    ]
}

fn build_node_b_args(addresses: &MeshAddresses) -> Vec<String> {
    vec![
        "--udp-bind".to_string(),
        addresses.node_b.to_string(),
        "--relay-udp".to_string(),
        addresses.relay_d.to_string(),
        "--timeout-secs".to_string(),
        NODE_TIMEOUT_SECS.to_string(),
    ]
}

fn build_relay_e_args(addresses: &MeshAddresses) -> Vec<String> {
    vec![
        "--udp-bind".to_string(),
        addresses.relay_e.to_string(),
        "--peer-udp".to_string(),
        addresses.node_a.to_string(),
        "--tcp-addr".to_string(),
        addresses.relay_tcp.to_string(),
        "--timeout-secs".to_string(),
        RELAY_TIMEOUT_SECS.to_string(),
    ]
}

fn build_relay_d_args(addresses: &MeshAddresses) -> Vec<String> {
    vec![
        "--udp-bind".to_string(),
        addresses.relay_d.to_string(),
        "--peer-udp".to_string(),
        addresses.node_b.to_string(),
        "--tcp-addr".to_string(),
        addresses.relay_tcp.to_string(),
        "--timeout-secs".to_string(),
        RELAY_TIMEOUT_SECS.to_string(),
    ]
}
