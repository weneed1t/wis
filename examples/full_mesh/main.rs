//! Standalone full-mesh example for `wis`.
//!
//! Running the example without arguments starts a supervisor that launches four
//! independent child processes: full nodes A and B plus relays E and D. Nodes
//! exchange an ML-KEM-1024 handshake and transfer 50 files of 100,000 bytes in
//! each direction while the relays deterministically corrupt, drop, and duplicate
//! packets. Each role can also be invoked directly with explicit loopback
//! addresses.

mod algorithms;
mod cipher;
mod config;
mod files;
mod handshake;
mod node;
mod relay;
mod rng;
mod supervisor;

use node::{NodeParams, NodeReport};
use relay::{RelayKind, RelayParams};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use wis::{Ids, MyRole};

const USAGE: &str = "\
Usage:
  full_mesh                         run the supervisor and all four child processes
  full_mesh node-a --udp-bind ADDR --relay-udp ADDR --timeout-secs N
  full_mesh node-b --udp-bind ADDR --relay-udp ADDR --timeout-secs N
  full_mesh relay-e --udp-bind ADDR --peer-udp ADDR --tcp-addr ADDR --timeout-secs N
  full_mesh relay-d --udp-bind ADDR --peer-udp ADDR --tcp-addr ADDR --timeout-secs N
";

type Flags = BTreeMap<String, String>;

#[tokio::main]
async fn main() {
    if let Err(error) = run_main().await {
        eprintln!("full_mesh error: {error}");
        std::process::exit(1);
    }
}

async fn run_main() -> Result<(), String> {
    let mut args = std::env::args();
    let _program = args.next();
    let first = match args.next() {
        Some(first) => first,
        None => {
            let report = supervisor::run().await?;
            println!("{report}");
            return Ok(());
        },
    };

    if first == "--help" || first == "-h" {
        print!("{USAGE}");
        return Ok(());
    }

    let flags = parse_flags(args)?;
    match first.as_str() {
        "supervisor" => {
            ensure_no_flags(&flags)?;
            let report = supervisor::run().await?;
            println!("{report}");
            Ok(())
        },
        "node-a" => {
            let params = parse_node_params("node-a", MyRole::Initiator, flags)?;
            let report = node::run(params).await?;
            print_node_report(&report);
            Ok(())
        },
        "node-b" => {
            let params = parse_node_params("node-b", MyRole::Passive, flags)?;
            let report = node::run(params).await?;
            print_node_report(&report);
            Ok(())
        },
        "relay-e" => {
            let params = parse_relay_params("relay-e", RelayKind::Connect, flags)?;
            let report = relay::run(params).await?;
            println!("{report}");
            Ok(())
        },
        "relay-d" => {
            let params = parse_relay_params("relay-d", RelayKind::Listen, flags)?;
            let report = relay::run(params).await?;
            println!("{report}");
            Ok(())
        },
        other => Err(format!("unknown role '{other}'\n{USAGE}")),
    }
}

fn parse_node_params(
    role_name: &'static str,
    role: MyRole,
    mut flags: Flags,
) -> Result<NodeParams, String> {
    let udp_bind = take_addr(&mut flags, "--udp-bind")?;
    let relay_udp = take_addr(&mut flags, "--relay-udp")?;
    let timeout = take_timeout(&mut flags)?;
    ensure_no_flags(&flags)?;
    let (expected_sender, local_ids, peer_ids) = match role_name {
        "node-a" => (
            "node-b",
            Ids {
                id_sender: 100,
                id_receiver: 80,
            },
            Ids {
                id_sender: 80,
                id_receiver: 100,
            },
        ),
        "node-b" => (
            "node-a",
            Ids {
                id_sender: 80,
                id_receiver: 100,
            },
            Ids {
                id_sender: 100,
                id_receiver: 80,
            },
        ),
        other => return Err(format!("invalid node role name {other}")),
    };
    Ok(NodeParams {
        process_role: role_name,
        role,
        expected_sender,
        local_ids,
        peer_ids,
        udp_bind,
        relay_udp,
        timeout,
    })
}

fn parse_relay_params(
    role_name: &'static str,
    kind: RelayKind,
    mut flags: Flags,
) -> Result<RelayParams, String> {
    let udp_bind = take_addr(&mut flags, "--udp-bind")?;
    let peer_udp = take_addr(&mut flags, "--peer-udp")?;
    let tcp_addr = take_addr(&mut flags, "--tcp-addr")?;
    let timeout = take_timeout(&mut flags)?;
    ensure_no_flags(&flags)?;
    Ok(RelayParams {
        role_name,
        kind,
        udp_bind,
        peer_udp,
        tcp_addr,
        timeout,
    })
}

fn parse_flags<I>(args: I) -> Result<Flags, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut flags = Flags::new();
    while let Some(flag) = iter.next() {
        if !flag.starts_with("--") {
            return Err(format!("unexpected positional argument '{flag}'"));
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if flags.insert(flag.clone(), value).is_some() {
            return Err(format!("duplicate flag {flag}"));
        }
    }
    Ok(flags)
}

fn take_addr(flags: &mut Flags, name: &str) -> Result<SocketAddr, String> {
    let raw = flags
        .remove(name)
        .ok_or_else(|| format!("missing required flag {name}"))?;
    let address = raw
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid address for {name}: {error}"))?;
    if address.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(format!("{name} must use 127.0.0.1"));
    }
    Ok(address)
}

fn take_timeout(flags: &mut Flags) -> Result<Duration, String> {
    let raw = flags
        .remove("--timeout-secs")
        .ok_or_else(|| "missing required flag --timeout-secs".to_string())?;
    let seconds = raw
        .parse::<u64>()
        .map_err(|error| format!("invalid --timeout-secs: {error}"))?;
    if seconds == 0 {
        return Err("--timeout-secs must be greater than zero".to_string());
    }
    Ok(Duration::from_secs(seconds))
}

fn ensure_no_flags(flags: &Flags) -> Result<(), String> {
    if let Some(flag) = flags.keys().next() {
        return Err(format!("unexpected flag {flag}"));
    }
    Ok(())
}

fn print_node_report(report: &NodeReport) {
    println!("{report}");
}
