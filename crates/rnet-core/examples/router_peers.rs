//! Two real rnet-core endpoint stacks. Each outgoing packet must travel through
//! the VM before it can be delivered to its peer. Clock time here is simulated.
use rnet_core::{Config, ConnId, Instant, Stack, State};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};

const BASE: u16 = 20000;
const BATCH: usize = 16;

fn pump(
    peers: &mut [Stack; 2],
    now: Instant,
    clients: &mut HashMap<u16, u16>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<()> {
    for i in 0..2 {
        let mut pending = Vec::new();
        peers[i].poll(now, |pkt| pending.push(pkt.to_vec()));
        for batch in pending.chunks(BATCH) {
            output.write_all(&[i as u8])?;
            output.write_all(&(batch.len() as u16).to_be_bytes())?;
            for pkt in batch {
                output.write_all(&u16::try_from(pkt.len()).unwrap().to_be_bytes())?;
                output.write_all(pkt)?;
            }
            output.flush()?;
            for pkt in batch {
                let mut routed = vec![0; pkt.len()];
                input.read_exact(&mut routed)?;
                // Associate a translated SYN with its originating client, independent
                // of the order in which the stack polls the thousand sockets.
                if i == 0 && pkt[33] & 2 != 0 {
                    let public = u16::from_be_bytes([routed[20], routed[21]]);
                    let local = u16::from_be_bytes([pkt[20], pkt[21]]);
                    assert!(clients.insert(public, local).is_none_or(|old| old == local));
                }
                peers[1 - i].receive(now, &routed);
            }
        }
    }
    Ok(())
}

fn drain(stack: &mut Stack, id: ConnId, data: &mut Vec<u8>, size: usize) {
    let mut buf = [0; 4096];
    while stack.tcp_can_recv(id) {
        let n = stack.tcp_recv(id, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        assert!(data.len() <= size);
    }
}

struct Pair {
    client: ConnId,
    server: Option<ConnId>,
    sent: Vec<u8>,
    received: Vec<u8>,
    returned: Vec<u8>,
    echoed: bool,
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let count = std::env::args().nth(1).map(|s| s.parse::<usize>().unwrap()).unwrap_or(1);
    assert!((1..=1000).contains(&count));
    let size = std::env::args().nth(2).map(|s| s.parse().unwrap()).unwrap_or(if count == 1 { 65536 } else { 1024 });
    assert!((4..=65536).contains(&size));
    let mut clients = HashMap::new();
    let mut round = 0u32;
    let a = Ipv4Addr::new(192, 0, 2, 17);
    let b = Ipv4Addr::new(198, 51, 100, 23);
    let visible = if std::env::args().nth(3).as_deref() == Some("nat") { Ipv4Addr::new(198, 51, 100, 1) } else { a };
    let cfg = |addr| Config {
        max_connections: count,
        max_half_open: count,
        max_accept_queue: count,
        send_buffer: size,
        recv_buffer: size,
        ..Config::new(addr)
    };
    let mut peers = [Stack::new(cfg(a), [1; 16]), Stack::new(cfg(b), [2; 16])];
    assert!(peers[1].tcp_listen(8080));
    let mut pairs = Vec::with_capacity(count);
    for i in 0..count {
        let mut sent = vec![0; size];
        input.read_exact(&mut sent)?;
        let client = peers[0].tcp_connect_from(Instant(0), BASE + i as u16, SocketAddrV4::new(b, 8080)).unwrap();
        pairs.push(Pair { client, server: None, sent, received: Vec::new(), returned: Vec::new(), echoed: false });
    }
    let mut started = false;
    let mut closing = false;
    for step in 0..1000000 {
        pump(&mut peers, Instant(step * 1000), &mut clients, &mut input, &mut output)?;
        while let Some((id, remote)) = peers[1].tcp_accept(8080) {
            assert_eq!(*remote.ip(), visible);
            let pair = &mut pairs[usize::from(clients[&remote.port()] - BASE)];
            assert!(pair.server.replace(id).is_none());
        }
        if closing {
            for p in &pairs {
                let id = p.server.unwrap();
                if peers[1].tcp_state(id) == Some(State::CloseWait) {
                    peers[1].tcp_shutdown(id).unwrap();
                }
            }
            if pairs.iter().all(|p| {
                let client = peers[0].tcp_state(p.client);
                let server = peers[1].tcp_state(p.server.unwrap());
                matches!(client, Some(State::TimeWait | State::Closed) | None)
                    && matches!(server, Some(State::TimeWait | State::Closed) | None)
            }) {
                let retries = peers[0].stats().retransmits + peers[1].stats().retransmits;
                output.write_all(&[2])?;
                output.write_all(&u16::try_from(retries).unwrap().to_be_bytes())?;
                return output.flush();
            }
            continue;
        }
        if !started {
            if !pairs.iter().all(|p| {
                peers[0].tcp_state(p.client) == Some(State::Established)
                    && p.server.is_some_and(|id| peers[1].tcp_state(id) == Some(State::Established))
            }) {
                continue;
            }
            output.write_all(&[3])?;
            output.write_all(&(count as u16).to_be_bytes())?;
            output.flush()?;
            for p in &pairs {
                assert_eq!(peers[0].tcp_send(p.client, &p.sent).unwrap(), size);
            }
            started = true;
            continue;
        }
        let mut done = true;
        for p in &mut pairs {
            let server = p.server.unwrap();
            drain(&mut peers[1], server, &mut p.received, size);
            drain(&mut peers[0], p.client, &mut p.returned, size);
            if !p.echoed && p.received.len() == size {
                assert_eq!(p.received, p.sent);
                assert_eq!(peers[1].tcp_send(server, &p.received).unwrap(), size);
                p.echoed = true;
            }
            done &= p.echoed
                && p.returned.len() == size
                && peers[0].tcp_pending(p.client) == 0
                && peers[1].tcp_pending(server) == 0;
        }
        if done {
            for p in &pairs {
                assert_eq!(p.returned, p.sent);
                assert_eq!(peers[0].tcp_state(p.client), Some(State::Established));
                assert_eq!(peers[1].tcp_state(p.server.unwrap()), Some(State::Established));
            }
            // The harness times complete verified rounds while every socket stays open.
            output.write_all(&[4])?;
            output.write_all(&(count as u16).to_be_bytes())?;
            output.flush()?;
            let mut again = [0];
            input.read_exact(&mut again)?;
            if again == [1] {
                round += 1;
                for p in &mut pairs {
                    p.echoed = false;
                    p.received.clear();
                    p.returned.clear();
                    p.sent[..4].copy_from_slice(&round.to_be_bytes());
                    assert_eq!(peers[0].tcp_send(p.client, &p.sent).unwrap(), size);
                }
                continue;
            }
            for p in &pairs {
                peers[0].tcp_shutdown(p.client).unwrap();
            }
            closing = true;
        }
    }
    panic!("TCP exchange exceeded simulated deadline")
}
