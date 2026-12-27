//! Companion for scripts/uefi/vm-router.py. The only path between stacks
//! is stdout -> external Ethernet test -> stdin. One frame in flight at a time.
use rnet_core::{Config, Instant, Stack, State};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};

const SIZE: usize = 65536;
fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut source = vec![0; SIZE];
    input.read_exact(&mut source)?;
    let a = Ipv4Addr::new(192, 0, 2, 17);
    let b = Ipv4Addr::new(198, 51, 100, 23);
    let mut peers = [Stack::new(Config::new(a), [1; 16]), Stack::new(Config::new(b), [2; 16])];
    assert!(peers[1].tcp_listen(8080));
    let client = peers[0].tcp_connect(Instant(0), SocketAddrV4::new(b, 8080)).unwrap();
    let mut server = None;
    let mut started = false;
    let mut echoed = false;
    let mut received = [Vec::new(), Vec::new()];
    for step in 0..5000 {
        let now = Instant(step * 1000);
        for i in 0..2 {
            let mut pending = Vec::new();
            peers[i].poll(now, |pkt| pending.push(pkt.to_vec()));
            for pkt in pending {
                output.write_all(&[i as u8])?;
                output.write_all(&u16::try_from(pkt.len()).unwrap().to_be_bytes())?;
                output.write_all(&pkt)?;
                output.flush()?;
                let mut routed = vec![0; pkt.len()];
                input.read_exact(&mut routed)?;
                peers[1 - i].receive(now, &routed);
            }
        }
        if !started && peers[0].tcp_state(client) == Some(State::Established) {
            assert_eq!(peers[0].tcp_send(client, &source).unwrap(), SIZE);
            started = true;
        }
        if server.is_none() {
            server = peers[1].tcp_accept(8080).map(|(id, _)| id);
        }
        let Some(id) = server else { continue };
        for (i, conn) in [client, id].into_iter().enumerate() {
            let mut buf = [0; 4096];
            while peers[i].tcp_can_recv(conn) {
                let n = peers[i].tcp_recv(conn, &mut buf).unwrap();
                assert!(n > 0);
                received[i].extend_from_slice(&buf[..n]);
                assert!(received[i].len() <= SIZE);
            }
        }
        if !echoed && received[1].len() == SIZE {
            assert_eq!(received[1], source);
            assert_eq!(peers[1].tcp_send(id, &received[1]).unwrap(), SIZE);
            echoed = true;
        }
        if echoed && received[0].len() == SIZE && peers[1].tcp_pending(id) == 0 && peers[0].tcp_pending(client) == 0 {
            assert_eq!(received[0], source);
            assert_eq!(peers[0].tcp_state(client), Some(State::Established));
            assert_eq!(peers[1].tcp_state(id), Some(State::Established));
            output.write_all(&[2, 0, 0])?;
            return output.flush();
        }
    }
    panic!("TCP echo did not finish within the simulated endpoint deadline")
}
