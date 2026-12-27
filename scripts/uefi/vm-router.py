"""Isolated two-link QEMU test. No TAP, forwarding service or guest OS."""
from pathlib import Path
from struct import pack, unpack
from socket import socketpair, inet_aton
from secrets import token_bytes
from select import select
import os
import subprocess as sp
import time
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("--connections", type=int, default=1)
parser.add_argument("--plain", action="store_true", help="disable NAT on the disposable copy")
parser.add_argument("--seconds", type=int, default=0, help="minimum payload interval, 1..120 seconds")
parser.add_argument("--reverse", action="store_true")
parser.add_argument("--policy-test", choices=["swap", "invalid", "missing"])
args = parser.parse_args()
if args.policy_test and args.connections != 1:
    parser.error("policy-only tests do not run the TCP workload")
if not 0 <= args.seconds <= 120 or (args.policy_test and (args.seconds or args.plain)):
    parser.error("use 0..120 seconds and run policy tests separately")
nat = not (args.plain or args.policy_test)
connections = args.connections
if not 1 <= connections <= 1000:
    parser.error("connections must be in 1..1000")
if not __debug__:
    raise RuntimeError("Run without -O to enable assertions")
os.chdir(Path(__file__).resolve().parents[2] / "target/uefi")
sp.run(["cargo", "build", "--locked", "--release", "-p", "rnet-core",
        "--example", "router_peers", "--target-dir", ".."], check=True)
root = Path(os.environ.get("RNET_VM_PREFIX", "/usr"))
Path("test").mkdir(exist_ok=True)
serial = Path("test/router-serial.log")
serial.write_bytes(b"")
with open("test/router.img", "wb") as disk:
    sp.run(["gzip", "-dc", "arrnet-router.img.gz"], stdout=disk, check=True)
volume = "test/router.img@@1048576"
if args.policy_test == "missing":
    sp.run([root/"bin/mdel", "-i", volume, "::/RNET.FW"], check=True)
elif args.policy_test:
    rules = "allow A echo *\ndeny A udp 9000\nallow A udp *\n"
    if args.policy_test == "invalid":
        rules += "allow A tcp 70000\n"
    Path("test/RNET.FW").write_text(rules)
    sp.run([root/"bin/mcopy", "-o", "-i", volume, "test/RNET.FW", "::/RNET.FW"], check=True)
elif args.plain:
    rules = sp.check_output([root/"bin/mtype", "-i", volume, "::/RNET.FW"])
    assert rules.count(b"masquerade A") == 1
    Path("test/RNET.FW").write_bytes(rules.replace(b"masquerade A", b""))
    sp.run([root/"bin/mcopy", "-o", "-i", volume, "test/RNET.FW", "::/RNET.FW"], check=True)
sp.run(["cp", root/"share/OVMF/OVMF_VARS_4M.fd", "test/router-vars.fd"], check=True)

peers, guests = zip(socketpair(), socketpair())
for sock in peers:
    sock.settimeout(4)
mac = [bytes.fromhex(m) for m in ("020000000011", "020000000022")]
nic = [bytes.fromhex(m) for m in ("525400123456", "525400123457")]
ip = list(map(inet_aton, ("192.0.2.17", "198.51.100.23")))
gw = list(map(inet_aton, ("192.0.2.1", "198.51.100.1")))
broadcast = b"\xff"*6
arp = pack("!HHHBB", 0x806, 1, 0x800, 6, 4)
checks = []
counts = [0, 0]


def passed(text):
    checks.append("PASS "+text)
    print(checks[-1], flush=True)


def checksum(buf):
    data = buf + bytes(len(buf) % 2)
    total = sum(unpack("!%dH" % (len(data)//2), data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return pack("!H", 65535-total)


def send(i, frame):
    data = frame.ljust(60, b"\0")
    peers[i].sendall(pack("!I", len(data))+data)


def read(i, size):
    b = b""
    while len(b) < size:
        chunk = peers[i].recv(size-len(b))
        if not chunk:
            raise EOFError("link closed")
        b += chunk
    return b


def receive(i):
    length, = unpack("!I", read(i, 4))
    assert 60 <= length <= 1514
    return read(i, length)


def packet(i, proto, payload, ttl=64, src=None, dst=None, flags=0x4000):
    head = pack("!BBHHHBBH", 69, 10, 20+len(payload), 123, flags, ttl, proto, 0)
    head += (src or ip[i]) + (dst or (gw[1] if nat and i else ip[1-i]))
    return head[:10]+checksum(head)+head[12:]+payload


def transport(i, proto, data, offset):
    pseudo = ip[i]+(gw[1] if nat and i else ip[1-i])+pack("!HH", proto, len(data))
    cs = checksum(pseudo+data)
    if proto == 17 and cs == bytes(2):
        cs = b"\xff\xff"
    return data[:offset]+cs+data[offset+2:]


def udp(i, port, length):
    body = pack("!HHHH", 42000, port, length+8, 0)+token_bytes(length)
    return transport(i, 17, body, 6)


def inject(i, pkt):
    send(i, nic[i]+mac[i]+b"\x08\x00"+pkt)


def transit(i, pkt, cold=False):
    j = 1-i
    inject(i, pkt)
    if cold:
        request = broadcast+nic[j]+arp+b"\0\1"+nic[j]+gw[j]+bytes(6)+ip[j]
        assert receive(j) == request.ljust(60, b"\0")
        send(j, nic[j]+mac[j]+arp+b"\0\2"+mac[j]+ip[j]+nic[j]+gw[j])
    return check_transit(i, pkt)


# Independent wire oracle. Learn only the public port from the guest.
# Recompute all checksums and insist on stable 1:1 translations.
bindings = {}
reverse = {}


def check_transit(i, pkt):
    j = 1-i
    frame = receive(j)
    head = bytearray(pkt[:20])
    head[8] -= 1
    head[10:12] = bytes(2)
    data = bytearray(pkt[20:])
    proto = pkt[9]
    if nat:
        field = 4 if proto == 1 else 2*i
        key = (proto, bytes(data[field:field+2]))
        if i == 0:
            public = frame[34+field:36+field]
            assert 49152 <= int.from_bytes(public, "big") < 49152+2048
            assert bindings.setdefault(key, public) == public
            assert reverse.setdefault((proto, public), key[1]) == key[1]
            head[12:16] = gw[1]
            data[field:field+2] = public
        else:
            head[16:20] = ip[0]
            data[field:field+2] = reverse[key]
    pos = {1: 2, 6: 16, 17: 6}[proto]
    data[pos:pos+2] = bytes(2)
    pseudo = b"" if proto == 1 else head[12:20]+pack("!HH", proto, len(data))
    cs = checksum(pseudo+data)
    data[pos:pos+2] = b"\xff\xff" if proto == 17 and cs == bytes(2) else cs
    head[10:12] = checksum(head)
    want = mac[j]+nic[j]+b"\x08\x00"+head+data
    assert frame == want.ljust(60, b"\0"), (i, frame[:54].hex(), want[:54].hex())
    counts[i] += 1
    return frame[14:14+len(pkt)]


def tcp_transfer():
    # Pump a bounded batch at a time. Every frame must leave the opposite NIC.
    size = 65536 if connections == 1 else 1024
    if args.seconds:
        size = 8192
    mode = "nat" if nat else "plain"
    with sp.Popen(["../release/examples/router_peers", str(connections), str(size), mode],
                  stdin=sp.PIPE, stdout=sp.PIPE) as proc:
        try:
            started = time.monotonic()
            proc.stdin.write(token_bytes(size*connections))
            proc.stdin.flush()
            established = False
            frames = sum(counts)
            rounds = 0
            for _ in range(2000000):
                i, n = unpack("!BH", proc.stdout.read(3))
                if i == 3:
                    assert not established and n == connections
                    if nat:
                        assert sum(k[0] == 6 for k in bindings) == n
                        passed(f"{n} distinct mapped TCP ports on 198.51.100.1")
                    established = True
                    passed(f"{n} simultaneous TCP connections established at both endpoints before data")
                    begin = last = time.monotonic()
                    marker = 0
                    continue
                if i == 4:
                    assert established and n == connections
                    rounds += 1
                    end = time.monotonic()
                    elapsed = end-begin
                    again = elapsed < args.seconds
                    if args.seconds and (end-last >= 10 or not again):
                        mbps = (rounds-marker)*size*connections*16/1e6/(end-last)
                        print(f"{mode} t={elapsed:.3f}s rounds={rounds} interval aggregate {mbps:.3f} Mbit/s", flush=True)
                        marker, last = rounds, end
                    proc.stdin.write(bytes([again]))
                    proc.stdin.flush()
                    continue
                if i == 2:
                    assert established and rounds and not again and proc.wait(timeout=3) == 0
                    seconds = time.monotonic()-started
                    total = size*connections*rounds
                    if args.seconds:
                        passed(f"{mode} {rounds} verified rounds in {elapsed:.3f} s, "
                               f"{total*8/1e6/elapsed:.3f} Mbit/s each way, "
                               f"{total*16/1e6/elapsed:.3f} Mbit/s aggregate payload")
                    passed(f"{total} TCP bytes verified each way, {n} retransmits, "
                           f"{sum(counts)-frames} frames including teardown in {seconds:.3f} s")
                    return
                assert i in (0, 1) and 1 <= n <= 16
                batch = []
                for _ in range(n):
                    length, = unpack("!H", proc.stdout.read(2))
                    assert 40 <= length <= 1500
                    pkt = proc.stdout.read(length)
                    assert len(pkt) == length and pkt[9] == 6
                    batch.append(pkt)
                    inject(i, pkt)
                for pkt in batch:
                    proc.stdin.write(check_transit(i, pkt))
                proc.stdin.flush()
            raise RuntimeError("Too many TCP batches")
        finally:
            if proc.poll() is None:
                proc.terminate()


def unsolicited(i, port, flags):
    seg = pack("!HHIIBBHHH", 42011, port, 123, 0, 80, flags, 8192, 0, 0)
    inject(i, packet(i, 6, transport(i, 6, seg, 16)))


def exchange():
    # A discovers its gateway. B is silent until the router itself asks.
    send(0, broadcast+mac[0]+arp+b"\0\1"+mac[0]+ip[0]+bytes(6)+gw[0])
    answer = mac[0]+nic[0]+arp+b"\0\2"+nic[0]+gw[0]+mac[0]+ip[0]
    assert receive(0) == answer.ljust(60, b"\0")
    body = pack("!HH", 123, 1)+token_bytes(32)
    for i, kind in enumerate((8, 0)):
        if nat and i:
            body = bindings[1, body[:2]]+body[2:]
        hdr = bytes([kind, 0])
        transit(i, packet(i, 1, hdr+checksum(hdr+bytes(2)+body)+body), cold=i == 0)
    passed("Cold ARP resolution on B, first datagram released, ICMP echo both ways")

    if args.policy_test == "swap":
        inject(0, packet(0, 17, udp(0, 9000, 8)))
        transit(0, packet(0, 17, udp(0, 9001, 8)))
        assert not select(peers, [], [], 0.1)[0]
        passed("Replaced only RNET.FW, denied UDP/9000 before wildcard and allowed UDP/9001")
        return
    tcp_transfer()
    unsolicited(1, 8080, 2)
    unsolicited(0, 8081, 2)
    unsolicited(0, 8080, 16)
    inject(1, packet(1, 17, udp(1, 42000, 8)))
    assert not select(peers, [], [], 0.1)[0]
    passed("Blocked reverse and unlisted TCP opens, untracked ACK and unmatched UDP")
    request = packet(0, 17, udp(0, 9000, 8))
    transit(0, request)
    public = int.from_bytes(bindings[17, pack("!H", 42000)], "big") if nat else 42000
    reply = pack("!HHHH", 9000, public, 16, 0)+request[28:]
    transit(1, packet(1, 17, transport(1, 17, reply, 6)))
    passed("Matching UDP reply allowed without a reverse allow rule")

    def datagram(i, size):
        if nat and i:
            return transport(1, 17, pack("!HHHH", 9000, public, size+8, 0)+token_bytes(size), 6)
        return udp(i, 9000+i, size)

    for n in range(64):
        for i in range(2):
            size = (0, 1, 91, 257, 1000, 1472)[n % 6]
            transit(i, packet(i, 17, datagram(i, size), ttl=2+n))
    passed("128 UDP packets, both directions, up to 1500-byte IP MTU, TTL -1 and exact frame comparison")

    for i in range(2):
        pkt = packet(i, 17, datagram(i, 15), ttl=1)
        inject(i, pkt)
        f = receive(i)
        assert f[:14] == mac[i]+nic[i]+b"\x08\x00"
        assert f[26:34] == gw[i]+ip[i] and f[23] == 1 and checksum(f[14:34]) == bytes(2)
        assert f[34:36] == b"\x0b\0" and checksum(f[34:]) == bytes(2) and f[42:] == pkt[:28]
    passed("TTL 1 returned ICMP Time Exceeded with original quote to each sender")

    good = packet(0, 17, udp(0, 9000, 8))
    denied = [
        packet(0, 17, udp(0, 9001, 8)),
        packet(0, 17, udp(0, 9000, 8), dst=inet_aton("203.0.113.9")),
        packet(0, 17, udp(0, 9000, 8), src=ip[1]),
        packet(0, 17, udp(0, 9000, 8), dst=inet_aton("198.51.100.255")),
        packet(0, 17, udp(0, 9000, 8), flags=0x2000),
        good[:10]+bytes([good[10]^1])+good[11:],
    ]
    for pkt in denied:
        inject(0, pkt)
    # Valid traffic after the drops guards against a stuck poll loop.
    transit(0, good)
    assert not select(peers, [], [], 0.15)[0]
    passed("Dropped A to B UDP/9001, no route, off-link source, broadcast, fragment and bad checksum")
    passed(f"Verified delivered frames A to B {counts[0]}, B to A {counts[1]}")


qemu = [root/"bin/qemu-system-x86_64", "-L", root/"share/qemu", "-machine", "q35,accel=tcg",
        "-cpu", "max,vendor=AuthenticAMD", "-m", "256", "-nodefaults", "-no-reboot",
        "-display", "none", "-monitor", "none", "-serial", "file:"+str(serial),
        "-drive", f"if=pflash,format=raw,readonly=on,file={root}/share/OVMF/OVMF_CODE_4M.fd",
        "-drive", "if=pflash,format=raw,file=test/router-vars.fd", "-device", "qemu-xhci,id=xhci",
        "-drive", "file=test/router.img,format=raw,if=none,id=stick",
        "-device", "usb-storage,bus=xhci.0,drive=stick,bootindex=1"]
order = (1, 0) if args.reverse else (0, 1)
for i in order:
    qemu += ["-netdev", f"socket,id=wire{i},fd={guests[i].fileno()}",
             "-device", f"virtio-net-pci,netdev=wire{i},mac={nic[i].hex(':')},romfile="]
with sp.Popen(qemu, pass_fds=tuple(s.fileno() for s in guests)) as proc:
    for s in guests:
        s.close()
    try:
        for _ in range(1000):
            out = serial.read_bytes()
            if args.policy_test in ("invalid", "missing") and b"[FW] stopped" in out:
                assert proc.wait(timeout=10) == 0
                log = sp.check_output([root/"bin/mtype", "-i", volume, "::/RNET0001.TXT"])
                assert b"[FW] stopped" in log and b"[ROUTE] READY" not in log
                if args.policy_test == "invalid":
                    assert b"invalid RNET.FW line 4" in log
                passed(f"{args.policy_test} policy stopped before forwarding")
                raise SystemExit(0)
            if b"[ROUTE] READY" in out:
                break
            if proc.poll() is not None or b"[NET] FAIL" in out:
                raise RuntimeError("boot failed")
            time.sleep(.02)
        else:
            raise TimeoutError("no router")
        exchange()
        assert proc.wait(timeout=15) == 0
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=4)
        print(serial.read_text(errors="replace")[-720:])
log = sp.check_output([root/"bin/mtype", "-i", "test/router.img@@1048576", "::/RNET0001.TXT"]).decode().replace("\r", "")
assert "[06] COMPLETE" in log and "PASS pattern 4/4" in log
if args.policy_test == "swap":
    assert "[FW] denied=1 invalid=0" in log
    assert "[ROUTE] accepted A->B=2 B->A=1 expired=0 dropped=1" in log
    raise SystemExit(0)
assert f"[ROUTE] accepted A->B={counts[0]} B->A={counts[1]} expired=2 dropped=10" in log
assert f"[FW] tcp peak={connections} live=0 closed={connections} " in log and "full=0" in log
if nat:
    assert "[FW] denied=2 invalid=1 " in log
    assert f"[NAT] translated={counts[0]} restored={counts[1]} unmatched=2" in log
else:
    assert "[FW] denied=4 invalid=1 " in log and "[NAT]" not in log
assert "ARP queue flushes A=0 B=1" in log
passed(f"Guest counters and USB log, PCI order {order}")
Path("test/router-boot.txt").write_text(log)
Path("test/router-peer.txt").write_text("\n".join(checks)+"\n")
