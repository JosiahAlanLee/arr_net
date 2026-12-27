"""Isolated two-link QEMU test. No TAP, forwarding service or guest OS."""
from pathlib import Path
from struct import pack, unpack
from socket import socketpair, inet_aton
from secrets import token_bytes
from select import select
import os
import subprocess as sp
import time
import sys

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
    head += (src or ip[i]) + (dst or ip[1-i])
    return head[:10]+checksum(head)+head[12:]+payload


def transport(i, proto, data, offset):
    pseudo = ip[i]+ip[1-i]+pack("!HH", proto, len(data))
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
    frame = receive(j)
    head = pkt[:8]+bytes([pkt[8]-1, pkt[9]])+bytes(2)+pkt[12:20]
    want = mac[j]+nic[j]+b"\x08\x00"+head[:10]+checksum(head)+head[12:]+pkt[20:]
    assert frame == want.ljust(60, b"\0"), (i, frame[:34].hex(), want[:34].hex())
    counts[i] += 1
    return frame[14:14+len(pkt)]


def tcp_transfer():
    # Only give the receiving stack what arrived at the opposite NIC.
    with sp.Popen(["../release/examples/router_peers"], stdin=sp.PIPE, stdout=sp.PIPE) as proc:
        try:
            proc.stdin.write(token_bytes(65536))
            proc.stdin.flush()
            for _ in range(1024):
                assert select([proc.stdout], [], [], 4)[0], "TCP peer stalled"
                i, length = unpack("!BH", proc.stdout.read(3))
                if i == 2:
                    assert length == 0 and proc.wait(timeout=3) == 0
                    return
                assert i in (0, 1) and 40 <= length <= 1500
                pkt = proc.stdout.read(length)
                assert len(pkt) == length and pkt[9] == 6
                proc.stdin.write(transit(i, pkt))
                proc.stdin.flush()
            raise RuntimeError("Too many TCP packets")
        finally:
            if proc.poll() is None:
                proc.terminate()


def exchange():
    # A discovers its gateway. B is silent until the router itself asks.
    send(0, broadcast+mac[0]+arp+b"\0\1"+mac[0]+ip[0]+bytes(6)+gw[0])
    answer = mac[0]+nic[0]+arp+b"\0\2"+nic[0]+gw[0]+mac[0]+ip[0]
    assert receive(0) == answer.ljust(60, b"\0")
    body = pack("!HH", 123, 1)+token_bytes(32)
    for i, kind in enumerate((8, 0)):
        hdr = bytes([kind, 0])
        transit(i, packet(i, 1, hdr+checksum(hdr+bytes(2)+body)+body), cold=i == 0)
    passed("Cold ARP resolution on B, first datagram released, ICMP echo both ways")

    tcp_transfer()
    passed("Two rnet-core TCP stacks, 65536 random bytes each way, both copies verified and acknowledged")

    for n in range(64):
        for i in range(2):
            size = (0, 1, 91, 257, 1000, 1472)[n % 6]
            transit(i, packet(i, 17, udp(i, 9000 if not i else 9001, size), ttl=2+n))
    passed("128 UDP packets, both directions, up to 1500-byte IP MTU, TTL -1 and exact frame comparison")

    for i in range(2):
        pkt = packet(i, 17, udp(i, 9000, 15), ttl=1)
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
order = (1, 0) if "--reverse" in sys.argv else (0, 1)
for i in order:
    qemu += ["-netdev", f"socket,id=wire{i},fd={guests[i].fileno()}",
             "-device", f"virtio-net-pci,netdev=wire{i},mac={nic[i].hex(':')},romfile="]
with sp.Popen(qemu, pass_fds=tuple(s.fileno() for s in guests)) as proc:
    for s in guests:
        s.close()
    try:
        for _ in range(1000):
            out = serial.read_bytes()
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
assert f"[ROUTE] accepted A->B={counts[0]} B->A={counts[1]} expired=2 dropped=6" in log
assert "ARP queue flushes A=0 B=1" in log
passed(f"Guest counters and USB log, PCI order {order}")
Path("test/router-boot.txt").write_text(log)
Path("test/router-peer.txt").write_text("\n".join(checks)+"\n")
