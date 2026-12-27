"""External peer over a private socketpair. No TAP, host ports or uplink."""
from pathlib import Path
from struct import pack, unpack
import os
import socket
import subprocess as sp
import time
import secrets

if not __debug__:
    raise RuntimeError("Run without -O so packet assertions execute")
os.chdir(Path(__file__).resolve().parents[2]/"target/uefi")
root = Path(os.environ.get("RNET_VM_PREFIX","/usr"))
Path("test").mkdir(exist_ok=True)
serial = Path("test/stack-serial.log")
serial.write_bytes(b"")
with open("test/stack.img","wb") as image:
    sp.run(["gzip","-dc","arrnet-stack.img.gz"],stdout=image,check=True)
sp.run(["cp",root/"share/OVMF/OVMF_VARS_4M.fd","test/stack-vars.fd"],check=True)
host, guest = socket.socketpair()
host.settimeout(4)
mac, vm = bytes.fromhex("020000000001"), bytes.fromhex("525400123456")
src, dst = socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2")
checks = []

def passed(msg):
    print("PASS",msg,flush=True)
    checks.append("PASS "+msg)

def checksum(data):
    data += bytes(len(data)%2)
    total = sum(unpack("!%dH"%(len(data)//2),data))
    while total > 65535:
        total = (total & 65535)+(total >> 16)
    return pack("!H",65535-total)

def send(frame):
    frame = frame.ljust(60,b"\0")
    host.sendall(pack("!I",len(frame))+frame)

def read(n):
    data = b""
    while len(data)<n:
        chunk = host.recv(n-len(data))
        if not chunk:
            raise EOFError("VM disconnected")
        data += chunk
    return data

def recv(etype):
    for _ in range(64):
        n, = unpack("!I",read(4))
        assert 14 <= n <= 65536
        frame = read(n)
        if frame[:14] == mac+vm+pack("!H",etype):
            return frame[14:]
    raise RuntimeError("no matching frame")

def send_ip(proto,seg):
    hdr = pack("!BBHHHBBH",69,0,20+len(seg),12,0,64,proto,0)+src+dst
    send(vm+mac+b"\x08\x00"+hdr[:10]+checksum(hdr)+hdr[12:]+seg)

def recv_ip(proto):
    pkt = recv(0x800)
    h = 4*(pkt[0]&15)
    n, = unpack("!H",pkt[2:4])
    assert pkt[0]>>4==4 and 20<=h<=n<=len(pkt) and pkt[9]==proto
    assert pkt[12:20]==dst+src and checksum(pkt[:h])==bytes(2)
    seg = pkt[h:n]
    pseudo = b"" if proto==1 else dst+src+pack("!HH",proto,len(seg))
    assert checksum(pseudo+seg)==bytes(2)
    if proto != 1:
        assert seg[:4]==pack("!HH",7,42000)
    return seg

def segment(proto,data,pos):
    pre = src+dst+pack("!HH",proto,len(data))
    return data[:pos]+checksum(pre+data)+data[pos+2:]

def tcp(seq,ack,flags,body=b""):
    data = pack("!HHIIBBHHH",42000,7,seq,ack,80,flags,8192,0,0)+body
    send_ip(6,segment(6,data,16))

def exchange():
    prefix = pack("!HHBB",1,0x800,6,4)
    send(b"\xff"*6+mac+b"\x08\x06"+prefix+b"\0\1"+mac+src+bytes(6)+dst)
    assert recv(0x806)[:28]==prefix+b"\0\2"+vm+dst+mac+src
    passed("ARP 192.0.2.2 -> 52:54:00:12:34:56")
    token = secrets.token_bytes(32)
    ping = pack("!HH",73,1)+token
    send_ip(1,b"\x08\0"+checksum(b"\x08\0\0\0"+ping)+ping)
    reply = recv_ip(1)
    assert reply[:2]==bytes(2) and reply[4:]==ping
    passed("ICMP echo with fresh 32-byte challenge")
    token = secrets.token_bytes(257)
    send_ip(17,segment(17,pack("!HHHH",42000,7,len(token)+8,0)+token,6))
    udp = recv_ip(17)
    assert udp[4:6]==pack("!H",len(token)+8) and udp[8:]==token
    passed("UDP echo with fresh 257-byte challenge")
    seq = 101
    tcp(seq-1,0,2)
    syn = recv_ip(6)
    peer, ack = unpack("!II",syn[4:12])
    assert syn[13]&0x17==0x12 and ack==seq
    peer = (peer+1)&0xffffffff
    tcp(seq,peer,16)
    passed("TCP SYN / SYN-ACK / ACK")
    token = secrets.token_bytes(431)
    tcp(seq,peer,24,token)
    for _ in range(3):
        resp = recv_ip(6)
        assert resp[13]&0x17==16 and unpack("!II",resp[4:12])==(peer,seq+len(token))
        payload = resp[(resp[12]>>4)*4:]
        if payload:
            break
    assert payload==token
    tcp(seq+len(token),(peer+len(token))&0xffffffff,16)
    passed("TCP echo with fresh 431-byte challenge and final ACK")
    passed("IPv4, ICMP, UDP and TCP reply checksums")

qemu = [root/"bin/qemu-system-x86_64","-L",root/"share/qemu","-machine","q35,accel=tcg",
        "-cpu","max,vendor=AuthenticAMD","-m","256","-nodefaults","-no-reboot",
        "-display","none","-monitor","none","-serial","file:"+str(serial),
        "-drive",f"if=pflash,format=raw,readonly=on,file={root}/share/OVMF/OVMF_CODE_4M.fd",
        "-drive","if=pflash,format=raw,file=test/stack-vars.fd","-device","qemu-xhci,id=xhci",
        "-drive","file=test/stack.img,format=raw,if=none,id=stick",
        "-device","usb-storage,bus=xhci.0,drive=stick,bootindex=1",
        "-netdev",f"socket,id=wire,fd={guest.fileno()}",
        "-device","virtio-net-pci,netdev=wire,mac=52:54:00:12:34:56,romfile="]
with sp.Popen(qemu,pass_fds=(guest.fileno(),)) as proc:
    guest.close()
    try:
        for _ in range(1000):
            out = serial.read_bytes()
            if b"[NET] READY" in out:
                break
            if proc.poll() is not None or b"[NET] FAIL" in out:
                raise RuntimeError("boot error")
            time.sleep(.02)
        else:
            raise TimeoutError("not ready")
        exchange()
        assert proc.wait(timeout=15)==0
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=4)
        print(serial.read_text(errors="replace")[-900:])
log = sp.check_output([root/"bin/mtype","-i","test/stack.img@@1048576","::/RNET0001.TXT"]).decode().replace("\r","")
assert "[NET] PASS" in log and "[06] COMPLETE" in log and "PASS pattern 4/4" in log
passed("boot log persisted on virtual USB after shutdown")
Path("test/stack-boot.txt").write_text(log)
Path("test/peer.txt").write_text("\n".join(checks)+"\n")
