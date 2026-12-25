#!/usr/bin/env bash
# Black-box interoperability tests against this machine's Linux kernel TCP/IP
# stack inside a disposable network and mount namespace. Host interfaces,
# addresses, routes, and firewall rules are never modified.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${RNET_INNER:-}" ]; then
  cargo build --release
  sudo=()
  [ "$(id -u)" = 0 ] || sudo=(sudo)
  exec "${sudo[@]}" env RNET_INNER=1 unshare --net --mount -- "$0" "$@"
fi

bin=target/release/rnet
tmp=$(mktemp -d)
chmod 711 "$tmp"
cp "$bin" "$tmp/rnet"
chmod 755 "$tmp/rnet"
pids=()
cleanup() {
  if [ "${#pids[@]}" -gt 0 ]; then
    kill "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
  ip link del rnet0 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

pass() { printf 'ok    %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; exit 1; }

# The interface is owned by "nobody", and so is the process: the stack itself
# needs no privileges at all.
ip link set lo up
if [ "$(stat -c %a /dev/net/tun 2>/dev/null || echo 0)" != 666 ]; then
  # Provide /dev/net/tun visible only inside this mount namespace.
  mkdir -p /dev/net
  mount -t tmpfs tmpfs /dev/net && mknod /dev/net/tun c 10 200 && chmod 666 /dev/net/tun
fi
ip tuntap add dev rnet0 mode tun user nobody
ip addr add 10.77.0.1/24 dev rnet0
ip link set rnet0 up
as_nobody=(setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs)
start() { "${as_nobody[@]}" "$tmp/rnet" serve "$@" 2>"$tmp/log" & pids+=($!); srv=$!; sleep 0.3; }
stop() { kill "$srv" 2>/dev/null || true; wait "$srv" 2>/dev/null || true; }
me=http://10.77.0.2

start
ping -c 5 -i 0.05 -W 1 -q 10.77.0.2 >/dev/null || fail ping
ping -c 2 -i 0.05 -W 1 -q -s 1472 -M do 10.77.0.2 >/dev/null || fail "full-size ping"
pass "ping, including full-size packets"
curl -sS -m 5 $me/ | grep -q '^rnet' || fail http
pass "HTTP from curl"
[ "$(curl -sS -m 60 $me/bytes/200000000 | tr -d x | wc -c)" = 0 ] || fail download
rate=$(curl -sS -m 60 -o /dev/null -w '%{speed_download}' $me/bytes/500000000)
pass "500 MB download: $(python3 -c "print(round($rate*8/1e9,2))") Gbit/s"

python3 - <<'P' || fail "echo tests"
import hashlib, os, socket, threading, time
A = ("10.77.0.2", 7)
def echo(size, chunk):
    data = os.urandom(size); s = socket.create_connection(A, 5); s.settimeout(30)
    def tx():
        for i in range(0, size, chunk): s.sendall(data[i:i+chunk])
        s.shutdown(socket.SHUT_WR)
    t = threading.Thread(target=tx); t.start()
    h, n = hashlib.sha256(), 0
    while (b := s.recv(65536)): h.update(b); n += len(b)
    t.join(); s.close()
    assert n == size and h.digest() == hashlib.sha256(data).digest(), (n, size)
echo(50_000_000, 1 << 16); print("ok    50 MB echoed both ways at once, hash matches")
echo(20_000, 1); print("ok    20,000 one-byte writes")
ts = [threading.Thread(target=echo, args=(300_000, 5000)) for _ in range(100)]
errs = []; threading.excepthook = lambda a: errs.append(a.exc_value)
[t.start() for t in ts]; [t.join() for t in ts]
assert not errs, errs[:3]; print("ok    100 connections at once")
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
for n in (0, 1, 1472): u.sendto(b"z"*n, A); assert len(u.recv(2000)) == n
print("ok    UDP echo")
try: socket.create_connection(("10.77.0.2", 81), 2); raise SystemExit("81 open?")
except ConnectionRefusedError: print("ok    closed TCP port refused")
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.connect(("10.77.0.2", 99)); c.settimeout(2); c.send(b"x")
try: c.recv(1); raise SystemExit("99 open?")
except ConnectionRefusedError: print("ok    closed UDP port refused")
s = socket.create_connection(A, 5); s.sendall(b"q"*100_000); time.sleep(1)
import struct; s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); s.close()
echo(1000, 100); print("ok    still serving after a client resets mid-stream")
P
stop

start --loss 5
python3 - <<'P' || fail "echo with loss"
import hashlib, os, socket, threading
data = os.urandom(3_000_000); s = socket.create_connection(("10.77.0.2", 7), 60); s.settimeout(120)
t = threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR))); t.start()
got = b"".join(iter(lambda: s.recv(65536), b"")); t.join()
assert hashlib.sha256(got).digest() == hashlib.sha256(data).digest()
print("ok    3 MB echo intact with 5% of packets lost each way")
P
stop

start --stealth --no-ping
ping -c 2 -i 0.05 -W 1 -q 10.77.0.2 >/dev/null && fail "answered ping"
python3 - <<'P' || fail "stealth"
import socket
try: socket.create_connection(("10.77.0.2", 81), 1); raise SystemExit("81 open?")
except socket.timeout: pass
P
curl -sS -m 5 $me/ >/dev/null || fail "stealth http"
pass "stealth: silent on closed ports, still serves open ones"
stop

# The other direction: rnet as client, kernel as server.
mkdir "$tmp/www"; head -c 20000000 /dev/urandom >"$tmp/www/blob"
python3 -m http.server -d "$tmp/www" -b 10.77.0.1 8000 >/dev/null 2>&1 & pids+=($!); sleep 0.7
timeout 120 "${as_nobody[@]}" "$tmp/rnet" get 10.77.0.1:8000/blob 2>/dev/null | cmp - "$tmp/www/blob" || fail "client download"
pass "rnet as client: 20 MB from the kernel's TCP"
timeout 120 "${as_nobody[@]}" "$tmp/rnet" get --loss 3 10.77.0.1:8000/blob 2>/dev/null | cmp - "$tmp/www/blob" || fail "lossy client"
pass "same with 3% loss"
out=$(timeout 120 "${as_nobody[@]}" "$tmp/rnet" get 10.77.0.1:8001/ 2>&1 || true)
[[ $out == *Refused* ]] || fail "refused"
pass "connection to a closed port reports Refused"
echo "all passed"
