//! Checked zero-panic wire cursors and strongly-typed L2/L3 network identifiers.

use core::fmt;

/// Errors returned while decoding, validating, or encoding L2 Ethernet II and ARP frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before the required field or header completed.
    Truncated,
    /// Destination output buffer was too small to encode the frame.
    BufferTooSmall,
    /// Frame was shorter than the 60-byte IEEE 802.3 minimum wire size (excluding 4-byte FCS).
    RuntFrame { len: usize },
    /// Ethernet 16-bit type/length field was `<= 1500` (IEEE 802.3 LLC length frame, not Ethernet II).
    NonEthernet2Length(u16),
    /// Ethernet 16-bit type/length field fell in the undefined `1501..=1535` range.
    InvalidEtherType(u16),
    /// IEEE 802.1Q / 802.1ad VLAN tag present when VLAN stripping is not enabled.
    VlanTaggedUnsupported(u16),
    /// Valid Ethernet II EtherType not handled by this stack (e.g., `0x86DD` IPv6).
    UnsupportedEtherType(u16),
    /// Source MAC address was all-zero, multicast, or broadcast.
    InvalidSourceMac(MacAddr),
    /// Frame destination MAC was not addressed to this interface or broadcast.
    DestinationMismatch(MacAddr),
    /// Payload length exceeded the configured L2 MTU.
    PayloadExceedsMtu { len: usize, mtu: usize },
    /// IPv4 payload inside an `0x0800` frame was shorter than the 20-byte fixed header.
    Ipv4TruncatedHeader,
    /// IPv4 header version nibble was not `4`.
    Ipv4VersionMismatch(u8),
    /// IPv4 Internet Header Length (IHL) was `< 5` (20 bytes).
    Ipv4InvalidIhl(u8),
    /// IPv4 `Total Length` was smaller than `IHL * 4` or exceeded the received L2 payload bytes.
    Ipv4TotalLengthInvalid { total_len: u16, available: usize },
    /// ARP `HTYPE` was not `1` (Ethernet).
    ArpInvalidHardwareType(u16),
    /// ARP `PTYPE` was not `0x0800` (IPv4).
    ArpInvalidProtocolType(u16),
    /// ARP `HLEN` / `PLEN` were not `(6, 4)`.
    ArpInvalidAddrLengths { hlen: u8, plen: u8 },
    /// ARP `OPER` was neither `1` (Request) nor `2` (Reply).
    ArpInvalidOperation(u16),
    /// ARP Sender Hardware Address (`sha`) was zero, multicast, or broadcast.
    ArpInvalidSenderMac(MacAddr),
    /// ARP Sender Protocol Address (`spa`) was loopback, multicast, broadcast, or illegal `0.0.0.0` on a Reply.
    ArpInvalidSenderIp(Ipv4Addr),
    /// ARP Target Protocol Address (`tpa`) was unspecified (`0.0.0.0`), loopback, multicast, or broadcast.
    ArpInvalidTargetIp(Ipv4Addr),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated => f.write_str("truncated wire frame"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::RuntFrame { len } => write!(f, "runt Ethernet frame ({} bytes < 60)", len),
            Self::NonEthernet2Length(v) => write!(f, "IEEE 802.3 length field {} (not Ethernet II)", v),
            Self::InvalidEtherType(v) => write!(f, "undefined EtherType 0x{:04x}", v),
            Self::VlanTaggedUnsupported(v) => write!(f, "unsupported VLAN tag EtherType 0x{:04x}", v),
            Self::UnsupportedEtherType(v) => write!(f, "unsupported EtherType 0x{:04x}", v),
            Self::InvalidSourceMac(mac) => write!(f, "invalid non-unicast source MAC {}", mac),
            Self::DestinationMismatch(mac) => write!(f, "destination MAC {} not for local interface", mac),
            Self::PayloadExceedsMtu { len, mtu } => {
                write!(f, "payload length {} exceeds MTU {}", len, mtu)
            }
            Self::Ipv4TruncatedHeader => f.write_str("IPv4 header shorter than 20 bytes"),
            Self::Ipv4VersionMismatch(v) => write!(f, "IPv4 version nibble {} != 4", v),
            Self::Ipv4InvalidIhl(ihl) => write!(f, "IPv4 IHL {} < 5", ihl),
            Self::Ipv4TotalLengthInvalid { total_len, available } => {
                write!(f, "invalid IPv4 total_len {} (available L2 payload {})", total_len, available)
            }
            Self::ArpInvalidHardwareType(h) => write!(f, "ARP HTYPE {} != 1 (Ethernet)", h),
            Self::ArpInvalidProtocolType(p) => write!(f, "ARP PTYPE 0x{:04x} != 0x0800 (IPv4)", p),
            Self::ArpInvalidAddrLengths { hlen, plen } => {
                write!(f, "ARP HLEN/PLEN ({}, {}) != (6, 4)", hlen, plen)
            }
            Self::ArpInvalidOperation(op) => write!(f, "ARP OPER {} not in {{1, 2}}", op),
            Self::ArpInvalidSenderMac(mac) => write!(f, "ARP invalid sender MAC {}", mac),
            Self::ArpInvalidSenderIp(ip) => write!(f, "ARP invalid sender IPv4 {}", ip),
            Self::ArpInvalidTargetIp(ip) => write!(f, "ARP invalid target IPv4 {}", ip),
        }
    }
}

/// 48-bit IEEE 802.3 / Ethernet MAC address.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// All-zero unspecified MAC address (`00:00:00:00:00:00`).
    pub const ZERO: Self = Self([0, 0, 0, 0, 0, 0]);
    /// Layer-2 broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

    /// Constructs a `MacAddr` from six raw octets in wire order.
    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8) -> Self {
        Self([a, b, c, d, e, f])
    }

    /// Returns the underlying six octets.
    #[inline]
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// Returns `true` if all six octets are `0x00`.
    #[inline]
    pub const fn is_zero(&self) -> bool {
        let [a, b, c, d, e, f] = self.0;
        (a | b | c | d | e | f) == 0
    }

    /// Returns `true` if all six octets are `0xff`.
    #[inline]
    pub const fn is_broadcast(&self) -> bool {
        let [a, b, c, d, e, f] = self.0;
        (a & b & c & d & e & f) == 0xff
    }

    /// Returns `true` if the IEEE 802.3 Individual/Group bit (`bit 0` of byte 0) is `1`.
    /// Note that `BROADCAST` also has the group bit set.
    #[inline]
    pub const fn is_multicast(&self) -> bool {
        let [a, ..] = self.0;
        (a & 0x01) != 0
    }

    /// Returns `true` if the MAC address is a non-zero individual (unicast) address.
    #[inline]
    pub const fn is_unicast(&self) -> bool {
        !self.is_zero() && !self.is_multicast()
    }

    /// Returns `true` if the IEEE 802.3 U/L bit (`bit 1` of byte 0) marks a locally administered MAC.
    #[inline]
    pub const fn is_locally_administered(&self) -> bool {
        let [a, ..] = self.0;
        (a & 0x02) != 0
    }

    /// Returns `true` if this MAC belongs to the IPv4 multicast MAC prefix `01:00:5e:00:00:00/25` (RFC 1112).
    #[inline]
    pub const fn is_ipv4_multicast(&self) -> bool {
        let [a, b, c, d, _, _] = self.0;
        a == 0x01 && b == 0x00 && c == 0x5e && (d & 0x80) == 0
    }
}

impl From<[u8; 6]> for MacAddr {
    #[inline]
    fn from(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }
}

impl From<MacAddr> for [u8; 6] {
    #[inline]
    fn from(mac: MacAddr) -> Self {
        mac.0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", a, b, c, d, e, g)
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({})", self)
    }
}

/// 32-bit IPv4 address in network byte order.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Addr(pub [u8; 4]);

impl Ipv4Addr {
    /// Unspecified address `0.0.0.0`.
    pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);
    /// Limited broadcast address `255.255.255.255`.
    pub const BROADCAST: Self = Self([255, 255, 255, 255]);

    /// Constructs an `Ipv4Addr` from four decimal octets.
    #[inline]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    /// Constructs an `Ipv4Addr` from a host-endian `u32` representation of a big-endian IPv4 value.
    #[inline]
    pub const fn from_u32_be(val: u32) -> Self {
        Self(val.to_be_bytes())
    }

    /// Converts the address to a `u32` in big-endian value order.
    #[inline]
    pub const fn to_u32_be(&self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    /// Returns the four octets in network byte order.
    #[inline]
    pub const fn octets(&self) -> [u8; 4] {
        self.0
    }

    /// Returns `true` if the address is `0.0.0.0`.
    #[inline]
    pub const fn is_unspecified(&self) -> bool {
        self.to_u32_be() == 0
    }

    /// Returns `true` if the address lies in `0.0.0.0/8` ("this host on this network", RFC 1122 §3.2.1.3).
    #[inline]
    pub const fn is_this_network(&self) -> bool {
        let [a, ..] = self.0;
        a == 0
    }

    /// Returns `true` if the address lies in `127.0.0.0/8`.
    #[inline]
    pub const fn is_loopback(&self) -> bool {
        let [a, ..] = self.0;
        a == 127
    }

    /// Returns `true` if the address lies in `224.0.0.0/4`.
    #[inline]
    pub const fn is_multicast(&self) -> bool {
        let [a, ..] = self.0;
        (a & 0xf0) == 0xe0
    }

    /// Returns `true` if the address is `255.255.255.255`.
    #[inline]
    pub const fn is_limited_broadcast(&self) -> bool {
        self.to_u32_be() == 0xffff_ffff
    }

    /// Returns `true` if the address lies in `169.254.0.0/16` (RFC 3927 link-local).
    #[inline]
    pub const fn is_link_local(&self) -> bool {
        let [a, b, ..] = self.0;
        a == 169 && b == 254
    }

    /// Returns `true` if `self` is the directed broadcast address of `(local_ip, netmask)`
    /// for subnets with at least 2 host bits (prefix length `<= 30`, i.e., `host_mask >= 3`).
    #[inline]
    pub const fn is_directed_broadcast(&self, local_ip: Self, netmask: Self) -> bool {
        let mask = netmask.to_u32_be();
        let host_mask = !mask;
        if host_mask < 3 {
            return false;
        }
        let ip = self.to_u32_be();
        let net = local_ip.to_u32_be() & mask;
        (ip & mask) == net && (ip & host_mask) == host_mask
    }

    /// Returns `true` if `self` is a valid unicast host address suitable for ARP resolution
    /// (not `0.0.0.0/8`, loopback, multicast, or limited broadcast).
    #[inline]
    pub const fn is_unicast_host(&self) -> bool {
        !self.is_this_network() && !self.is_loopback() && !self.is_multicast() && !self.is_limited_broadcast()
    }
}

impl From<[u8; 4]> for Ipv4Addr {
    #[inline]
    fn from(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }
}

impl From<Ipv4Addr> for [u8; 4] {
    #[inline]
    fn from(ip: Ipv4Addr) -> Self {
        ip.0
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{}.{}.{}.{}", a, b, c, d)
    }
}

impl fmt::Debug for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ipv4Addr({})", self)
    }
}

/// 16-bit Ethernet II protocol identifier.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EtherType(pub u16);

impl EtherType {
    /// Internet Protocol version 4 (`0x0800`).
    pub const IPV4: Self = Self(0x0800);
    /// Address Resolution Protocol (`0x0806`).
    pub const ARP: Self = Self(0x0806);
    /// IEEE 802.1Q Customer VLAN Tag (`0x8100`).
    pub const VLAN_8021Q: Self = Self(0x8100);
    /// Internet Protocol version 6 (`0x86DD`).
    pub const IPV6: Self = Self(0x86DD);
    /// IEEE 802.1ad Provider Bridge / QinQ VLAN Tag (`0x88A8`).
    pub const VLAN_8021AD: Self = Self(0x88A8);

    /// Minimum legal Ethernet II EtherType value (`0x0600` = 1536, IEEE 802.3 §3.2.6).
    pub const MIN_ETHERNET_II: u16 = 0x0600;
    /// Maximum IEEE 802.3 payload length value (`0x05DC` = 1500).
    pub const MAX_IEEE8023_LEN: u16 = 0x05DC;
}

/// Bounds-checked, panic-free wire byte reader.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wraps a byte slice at offset `0`.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Current read cursor offset.
    #[inline]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Borrows the next `len` bytes and advances the cursor, or returns [`WireError::Truncated`].
    #[inline]
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    /// Returns all remaining unread bytes without copying and moves the cursor to the end.
    #[inline]
    pub fn read_remaining(&mut self) -> Result<&'a [u8], WireError> {
        let slice = self.buf.get(self.pos..).ok_or(WireError::Truncated)?;
        self.pos = self.buf.len();
        Ok(slice)
    }

    /// Reads one `u8`.
    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        let s = self.read_slice(1)?;
        match *s {
            [b] => Ok(b),
            _ => Err(WireError::Truncated),
        }
    }

    /// Reads a big-endian `u16`.
    #[inline]
    pub fn read_u16_be(&mut self) -> Result<u16, WireError> {
        let s = self.read_slice(2)?;
        match *s {
            [a, b] => Ok(u16::from_be_bytes([a, b])),
            _ => Err(WireError::Truncated),
        }
    }

    /// Reads a 6-byte [`MacAddr`].
    #[inline]
    pub fn read_mac(&mut self) -> Result<MacAddr, WireError> {
        let s = self.read_slice(6)?;
        match *s {
            [a, b, c, d, e, f] => Ok(MacAddr([a, b, c, d, e, f])),
            _ => Err(WireError::Truncated),
        }
    }

    /// Reads a 4-byte [`Ipv4Addr`].
    #[inline]
    pub fn read_ipv4(&mut self) -> Result<Ipv4Addr, WireError> {
        let s = self.read_slice(4)?;
        match *s {
            [a, b, c, d] => Ok(Ipv4Addr([a, b, c, d])),
            _ => Err(WireError::Truncated),
        }
    }
}

/// Bounds-checked, panic-free wire byte writer.
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    /// Wraps a mutable destination buffer at offset `0`.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes written so far.
    #[inline]
    pub const fn written(&self) -> usize {
        self.pos
    }

    /// Remaining capacity in the underlying buffer.
    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Copies `src` into the buffer and advances the cursor, or returns [`WireError::BufferTooSmall`].
    #[inline]
    pub fn write_slice(&mut self, src: &[u8]) -> Result<(), WireError> {
        let end = self.pos.checked_add(src.len()).ok_or(WireError::BufferTooSmall)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(WireError::BufferTooSmall)?;
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    /// Fills the next `count` bytes with `0x00` and advances the cursor.
    /// Used to sanitize short outbound Ethernet frames against CVE-2003-0001 (Etherleak).
    #[inline]
    pub fn write_zeros(&mut self, count: usize) -> Result<(), WireError> {
        let end = self.pos.checked_add(count).ok_or(WireError::BufferTooSmall)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(WireError::BufferTooSmall)?;
        dst.fill(0);
        self.pos = end;
        Ok(())
    }

    /// Writes one `u8`.
    #[inline]
    pub fn write_u8(&mut self, val: u8) -> Result<(), WireError> {
        self.write_slice(&[val])
    }

    /// Writes a big-endian `u16`.
    #[inline]
    pub fn write_u16_be(&mut self, val: u16) -> Result<(), WireError> {
        self.write_slice(&val.to_be_bytes())
    }

    /// Writes a 6-byte [`MacAddr`].
    #[inline]
    pub fn write_mac(&mut self, mac: MacAddr) -> Result<(), WireError> {
        self.write_slice(&mac.0)
    }

    /// Writes a 4-byte [`Ipv4Addr`].
    #[inline]
    pub fn write_ipv4(&mut self, ip: Ipv4Addr) -> Result<(), WireError> {
        self.write_slice(&ip.0)
    }
}
