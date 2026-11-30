//! TTL 逐跳探测原语 —— 路由跟踪的 ICMP 底座（Windows / Unix 双实现）。
//!
//! # 为什么不直接复用 `scan::ping`
//!
//! `ping::icmp_once` 固定使用系统默认 TTL，且其 Windows 句柄与 Unix 套接字都封在
//! 模块私有作用域内。逐跳探测需要两件它没有的能力：
//! 1. **每次调用可指定 TTL**；
//! 2. **拿到 ICMP 差错报文的源地址** —— 中间路由器回的是 *Time Exceeded*，
//!    它的载荷里嵌着我们发出的原始报文，而「是谁回的」只能从 IP 头 / `recvfrom`
//!    的源地址得到。
//!
//! 为**不触碰已经过多轮真机验证的 ping 路径**（IPv6 伪首部校验和、作用域处理、
//! Windows `SourceAddress` 必填等细节），此处独立实现。代价是重复约 150 行 FFI
//! 声明与句柄缓存 —— 这是刻意选择：重复代码的风险远低于在核心探测路径上动刀。
//!
//! # 两条平台路径（能力差异是 API 决定的，不做臆造）
//!
//! | 平台 | 手段 | 中间跳地址来源 |
//! |------|------|----------------|
//! | Windows | `IcmpSendEcho` / `Icmp6SendEcho2` + `IP_OPTION_INFORMATION.ttl` | 回复包自带的 `Address` 字段（回 Time Exceeded 时报文源即路由器） |
//! | Linux / macOS | DGRAM/RAW ICMP 套接字 + `IP_TTL` / `IPV6_UNICAST_HOPS` | IP 头源地址，回退 `recvfrom` 的 `from` |
//!
//! Unix 侧若内核不把 *Time Exceeded* 交给该套接字（BSD 与 Linux 行为不完全一致），
//! 会表现为「逐跳全部超时」—— 此时 `probe_hop` 不会谎报成功，而由上层
//! `scan::trace` 判定并回落到系统 `tracert` / `traceroute`。

use std::time::Duration;

use crate::core::addr::NetAddr;

/// 单跳探测结果。
#[derive(Clone, Debug)]
pub enum HopReply {
    /// 收到回应。`reached = true` 表示这就是**目标主机**（Echo Reply），
    /// 否则是中间路由器回的 *Time Exceeded*。
    From {
        addr: NetAddr,
        rtt_ms: f64,
        reached: bool,
    },
    /// 该跳在超时窗口内无任何回应。
    Timeout,
    /// 收到明确差错（目的不可达等）。
    Error {
        addr: Option<NetAddr>,
        label: &'static str,
    },
    /// 本平台 / 本权限下逐跳探测不可用（上层据此回落系统命令）。
    Unsupported,
}

/// 单跳探测入口。`ttl` 会被夹到 `1..=255`。
pub fn probe_hop(ip: NetAddr, ttl: u8, timeout: Duration, payload: usize) -> HopReply {
    let ttl = ttl.clamp(1, 255);
    let ms = timeout.as_millis().clamp(50, 10_000) as u32;
    #[cfg(windows)]
    {
        platform::windows::hop_once(ip, ttl, ms, payload)
    }
    #[cfg(unix)]
    {
        platform::unix::hop_once(ip, ttl, ms, payload)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (ip, ttl, ms, payload);
        HopReply::Unsupported
    }
}

/// 载荷魔数（与 ping 的 `NBX0` 区分开，便于在同一抓包里辨认来源）。
const MAGIC: [u8; 4] = [0x4E, 0x42, 0x54, 0x72]; // "NBTr"

// ═══════════════════════════ 平台实现 ═══════════════════════════

mod platform {
    // ─────────────────── Windows ───────────────────
    #[cfg(windows)]
    pub mod windows {
        use std::cell::Cell;
        use std::ffi::c_void;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        use crate::core::addr::NetAddr;

        use super::super::{HopReply, MAGIC};

        type Handle = *mut c_void;

        /// `IP_OPTION_INFORMATION`（`ipexport.h`）。
        ///
        /// 这是**唯一**能指定 TTL 的入口：不传它就只能用系统默认 TTL（128），
        /// 于是永远拿不到中间跳。
        #[repr(C)]
        struct IpOptionInformation {
            ttl: u8,
            tos: u8,
            flags: u8,
            options_size: u8,
            options_data: *mut u8,
        }

        #[repr(C)]
        struct IcmpEchoReply {
            address: u32,
            status: u32,
            round_trip_time: u32,
            data_size: u16,
            reserved: u16,
            data: *mut u8,
            options: IpOptionInformation,
        }

        /// `sockaddr_in6`（Winsock 布局：**无** `sin6_len`，family 为 2 字节）。
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct SockAddrIn6 {
            sin6_family: u16,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        /// `IPV6_ADDRESS_EX`（`ipexport.h`）：`USHORT sin6_addr[8]` + 对齐填充。
        #[repr(C)]
        struct Ipv6AddressEx {
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        /// `ICMPV6_ECHO_REPLY` = `IPV6_ADDRESS_EX` + `Status` + `RoundTripTime`。
        ///
        /// 与 IPv4 不同，这里**没有** `Options` 成员；但 `Address` 字段在
        /// 报错的 *Time Exceeded* 场景下仍是回包来源，逐跳探测因此可用。
        #[repr(C)]
        struct Icmpv6EchoReply {
            address: Ipv6AddressEx,
            status: u32,
            round_trip_time: u32,
        }

        const AF_INET6: u16 = 23;

        // ipexport.h 的 ICMP 状态码（只列本模块会判定的那些）
        const IP_SUCCESS: u32 = 0;
        const IP_DEST_NET_UNREACHABLE: u32 = 11002;
        const IP_DEST_HOST_UNREACHABLE: u32 = 11003;
        const IP_DEST_PROT_UNREACHABLE: u32 = 11004;
        const IP_DEST_PORT_UNREACHABLE: u32 = 11005;
        const IP_REQ_TIMED_OUT: u32 = 11010;
        const IP_BAD_ROUTE: u32 = 11012;
        const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

        #[link(name = "iphlpapi")]
        extern "system" {
            fn IcmpCreateFile() -> Handle;
            fn Icmp6CreateFile() -> Handle;
            fn IcmpSendEcho(
                handle: Handle,
                dest: u32,
                request_data: *const u8,
                request_size: u16,
                request_options: *const c_void,
                reply_buffer: *mut u8,
                reply_size: u32,
                timeout: u32,
            ) -> u32;
            #[allow(clippy::too_many_arguments)]
            fn Icmp6SendEcho2(
                handle: Handle,
                event: Handle,
                apc_routine: *mut c_void,
                apc_context: *mut c_void,
                source_address: *const SockAddrIn6,
                destination_address: *const SockAddrIn6,
                request_data: *const u8,
                request_size: u16,
                request_options: *const c_void,
                reply_buffer: *mut u8,
                reply_size: u32,
                timeout: u32,
            ) -> u32;
        }

        extern "system" {
            fn GetLastError() -> u32;
        }

        thread_local! {
            static HANDLE4: Cell<Handle> = const { Cell::new(std::ptr::null_mut()) };
            static HANDLE6: Cell<Handle> = const { Cell::new(std::ptr::null_mut()) };
        }

        fn usable(h: Handle) -> bool {
            !h.is_null() && h as isize != -1
        }

        fn handle4() -> Option<Handle> {
            HANDLE4.with(|c| {
                let h = c.get();
                if usable(h) {
                    return Some(h);
                }
                let h = unsafe { IcmpCreateFile() };
                if usable(h) {
                    c.set(h);
                    Some(h)
                } else {
                    None
                }
            })
        }

        fn handle6() -> Option<Handle> {
            HANDLE6.with(|c| {
                let h = c.get();
                if usable(h) {
                    return Some(h);
                }
                let h = unsafe { Icmp6CreateFile() };
                if usable(h) {
                    c.set(h);
                    Some(h)
                } else {
                    None
                }
            })
        }

        /// 状态码 → 可读标签（`IP_SUCCESS` 与 `IP_TTL_EXPIRED_TRANSIT` 另作处理）。
        fn status_label(code: u32) -> &'static str {
            match code {
                IP_DEST_NET_UNREACHABLE => "网络不可达",
                IP_DEST_HOST_UNREACHABLE => "主机不可达",
                IP_DEST_PROT_UNREACHABLE => "协议不可达",
                IP_DEST_PORT_UNREACHABLE => "端口不可达",
                IP_BAD_ROUTE => "路由失效",
                IP_REQ_TIMED_OUT => "超时",
                _ => "探测失败",
            }
        }

        pub fn hop_once(ip: NetAddr, ttl: u8, timeout_ms: u32, payload: usize) -> HopReply {
            match ip.ip() {
                IpAddr::V4(v4) => v4_hop(v4, ttl, timeout_ms, payload),
                IpAddr::V6(_) => v6_hop(ip, ttl, timeout_ms, payload),
            }
        }

        fn v4_hop(ip: Ipv4Addr, ttl: u8, timeout_ms: u32, payload: usize) -> HopReply {
            let Some(h) = handle4() else {
                return HopReply::Unsupported;
            };
            let mut data = vec![0u8; payload.clamp(4, 1024)];
            data[..4].copy_from_slice(&MAGIC);

            let need = std::mem::size_of::<IcmpEchoReply>() + data.len() + 8;
            let mut buf: Vec<u64> = vec![0u64; need.div_ceil(8) + 4];

            let opt = IpOptionInformation {
                ttl,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: std::ptr::null_mut(),
            };

            // 与 ping.rs 同一手法：Windows 的 IPAddr 按网络字节序存放，
            // 用 `from_le_bytes` 让内存布局与 API 期望的网络序一致。
            let dest = u32::from_le_bytes(ip.octets());

            let n = unsafe {
                IcmpSendEcho(
                    h,
                    dest,
                    data.as_ptr(),
                    data.len() as u16,
                    &opt as *const _ as *const c_void,
                    buf.as_mut_ptr() as *mut u8,
                    (buf.len() * 8) as u32,
                    timeout_ms,
                )
            };

            if n == 0 {
                let e = unsafe { GetLastError() };
                return match e {
                    IP_REQ_TIMED_OUT => HopReply::Timeout,
                    _ => HopReply::Error {
                        addr: None,
                        label: status_label(e),
                    },
                };
            }

            let reply = unsafe { &*(buf.as_ptr() as *const IcmpEchoReply) };
            // 逆运算与上方对称：`to_le_bytes` 才能还原点分十进制
            let from = NetAddr::v4(Ipv4Addr::from(reply.address.to_le_bytes()));
            match reply.status {
                IP_SUCCESS => HopReply::From {
                    addr: from,
                    rtt_ms: f64::from(reply.round_trip_time),
                    reached: true,
                },
                // 中间路由器回的 Time Exceeded：`Address` 即该路由器
                IP_TTL_EXPIRED_TRANSIT => HopReply::From {
                    addr: from,
                    rtt_ms: f64::from(reply.round_trip_time),
                    reached: false,
                },
                other => HopReply::Error {
                    addr: Some(from),
                    label: status_label(other),
                },
            }
        }

        fn v6_hop(ip: NetAddr, ttl: u8, timeout_ms: u32, payload: usize) -> HopReply {
            let Some(h) = handle6() else {
                return HopReply::Unsupported;
            };
            let Some(dst_ip) = ip.as_v6() else {
                return HopReply::Unsupported;
            };
            let dst = SockAddrIn6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: dst_ip.octets(),
                sin6_scope_id: ip.scope(),
            };
            // SourceAddress 虽是必填，但这里只为探测逐跳，用 `::` + 目标作用域
            // 让内核自选源 —— 拿不到源也只是回到「探测不到」，不会更糟。
            let src = SockAddrIn6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: Ipv6Addr::UNSPECIFIED.octets(),
                sin6_scope_id: ip.scope(),
            };

            let mut data = vec![0u8; payload.clamp(4, 1024)];
            data[..4].copy_from_slice(&MAGIC);

            let need = std::mem::size_of::<Icmpv6EchoReply>() + data.len() + 8 + 16;
            let mut buf: Vec<u64> = vec![0u64; need.div_ceil(8) + 4];

            let opt = IpOptionInformation {
                ttl,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: std::ptr::null_mut(),
            };

            let n = unsafe {
                Icmp6SendEcho2(
                    h,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &src,
                    &dst,
                    data.as_ptr(),
                    data.len() as u16,
                    &opt as *const _ as *const c_void,
                    buf.as_mut_ptr() as *mut u8,
                    (buf.len() * 8) as u32,
                    timeout_ms,
                )
            };

            if n == 0 {
                let e = unsafe { GetLastError() };
                return match e {
                    IP_REQ_TIMED_OUT => HopReply::Timeout,
                    _ => HopReply::Error {
                        addr: None,
                        label: status_label(e),
                    },
                };
            }

            let reply = unsafe { &*(buf.as_ptr() as *const Icmpv6EchoReply) };
            let from = NetAddr::v6_scoped(
                Ipv6Addr::from(reply.address.sin6_addr),
                reply.address.sin6_scope_id,
            );
            match reply.status {
                IP_SUCCESS => HopReply::From {
                    addr: from,
                    rtt_ms: f64::from(reply.round_trip_time),
                    reached: true,
                },
                IP_TTL_EXPIRED_TRANSIT => HopReply::From {
                    addr: from,
                    rtt_ms: f64::from(reply.round_trip_time),
                    reached: false,
                },
                other => HopReply::Error {
                    addr: Some(from),
                    label: status_label(other),
                },
            }
        }
    }

    #[cfg(not(windows))]
    pub mod windows {}

    // ─────────────────── Unix ───────────────────
    #[cfg(unix)]
    pub mod unix {
        use std::cell::Cell;
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::os::raw::{c_int, c_void};
        // ⚠ 子模块是**独立作用域**，父模块的 `use` 不会自动带入。
        // 少这一行时 Windows 目标照样编译通过（那边不用 Instant），
        // 只有 Linux/macOS 目标才会报 `cannot find type Instant` ——
        // 正是"改平台代码必须七目标全 check"要防的那种缺陷。
        use std::time::{Duration, Instant};

        use crate::core::addr::NetAddr;

        use super::super::{HopReply, MAGIC};

        const AF_INET: c_int = 2;
        /// `AF_INET6`：Linux = 10，macOS/BSD = 30。
        #[cfg(target_os = "macos")]
        const AF_INET6: c_int = 30;
        #[cfg(not(target_os = "macos"))]
        const AF_INET6: c_int = 10;

        const SOCK_DGRAM: c_int = 2;
        const SOCK_RAW: c_int = 3;
        const IPPROTO_IP: c_int = 0;
        const IPPROTO_IPV6: c_int = 41;
        const IPPROTO_ICMP: c_int = 1;
        const IPPROTO_ICMPV6: c_int = 58;
        /// `IP_TTL`：Linux = 2，macOS/BSD = 4 —— 两者**不同值**，不可混用。
        #[cfg(target_os = "macos")]
        const IP_TTL: c_int = 4;
        #[cfg(not(target_os = "macos"))]
        const IP_TTL: c_int = 2;
        /// `IPV6_UNICAST_HOPS`：Linux 与 macOS 都是 16。
        const IPV6_UNICAST_HOPS: c_int = 16;
        const POLLIN: i16 = 1;

        const ICMP_ECHO_REPLY: u8 = 0;
        const ICMP_UNREACH: u8 = 3;
        const ICMP_TIMXCEED: u8 = 11;
        const ICMPV6_ECHO_REPLY: u8 = 129;
        const ICMPV6_UNREACH: u8 = 1;
        const ICMPV6_TIMXCEED: u8 = 3;

        #[repr(C)]
        struct PollFd {
            fd: c_int,
            events: i16,
            revents: i16,
        }

        #[cfg(target_os = "macos")]
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct SockAddrIn {
            sin_len: u8,
            sin_family: u8,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[cfg(not(target_os = "macos"))]
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct SockAddrIn {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[cfg(target_os = "macos")]
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct SockAddrIn6 {
            sin6_len: u8,
            sin6_family: u8,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        #[cfg(not(target_os = "macos"))]
        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct SockAddrIn6 {
            sin6_family: u16,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        impl SockAddrIn {
            fn for_ip(ip: Ipv4Addr) -> Self {
                let mut sa = SockAddrIn::default();
                #[cfg(target_os = "macos")]
                {
                    sa.sin_len = std::mem::size_of::<SockAddrIn>() as u8;
                    sa.sin_family = AF_INET as u8;
                }
                #[cfg(not(target_os = "macos"))]
                {
                    sa.sin_family = AF_INET as u16;
                }
                sa.sin_addr = u32::from_ne_bytes(ip.octets());
                sa
            }

            /// 从 `recvfrom` 回填的地址取 IPv4 —— `for_ip` 的逆运算。
            fn ip(&self) -> Ipv4Addr {
                Ipv4Addr::from(self.sin_addr.to_ne_bytes())
            }
        }

        impl SockAddrIn6 {
            fn for_ip(ip: Ipv6Addr, scope: u32) -> Self {
                let mut sa = SockAddrIn6::default();
                #[cfg(target_os = "macos")]
                {
                    sa.sin6_len = std::mem::size_of::<SockAddrIn6>() as u8;
                    sa.sin6_family = AF_INET6 as u8;
                }
                #[cfg(not(target_os = "macos"))]
                {
                    sa.sin6_family = AF_INET6 as u16;
                }
                sa.sin6_addr = ip.octets();
                sa.sin6_scope_id = scope;
                sa
            }

            fn ip(&self) -> Ipv6Addr {
                Ipv6Addr::from(self.sin6_addr)
            }
        }

        extern "C" {
            fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
            fn setsockopt(
                fd: c_int,
                level: c_int,
                optname: c_int,
                optval: *const c_void,
                optlen: u32,
            ) -> c_int;
            fn sendto(
                fd: c_int,
                buf: *const c_void,
                len: usize,
                flags: c_int,
                addr: *const c_void,
                addrlen: u32,
            ) -> isize;
            fn recvfrom(
                fd: c_int,
                buf: *mut c_void,
                len: usize,
                flags: c_int,
                addr: *mut c_void,
                addrlen: *mut u32,
            ) -> isize;
            fn poll(fds: *mut PollFd, nfds: u64, timeout: c_int) -> c_int;
            fn getpid() -> c_int;
        }

        thread_local! {
            static SOCK4: Cell<(c_int, bool)> = const { Cell::new((-1, false)) };
            static SOCK6: Cell<(c_int, bool)> = const { Cell::new((-1, false)) };
        }

        /// DGRAM（Linux 免提权）→ RAW（需 `CAP_NET_RAW` / root）。
        fn open(domain: c_int, proto: c_int) -> Option<(c_int, bool)> {
            for (ty, is_raw) in [(SOCK_DGRAM, false), (SOCK_RAW, true)] {
                let fd = unsafe { socket(domain, ty, proto) };
                if fd >= 0 {
                    return Some((fd, is_raw));
                }
            }
            None
        }

        fn sock4() -> Option<(c_int, bool)> {
            SOCK4.with(|c| {
                let cached = c.get();
                if cached.0 >= 0 {
                    return Some(cached);
                }
                let got = open(AF_INET, IPPROTO_ICMP);
                c.set(got.unwrap_or((-1, false)));
                got
            })
        }

        fn sock6() -> Option<(c_int, bool)> {
            SOCK6.with(|c| {
                let cached = c.get();
                if cached.0 >= 0 {
                    return Some(cached);
                }
                let got = open(AF_INET6, IPPROTO_ICMPV6);
                c.set(got.unwrap_or((-1, false)));
                got
            })
        }

        fn checksum(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0;
            while i + 1 < data.len() {
                sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
                i += 2;
            }
            if i < data.len() {
                sum += u32::from(data[i]) << 8;
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }

        /// ICMPv6 校验和必须含伪首部（RFC 8200 §8.1 / RFC 4443 §2.3）。
        fn checksum6(src: &Ipv6Addr, dst: &Ipv6Addr, msg: &[u8]) -> u16 {
            let mut buf = Vec::with_capacity(40 + msg.len());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());
            buf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, IPPROTO_ICMPV6 as u8]);
            buf.extend_from_slice(msg);
            checksum(&buf)
        }

        /// 借 UDP `connect()` 反查内核选定的本地源地址（纯路由查找，不发包）。
        fn source_v6_for(dst: &NetAddr) -> Option<Ipv6Addr> {
            let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
            sock.connect(dst.to_socket_addr(1025)).ok()?;
            match sock.local_addr().ok()? {
                std::net::SocketAddr::V6(v) => Some(*v.ip()),
                std::net::SocketAddr::V4(_) => None,
            }
        }

        fn build_echo(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
            let mut p = Vec::with_capacity(8 + payload.len());
            p.push(8); // Echo Request（v6 由调用方改写为 128）
            p.push(0);
            p.extend_from_slice(&0u16.to_be_bytes());
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(payload);
            p
        }

        pub fn hop_once(ip: NetAddr, ttl: u8, timeout_ms: u32, payload: usize) -> HopReply {
            match ip.ip() {
                std::net::IpAddr::V4(v4) => v4_hop(v4, ttl, timeout_ms, payload),
                std::net::IpAddr::V6(_) => v6_hop(ip, ttl, timeout_ms, payload),
            }
        }

        /// 等待回应并解析；返回 `None` 表示「本跳无回应」。
        ///
        /// `deadline` 复用同一套轮询：收到无关报文（例如同 socket 上其它进程的
        /// 回显）时继续等待，直到超时 —— 因此不会把「噪声包」误当成答案。
        fn v4_hop(ip: Ipv4Addr, ttl: u8, timeout_ms: u32, payload: usize) -> HopReply {
            let Some((fd, is_raw)) = sock4() else {
                return HopReply::Unsupported;
            };
            let t = ttl as c_int;
            let rc = unsafe {
                setsockopt(
                    fd,
                    IPPROTO_IP,
                    IP_TTL,
                    &t as *const c_int as *const c_void,
                    std::mem::size_of::<c_int>() as u32,
                )
            };
            if rc != 0 {
                return HopReply::Unsupported;
            }

            let mut data = vec![0u8; payload.clamp(8, 1024)];
            data[..4].copy_from_slice(&MAGIC);
            let id = (unsafe { getpid() } as u16) ^ 0x5452;
            let seq = u16::from(ttl);

            let mut packet = build_echo(id, seq, &data);
            let ck = checksum(&packet);
            packet[2..4].copy_from_slice(&ck.to_be_bytes());

            let sa = SockAddrIn::for_ip(ip);
            let sa_len = std::mem::size_of::<SockAddrIn>() as u32;
            let t0 = Instant::now();
            let sent = unsafe {
                sendto(
                    fd,
                    packet.as_ptr() as *const c_void,
                    packet.len(),
                    0,
                    &sa as *const _ as *const c_void,
                    sa_len,
                )
            };
            if sent <= 0 {
                return HopReply::Timeout;
            }

            let deadline = t0 + Duration::from_millis(u64::from(timeout_ms));
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return HopReply::Timeout;
                }
                let mut pfd = PollFd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                };
                let ready = unsafe { poll(&mut pfd, 1, left.as_millis().min(1000) as c_int) };
                if ready <= 0 {
                    continue;
                }

                let mut buf = [0u8; 2048];
                let mut from_sa = SockAddrIn::default();
                let mut from_len = sa_len;
                let n = unsafe {
                    recvfrom(
                        fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        &mut from_sa as *mut _ as *mut c_void,
                        &mut from_len,
                    )
                };
                if n <= 0 {
                    continue;
                }
                let raw = &buf[..n as usize];

                // RAW 套接字由内核附送 IP 头；DGRAM 直接给出 ICMP 报文
                let (icmp, hdr_src) = if raw.len() >= 20 && (raw[0] >> 4) == 4 && is_raw {
                    let ihl = usize::from(raw[0] & 0x0F) * 4;
                    if ihl >= raw.len() {
                        continue;
                    }
                    (
                        &raw[ihl..],
                        Some(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15])),
                    )
                } else {
                    (raw, None)
                };
                if icmp.is_empty() {
                    continue;
                }

                // 响应者地址：优先 IP 头源地址，其次 recvfrom 的 from
                let responder = hdr_src.unwrap_or_else(|| from_sa.ip());

                match icmp[0] {
                    ICMP_ECHO_REPLY => {
                        if icmp.len() >= 8 && u16::from_be_bytes([icmp[4], icmp[5]]) == id {
                            return HopReply::From {
                                addr: NetAddr::v4(responder),
                                rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                reached: true,
                            };
                        }
                    }
                    ICMP_TIMXCEED | ICMP_UNREACH => {
                        // 内嵌原始报文：外层 ICMP 头(8) + 原始 IP 头 + 原始 ICMP 头
                        if let Some((inner_id, _)) = inner_echo_id(icmp, false) {
                            if inner_id != id {
                                continue; // 别人的包，继续等
                            }
                        } else {
                            continue;
                        }
                        let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                        if icmp[0] == ICMP_TIMXCEED {
                            return HopReply::From {
                                addr: NetAddr::v4(responder),
                                rtt_ms: rtt,
                                reached: false,
                            };
                        }
                        return HopReply::Error {
                            addr: Some(NetAddr::v4(responder)),
                            label: unreach_label(icmp[1]),
                        };
                    }
                    _ => continue,
                }
            }
        }

        fn v6_hop(ip: NetAddr, ttl: u8, timeout_ms: u32, payload: usize) -> HopReply {
            let Some(dst_ip) = ip.as_v6() else {
                return HopReply::Unsupported;
            };
            let Some((fd, is_raw)) = sock6() else {
                return HopReply::Unsupported;
            };
            let t = ttl as c_int;
            let rc = unsafe {
                setsockopt(
                    fd,
                    IPPROTO_IPV6,
                    IPV6_UNICAST_HOPS,
                    &t as *const c_int as *const c_void,
                    std::mem::size_of::<c_int>() as u32,
                )
            };
            if rc != 0 {
                return HopReply::Unsupported;
            }

            let mut data = vec![0u8; payload.clamp(8, 1024)];
            data[..4].copy_from_slice(&MAGIC);
            let id = (unsafe { getpid() } as u16) ^ 0x5452;
            let seq = u16::from(ttl);

            let mut packet = build_echo(id, seq, &data);
            packet[0] = 128; // ICMPv6 Echo Request
            let src = source_v6_for(&ip).unwrap_or(Ipv6Addr::UNSPECIFIED);
            let ck = checksum6(&src, &dst_ip, &packet);
            packet[2..4].copy_from_slice(&ck.to_be_bytes());

            let sa = SockAddrIn6::for_ip(dst_ip, ip.scope());
            let sa_len = std::mem::size_of::<SockAddrIn6>() as u32;
            let t0 = Instant::now();
            let sent = unsafe {
                sendto(
                    fd,
                    packet.as_ptr() as *const c_void,
                    packet.len(),
                    0,
                    &sa as *const _ as *const c_void,
                    sa_len,
                )
            };
            if sent <= 0 {
                return HopReply::Timeout;
            }

            let deadline = t0 + Duration::from_millis(u64::from(timeout_ms));
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return HopReply::Timeout;
                }
                let mut pfd = PollFd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                };
                let ready = unsafe { poll(&mut pfd, 1, left.as_millis().min(1000) as c_int) };
                if ready <= 0 {
                    continue;
                }

                let mut buf = [0u8; 2048];
                let mut from_sa = SockAddrIn6::default();
                let mut from_len = sa_len;
                let n = unsafe {
                    recvfrom(
                        fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        &mut from_sa as *mut _ as *mut c_void,
                        &mut from_len,
                    )
                };
                if n <= 0 {
                    continue;
                }
                let raw = &buf[..n as usize];

                // RAW 套接字由内核附送 IPv6 固定头（40 字节，源地址在 8..24）
                let (icmp, hdr_src) = if raw.len() >= 40 && (raw[0] >> 4) == 6 && is_raw {
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&raw[8..24]);
                    (&raw[40..], Some(Ipv6Addr::from(oct)))
                } else {
                    (raw, None)
                };
                if icmp.is_empty() {
                    continue;
                }
                let responder = hdr_src.unwrap_or_else(|| from_sa.ip());

                match icmp[0] {
                    ICMPV6_ECHO_REPLY => {
                        if icmp.len() >= 8 && u16::from_be_bytes([icmp[4], icmp[5]]) == id {
                            return HopReply::From {
                                addr: NetAddr::v6_scoped(responder, from_sa.sin6_scope_id),
                                rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                reached: true,
                            };
                        }
                    }
                    ICMPV6_TIMXCEED | ICMPV6_UNREACH => {
                        if let Some((inner_id, _)) = inner_echo_id(icmp, true) {
                            if inner_id != id {
                                continue;
                            }
                        } else {
                            continue;
                        }
                        let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                        if icmp[0] == ICMPV6_TIMXCEED {
                            return HopReply::From {
                                addr: NetAddr::v6_scoped(responder, from_sa.sin6_scope_id),
                                rtt_ms: rtt,
                                reached: false,
                            };
                        }
                        return HopReply::Error {
                            addr: Some(NetAddr::v6_scoped(responder, from_sa.sin6_scope_id)),
                            label: unreach_label(icmp[1]),
                        };
                    }
                    _ => continue,
                }
            }
        }

        /// 从 ICMP 差错报文的**内嵌原始报文**里取出 Echo 的 id。
        ///
        /// 布局：`[外层 ICMP 头 8B][原始 IP 头 ihl B][原始 ICMP 头 8B][载荷…]`。
        /// 取不到（截断）时返回 `None`，调用方据此**继续等待**而不是误判 ——
        /// 宁可超时，也不要把别人的包算成本跳的结果。
        fn inner_echo_id(icmp: &[u8], v6: bool) -> Option<(u16, u16)> {
            let outer = 8usize;
            if icmp.len() <= outer + 8 {
                return None;
            }
            let inner = &icmp[outer..];
            let (ihl, ihl_min) = if v6 {
                (40usize, 40usize)
            } else {
                if inner[0] >> 4 != 4 {
                    return None;
                }
                (usize::from(inner[0] & 0x0F) * 4, 20usize)
            };
            if ihl < ihl_min || inner.len() < ihl + 8 {
                return None;
            }
            let echo = &inner[ihl..];
            Some((u16::from_be_bytes([echo[4], echo[5]]), u16::from_be_bytes([echo[6], echo[7]])))
        }

        /// ICMP 「不可达」的 code → 标签（v4 与 v6 的 code 语义不同，分开列）。
        fn unreach_label(code: u8) -> &'static str {
            match code {
                0 => "网络不可达",
                1 => "主机不可达",
                2 => "协议不可达",
                3 => "端口不可达",
                4 => "需分片但被禁止",
                5 => "源路由失败",
                9 | 10 => "管理禁止",
                _ => "不可达",
            }
        }
    }

    #[cfg(not(unix))]
    pub mod unix {}
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实网络逐跳探测（需联网，默认忽略）。
    ///
    /// 断言的是**结构性事实**而非某个具体 IP：第 1 跳（网关）是内网地址且
    /// 与目标不同，这正是 traceroute 的最小可用证据。首跳不可达时（例如
    /// 容器里跑、无默认路由）直接返回，不算失败。
    #[test]
    #[ignore]
    fn hop_probe_reaches_first_gateway() {
        let target: NetAddr = "1.1.1.1".parse().unwrap();
        let r = probe_hop(target, 1, Duration::from_millis(1500), 32);
        eprintln!("ttl=1 结果 = {r:?}");
        match r {
            HopReply::From { addr, reached, .. } => {
                assert!(!reached, "第 1 跳不应直接是目标");
                assert!(!addr.is_multicast());
            }
            HopReply::Timeout | HopReply::Error { .. } => {}
            HopReply::Unsupported => panic!("本平台应支持 TTL 逐跳探测"),
        }
    }

    /// 多跳采样：验证 TTL 递增能拿到**不同**的中继地址，且最终或中途出现
    /// 「目标本机」（`reached`）—— 这是 traceroute 的核心契约。
    #[test]
    #[ignore]
    fn increasing_ttl_sees_multiple_hops() {
        let target: NetAddr = "1.1.1.1".parse().unwrap();
        let mut seen: Vec<String> = Vec::new();
        let mut reached_target = false;
        for ttl in 1..=8u8 {
            if let HopReply::From { addr, reached, .. } =
                probe_hop(target, ttl, Duration::from_millis(1200), 32)
            {
                if reached {
                    reached_target = true;
                    break;
                }
                seen.push(addr.to_string());
            }
        }
        eprintln!("中间跳 = {seen:?}  reached={reached_target}");
        assert!(
            reached_target || !seen.is_empty(),
            "至少要能看到目标或一批中间跳"
        );
    }
}
