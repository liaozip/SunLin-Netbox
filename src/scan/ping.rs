//! 跨平台 ICMP 存活探测（**IPv4 / IPv6 双栈**）。
//!
//! 探测链（全部**免提权**，按优先级自动降级）：
//!
//! | 平台 | 地址族 | 首选 | 次选 | 末选 |
//! |------|--------|------|------|------|
//! | Windows | IPv4 | `IcmpSendEcho`（iphlpapi） | TCP 握手兜底 | — |
//! | Windows | IPv6 | `Icmp6SendEcho2`（iphlpapi） | TCP 握手兜底 | — |
//! | Linux / macOS | IPv4 | 原生 ICMP 套接字（DGRAM → RAW） | TCP 握手兜底 | — |
//! | Linux / macOS | IPv6 | 原生 ICMPv6 套接字（DGRAM → RAW） | TCP 握手兜底 | — |
//!
//! TCP 兜底的意义：不少主机/防火墙屏蔽 ICMP 但允许 TCP。
//! `ConnectionRefused` 同样证明主机在线（对端回了 RST），因此被判定为存活。
//!
//! # 地址族分派的收敛点
//!
//! 全工程只有**两处**按地址族分派：地址模型（`core::addr::NetAddr`）与**本模块**。
//! 其余扫描/展示层一律只与 `NetAddr` 打交道，不再出现 `if v4/v6` 分支
//! —— 避免双栈支持变成散落各处的条件编译屎山。
//!
//! # IPv6 的三个硬约束（都是踩出来的，不是设计偏好）
//!
//! 1. **链路本地必须带作用域**。`fe80::/10` 不带 zone id 时内核无法决定从哪张
//!    网卡发出，`sendto()` 直接 `EINVAL`。`[`probe`] 对这种输入提前拦下并回显原因，
//!    而不是让用户面对一个「永远超时」的 IP。
//! 2. **Windows 的 `SourceAddress` 是必填参数**。官方文档中该参数**没有**
//!    `[in, optional]` 标注（`Event`/`ApcRoutine`/`ApcContext`/`RequestOptions` 才有），
//!    因此不能传 `NULL`。本模块用 UDP `connect()` 反查内核选路结果来填它 —— 纯 `std`，
//!    零额外 FFI。
//! 3. **`ICMPV6_ECHO_REPLY` 没有 TTL 字段**（与 IPv4 的 `ICMP_ECHO_REPLY` 不同，
//!    后者带 `Options`）。Windows 侧 IPv6 因此**取不到 TTL**，如实返回 `None`。
//!    Unix 侧走原始套接字，可从 IPv6 固定头的 Hop Limit（偏移 7）读出。

use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::core::addr::NetAddr;
use crate::core::scheduler::{Emitter, Event};
use crate::core::types::*;

/// 载荷魔数，用于确认回包归属（原始套接字会收到其它进程的 ICMP 回包）。
const MAGIC: [u8; 4] = [0x4E, 0x42, 0x58, 0x30]; // "NBX0"

// ───────────────────────────── 对外接口 ─────────────────────────────

/// 单次 ICMP 探测：返回 (往返时延 ms, TTL)。
///
/// IPv6 侧 TTL 仅在 Unix 可用（见模块头第 3 条约束）。
pub fn icmp_once(ip: NetAddr, timeout: Duration, payload: usize) -> Option<(f64, Option<u8>)> {
    let ms = timeout.as_millis().clamp(50, 10_000) as u32;
    #[cfg(windows)]
    {
        platform::windows::ping_once(ip, ms, payload)
    }
    #[cfg(unix)]
    {
        platform::unix::ping_once(ip, ms, payload)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (ip, ms, payload);
        None
    }
}

/// 完整存活探测（含多次采样、TCP 兜底、反向解析）。
pub fn probe(ip: NetAddr, st: &Settings, em: Option<&Emitter>) -> PingResult {
    let mut r = PingResult::new(ip);

    // 约束 1：链路本地 IPv6 缺作用域时，任何发包都注定失败。
    // 与其让用户等满 `count × timeout` 再看一个「超时」，不如立刻给出可执行的提示。
    if ip.is_ipv6() && ip.is_link_local() && ip.scope() == 0 {
        r.status = PingStatus::Timeout;
        r.method = "缺少作用域";
        return r;
    }

    let count = st.ping.count.clamp(1, 10);
    let timeout = Duration::from_millis(st.ping.timeout_ms.clamp(100, 10_000));
    let mut best: Option<f64> = None;
    let mut ttl: Option<u8> = None;

    for i in 0..count {
        if let Some(em) = em {
            if em.cancelled() {
                break;
            }
        }
        if i > 0 && st.ping.interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(st.ping.interval_ms.min(2000)));
        }
        r.sent += 1;
        match icmp_once(ip, timeout, st.ping.payload) {
            Some((rtt, t)) => {
                r.recv += 1;
                best = Some(best.map_or(rtt, |b: f64| b.min(rtt)));
                if t.is_some() {
                    ttl = t;
                }
                r.method = "ICMP";
            }
            None => {
                if r.method == "-" {
                    r.method = "ICMP";
                }
            }
        }
    }

    if best.is_some() {
        r.status = PingStatus::Alive;
        r.rtt_ms = best;
        r.ttl = ttl;
    } else if st.ping.tcp_fallback {
        // ICMP 全灭 → TCP 握手兜底
        let tcp_to = Duration::from_millis((st.ping.timeout_ms / 2).clamp(120, 800));
        let t0 = Instant::now();
        if tcp_alive(ip, &st.ping.tcp_probe_ports, tcp_to) {
            r.status = PingStatus::Alive;
            r.rtt_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
            r.method = "TCP";
            r.recv = 1;
        } else {
            r.status = PingStatus::Timeout;
            r.method = "ICMP+TCP";
        }
    } else {
        r.status = PingStatus::Timeout;
    }

    if st.ping.resolve_names {
        r.hostname = reverse_lookup(ip);
    }
    r
}

pub fn probe_with_report(ip: NetAddr, st: &Settings, em: &Emitter) {
    let r = probe(ip, st, Some(em));
    em.send(Event::Ping(r));
}

/// TCP 存活判定：`Ok` 或 `ConnectionRefused` 均视为在线。
pub fn tcp_alive(ip: NetAddr, ports: &[u16], timeout: Duration) -> bool {
    use std::io::ErrorKind;
    for p in ports.iter().take(6) {
        // `to_socket_addr` 会把 IPv6 作用域带上，否则链路本地目标连握手都发不出去
        match TcpStream::connect_timeout(&ip.to_socket_addr(*p), timeout) {
            Ok(_) => return true,
            Err(e) => match e.kind() {
                ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied => return true,
                _ => continue,
            },
        }
    }
    false
}

// ───────────────────────────── 反向解析 ─────────────────────────────

/// 反向 DNS 查询；失败返回 `None`。查询超时由系统解析器控制。
pub fn reverse_lookup(ip: NetAddr) -> Option<String> {
    platform::netdb::reverse(ip)
}

/// `getnameinfo` 未命中 PTR 时会回吐「数字形式」而非报错，需要识别并丢弃。
///
/// IPv6 的数字形式可能带作用域后缀（`fe80::1%9`），此时 `parse::<Ipv6Addr>()` 会失败，
/// 故先剥掉 `%…` 再判。
#[cfg(any(windows, unix))]
fn is_numeric_host(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    match s.split_once('%') {
        Some((head, _)) => head.parse::<std::net::Ipv6Addr>().is_ok(),
        None => false,
    }
}

/// 借 UDP `connect()` 反查「内核为去往该目标选定的本地源地址」（纯 `std`，无额外 FFI）。
///
/// UDP 的 `connect` 只做路由表查询与源地址绑定，**不发任何包**，端口号无意义。
///
/// 两个用途：
/// * **Windows**：`Icmp6SendEcho2` 的 `SourceAddress` 必填（见模块头约束 2）；
/// * **Unix**：ICMPv6 校验和含伪首部，必须知道真实源地址才能算对。
///
/// 结果按 `(地址族, 作用域)` 缓存 —— 作用域唯一确定出接口，故该键足以定源；
/// 唯一的失真场景是「按目的前缀分流的多路由表」（策略路由），本项目的
/// 使用场景（局域网发现）不涉及。
#[cfg(any(windows, unix))]
fn source_addr_for(dst: &NetAddr) -> Option<NetAddr> {
    use std::cell::RefCell;
    use std::collections::HashMap;

    thread_local! {
        static CACHE: RefCell<HashMap<(bool, u32), NetAddr>> = RefCell::new(HashMap::new());
    }

    let key = (dst.is_ipv6(), dst.scope());
    if let Some(hit) = CACHE.with(|c| c.borrow().get(&key).copied()) {
        return Some(hit);
    }

    let bind = if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = std::net::UdpSocket::bind(bind).ok()?;
    sock.connect(dst.to_socket_addr(1025)).ok()?;
    let src = NetAddr::from_socket_addr(sock.local_addr().ok()?);
    CACHE.with(|c| c.borrow_mut().insert(key, src));
    Some(src)
}

// ═══════════════════════════ 平台实现 ═══════════════════════════

mod platform {
    // ─────────────────── Windows: IcmpSendEcho / Icmp6SendEcho2 ───────────────────
    #[cfg(windows)]
    pub mod windows {
        use std::cell::Cell;
        use std::ffi::c_void;
        use std::net::Ipv4Addr;

        use crate::core::addr::NetAddr;

        type Handle = *mut c_void;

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

        /// `sockaddr_in6`（`ws2ipdef.h`）。
        ///
        /// 与 BSD 的差异：**没有** `sin6_len`，`sin6_family` 直接是 2 字节
        /// （`short`）—— 若照抄 macOS 的布局会整体错位 1 字节，`sendto` 必定失败。
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct SockAddrIn6 {
            sin6_family: u16,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        /// Winsock 的 `AF_INET6`；Windows 上与 Linux 的 `10` **不同**。
        const AF_INET6: u16 = 23;

        impl SockAddrIn6 {
            fn new(ip: std::net::Ipv6Addr, scope: u32) -> Self {
                SockAddrIn6 {
                    sin6_family: AF_INET6,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: ip.octets(),
                    sin6_scope_id: scope,
                }
            }
        }

        /// `IPV6_ADDRESS_EX`（`ipexport.h`）。
        ///
        /// **与 `sockaddr_in6` 布局不同**，不可混用：这里是 `USHORT sin6_addr[8]`
        /// 且 `sin6_port` 之后要补 2 字节以满足 `ULONG` 的 4 字节对齐
        /// （故此结构共 28 字节，`#[repr(C)]` 会自动插入该填充）。
        #[repr(C)]
        struct Ipv6AddressEx {
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        /// `ICMPV6_ECHO_REPLY` = `IPV6_ADDRESS_EX` + `Status` + `RoundTripTime`，共 36 字节。
        ///
        /// 注意**没有** `Options` 成员 —— IPv4 的 `ICMP_ECHO_REPLY` 有，所以那边能读到
        /// TTL，这边不能。这是 API 能力边界，本模块不做臆造。
        #[repr(C)]
        struct Icmpv6EchoReply {
            address: Ipv6AddressEx,
            status: u32,
            round_trip_time: u32,
        }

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
            /// 句柄线程内复用 —— 避免每包一次 CreateFile 的系统调用开销。
            /// v4/v6 是**两个独立句柄**，不能互借。
            static HANDLE4: Cell<Handle> = const { Cell::new(std::ptr::null_mut()) };
            static HANDLE6: Cell<Handle> = const { Cell::new(std::ptr::null_mut()) };
        }

        /// `INVALID_HANDLE_VALUE` 是 `-1`；失败时两个创建函数都返回它。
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

        pub fn ping_once(ip: NetAddr, timeout_ms: u32, payload: usize) -> Option<(f64, Option<u8>)> {
            match ip.ip() {
                std::net::IpAddr::V4(v4) => v4_once(v4, timeout_ms, payload),
                std::net::IpAddr::V6(_) => v6_once(ip, timeout_ms, payload),
            }
        }

        fn v4_once(ip: Ipv4Addr, timeout_ms: u32, payload: usize) -> Option<(f64, Option<u8>)> {
            let h = handle4()?;
            let mut data = vec![0u8; payload.clamp(1, 1024)];
            if data.len() >= 4 {
                data[..4].copy_from_slice(&super::super::MAGIC);
            }

            // 回复缓冲区必须 8 字节对齐，并预留 sizeof(ICMP_ECHO_REPLY) + payload + 8
            let need = std::mem::size_of::<IcmpEchoReply>() + data.len() + 8;
            let mut buf: Vec<u64> = vec![0u64; need.div_ceil(8) + 4];

            // Windows 的 IPAddr 按网络字节序存放 → 小端读取点分十进制
            let dest = u32::from_le_bytes(ip.octets());

            let n = unsafe {
                IcmpSendEcho(
                    h,
                    dest,
                    data.as_ptr(),
                    data.len() as u16,
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut u8,
                    (buf.len() * 8) as u32,
                    timeout_ms,
                )
            };

            if n == 0 {
                let _ = unsafe { GetLastError() };
                return None;
            }

            let reply = unsafe { &*(buf.as_ptr() as *const IcmpEchoReply) };
            if reply.status != 0 {
                return None;
            }
            Some((f64::from(reply.round_trip_time), Some(reply.options.ttl)))
        }

        fn v6_once(ip: NetAddr, timeout_ms: u32, payload: usize) -> Option<(f64, Option<u8>)> {
            let h = handle6()?;
            let dst_ip = ip.as_v6()?;
            let dst = SockAddrIn6::new(dst_ip, ip.scope());

            // `SourceAddress` 必填（文档未标 optional）。优先用内核选路的真实源地址；
            // 若目标不可达导致选路失败，退化为 `::`+目标作用域 —— 把选择权交还内核，
            // 成功则用，失败也只是回到「探测不到」，不会比不填更糟。
            let src = match super::super::source_addr_for(&ip).and_then(|s| s.as_v6().map(|v| (v, s.scope()))) {
                Some((v, sc)) => SockAddrIn6::new(v, sc),
                None => SockAddrIn6::new(std::net::Ipv6Addr::UNSPECIFIED, ip.scope()),
            };

            let mut data = vec![0u8; payload.clamp(1, 1024)];
            if data.len() >= 4 {
                data[..4].copy_from_slice(&super::super::MAGIC);
            }

            // 官方要求：至少 sizeof(ICMPV6_ECHO_REPLY) + RequestSize，再宽放
            // 8 字节 ICMP 差错报文与一个 IO_STATUS_BLOCK（64 位下 16 字节）。
            let need = std::mem::size_of::<Icmpv6EchoReply>() + data.len() + 8 + 16;
            let mut buf: Vec<u64> = vec![0u64; need.div_ceil(8) + 4];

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
                    std::ptr::null(),
                    buf.as_mut_ptr() as *mut u8,
                    (buf.len() * 8) as u32,
                    timeout_ms,
                )
            };

            if n == 0 {
                let _ = unsafe { GetLastError() };
                return None;
            }

            let reply = unsafe { &*(buf.as_ptr() as *const Icmpv6EchoReply) };
            if reply.status != 0 {
                return None;
            }
            // TTL 恒为 None：ICMPV6_ECHO_REPLY 无该字段（见模块头约束 3）
            Some((f64::from(reply.round_trip_time), None))
        }
    }

    #[cfg(not(windows))]
    pub mod windows {}

    // ─────────────────── Unix: 原生 ICMP / ICMPv6 套接字 ───────────────────
    #[cfg(unix)]
    pub mod unix {
        use std::cell::Cell;
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::os::raw::{c_int, c_void};

        use crate::core::addr::NetAddr;

        const AF_INET: c_int = 2;
        /// `AF_INET6` 在 Linux 是 10，在 macOS/BSD 是 30 —— **不可通用**。
        #[cfg(target_os = "macos")]
        const AF_INET6: c_int = 30;
        #[cfg(not(target_os = "macos"))]
        const AF_INET6: c_int = 10;

        const SOCK_DGRAM: c_int = 2;
        const SOCK_RAW: c_int = 3;
        const IPPROTO_ICMP: c_int = 1;
        const IPPROTO_ICMPV6: c_int = 58;
        const POLLIN: i16 = 1;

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
                sa.sin_port = 0;
                sa.sin_addr = u32::from_ne_bytes(ip.octets());
                sa
            }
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

        impl SockAddrIn6 {
            /// `scope` 就是作用域（zone id）—— 链路本地地址**必须**带上它。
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
                sa.sin6_port = 0;
                sa.sin6_flowinfo = 0;
                sa.sin6_addr = ip.octets();
                sa.sin6_scope_id = scope;
                sa
            }
        }

        extern "C" {
            fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
            fn sendto(fd: c_int, buf: *const c_void, len: usize, flags: c_int, addr: *const c_void, addrlen: u32) -> isize;
            fn recvfrom(fd: c_int, buf: *mut c_void, len: usize, flags: c_int, addr: *mut c_void, addrlen: *mut u32) -> isize;
            fn poll(fds: *mut PollFd, nfds: u64, timeout: c_int) -> c_int;
            fn getpid() -> c_int;
        }

        thread_local! {
            /// 缓存 `(fd, 是否原始套接字)`；`-1` 表示不可用。v4/v6 各自独立缓存。
            static SOCK4: Cell<(c_int, bool)> = const { Cell::new((-1, false)) };
            static SOCK6: Cell<(c_int, bool)> = const { Cell::new((-1, false)) };
        }

        /// DGRAM（Linux 免提权）→ RAW（需 `CAP_NET_RAW`）。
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

        /// ICMPv6 校验和**必须**带伪首部（RFC 8200 §8.1 + RFC 4443 §2.3）：
        /// `源地址(16) ‖ 目的地址(16) ‖ 上层报文长度(4) ‖ 全零(3) ‖ 下一首部(1=58)`，
        /// 其后接 ICMPv6 报文本体。
        ///
        /// 之所以在用户态算而不是依赖内核代算：Linux 的原始 ICMPv6 套接字默认
        /// 由内核按偏移 2 覆盖校验和，而 macOS 的行为并不保证 —— 自己算对两种情况
        /// 都安全（内核覆盖时值相同）。
        fn checksum6(src: &Ipv6Addr, dst: &Ipv6Addr, msg: &[u8]) -> u16 {
            let mut buf = Vec::with_capacity(40 + msg.len());
            buf.extend_from_slice(&src.octets());
            buf.extend_from_slice(&dst.octets());
            buf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, IPPROTO_ICMPV6 as u8]);
            buf.extend_from_slice(msg);
            checksum(&buf)
        }

        fn build_echo(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
            // v4 的 Echo Request = 8，v6 的 Echo Request = 128，由调用方覆写首字节
            let mut p = Vec::with_capacity(8 + payload.len());
            p.push(8);
            p.push(0);
            p.extend_from_slice(&0u16.to_be_bytes());
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(payload);
            p
        }

        pub fn ping_once(ip: NetAddr, timeout_ms: u32, payload: usize) -> Option<(f64, Option<u8>)> {
            match ip.ip() {
                std::net::IpAddr::V4(v4) => v4_once(v4, timeout_ms, payload),
                std::net::IpAddr::V6(_) => v6_once(ip, timeout_ms, payload),
            }
        }

        fn v4_once(ip: Ipv4Addr, timeout_ms: u32, payload: usize) -> Option<(f64, Option<u8>)> {
            let (fd, is_raw) = sock4()?;

            let mut data = vec![0u8; payload.clamp(8, 1024)];
            data[..4].copy_from_slice(&super::super::MAGIC);
            let id = (unsafe { getpid() } as u16) ^ 0x4E42;
            let seq = 1u16;

            let mut packet = build_echo(id, seq, &data);
            let ck = checksum(&packet);
            packet[2..4].copy_from_slice(&ck.to_be_bytes());

            let sa = SockAddrIn::for_ip(ip);
            let sa_len = std::mem::size_of::<SockAddrIn>() as u32;

            let t0 = std::time::Instant::now();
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
                return None;
            }

            let mut pfd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let ready = unsafe { poll(&mut pfd, 1, timeout_ms as c_int) };
            if ready <= 0 {
                return None;
            }

            let mut buf = [0u8; 2048];
            let mut from_len: u32 = sa_len;
            let n = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    &mut from_len,
                )
            };
            if n <= 0 {
                return None;
            }
            let raw = &buf[..n as usize];

            // 原始套接字会附带 IP 头，DGRAM 不会 —— 两者都兼容
            let mut ttl: Option<u8> = None;
            let icmp = if !is_raw && raw.first().is_some_and(|b| *b == 0 || *b == 8) {
                raw
            } else if raw.first().is_some_and(|b| (*b >> 4) == 4) {
                let ihl = usize::from(raw[0] & 0x0F) * 4;
                if raw.len() > 8 {
                    ttl = Some(raw[8]);
                }
                if ihl >= raw.len() {
                    return None;
                }
                &raw[ihl..]
            } else if raw.first().is_some_and(|b| *b == 0 || *b == 8) {
                raw
            } else {
                return None;
            };

            // Echo Reply = type 0；用载荷魔数确认归属（原始套接字会串收他包）
            if icmp.len() < 8 + 4 || icmp[0] != 0 {
                return None;
            }
            if icmp[8..12] != super::super::MAGIC {
                return None;
            }

            Some((t0.elapsed().as_secs_f64() * 1000.0, ttl))
        }

        fn v6_once(ip: NetAddr, timeout_ms: u32, payload: usize) -> Option<(f64, Option<u8>)> {
            let dst_ip = ip.as_v6()?;
            let (fd, is_raw) = sock6()?;

            let mut data = vec![0u8; payload.clamp(8, 1024)];
            data[..4].copy_from_slice(&super::super::MAGIC);
            let id = (unsafe { getpid() } as u16) ^ 0x4E42;
            let seq = 1u16;

            let mut packet = build_echo(id, seq, &data);
            packet[0] = 128; // ICMPv6 Echo Request
            // 伪首部需要源地址；取不到时用 `::`（Linux 内核会按偏移 2 覆盖校验和）
            let src_ip = super::super::source_addr_for(&ip)
                .and_then(|s| s.as_v6())
                .unwrap_or(Ipv6Addr::UNSPECIFIED);
            let ck = checksum6(&src_ip, &dst_ip, &packet);
            packet[2..4].copy_from_slice(&ck.to_be_bytes());

            let sa = SockAddrIn6::for_ip(dst_ip, ip.scope());
            let sa_len = std::mem::size_of::<SockAddrIn6>() as u32;

            let t0 = std::time::Instant::now();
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
                return None;
            }

            let mut pfd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let ready = unsafe { poll(&mut pfd, 1, timeout_ms as c_int) };
            if ready <= 0 {
                return None;
            }

            let mut buf = [0u8; 2048];
            let mut from_len: u32 = sa_len;
            let n = unsafe {
                recvfrom(
                    fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    &mut from_len,
                )
            };
            if n <= 0 {
                return None;
            }
            let raw = &buf[..n as usize];

            let mut ttl: Option<u8> = None;
            // 与 v4 路径同一套判据：RAW 套接字由内核附送 IP6 固定头（40 字节，
            // Hop Limit 在偏移 7），DGRAM 套接字直接给出 ICMPv6 报文。
            // 先信 `is_raw`，再用首字节兜底 —— 两个方向都不至于误判：
            // 只嗅探首字节会在「RAW 报文的类型字节恰好是 129」时把报文当 IP 头丢掉。
            let icmp = if !is_raw && raw.first().is_some_and(|b| *b == 129 || *b == 128) {
                raw
            } else if raw.len() >= 40 && (raw[0] >> 4) == 6 {
                ttl = Some(raw[7]);
                &raw[40..]
            } else if raw.first().is_some_and(|b| *b == 129 || *b == 128) {
                raw
            } else {
                return None;
            };

            // ICMPv6 Echo Reply = 129
            if icmp.len() < 8 + 4 || icmp[0] != 129 {
                return None;
            }
            if icmp[8..12] != super::super::MAGIC {
                return None;
            }

            Some((t0.elapsed().as_secs_f64() * 1000.0, ttl))
        }
    }

    #[cfg(not(unix))]
    pub mod unix {}

    // ─────────────────── 反向解析 ───────────────────
    #[cfg(unix)]
    pub mod netdb {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::os::raw::{c_char, c_int};

        use crate::core::addr::NetAddr;

        const AF_INET: c_int = 2;
        #[cfg(target_os = "macos")]
        const AF_INET6: c_int = 30;
        #[cfg(not(target_os = "macos"))]
        const AF_INET6: c_int = 10;

        #[cfg(target_os = "macos")]
        #[repr(C)]
        struct SockAddrIn {
            sin_len: u8,
            sin_family: u8,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[cfg(not(target_os = "macos"))]
        #[repr(C)]
        struct SockAddrIn {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[cfg(target_os = "macos")]
        #[repr(C)]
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
        struct SockAddrIn6 {
            sin6_family: u16,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        extern "C" {
            fn getnameinfo(
                sa: *const std::ffi::c_void,
                salen: u32,
                host: *mut c_char,
                hostlen: u32,
                serv: *mut c_char,
                servlen: u32,
                flags: c_int,
            ) -> c_int;
        }

        pub fn reverse(addr: NetAddr) -> Option<String> {
            match addr.ip() {
                IpAddr::V4(v4) => reverse_v4(v4),
                IpAddr::V6(v6) => reverse_v6(v6, addr.scope()),
            }
        }

        fn reverse_v4(ip: Ipv4Addr) -> Option<String> {
            unsafe {
                let sa = SockAddrIn {
                    #[cfg(target_os = "macos")]
                    sin_len: std::mem::size_of::<SockAddrIn>() as u8,
                    #[cfg(target_os = "macos")]
                    sin_family: AF_INET as u8,
                    #[cfg(not(target_os = "macos"))]
                    sin_family: AF_INET as u16,
                    sin_port: 0,
                    sin_addr: u32::from_ne_bytes(ip.octets()),
                    sin_zero: [0; 8],
                };
                query(&sa as *const _ as *const std::ffi::c_void, std::mem::size_of::<SockAddrIn>())
            }
        }

        fn reverse_v6(ip: Ipv6Addr, scope: u32) -> Option<String> {
            unsafe {
                let sa = SockAddrIn6 {
                    #[cfg(target_os = "macos")]
                    sin6_len: std::mem::size_of::<SockAddrIn6>() as u8,
                    #[cfg(target_os = "macos")]
                    sin6_family: AF_INET6 as u8,
                    #[cfg(not(target_os = "macos"))]
                    sin6_family: AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: ip.octets(),
                    // 链路本地地址缺作用域时 getnameinfo 会失败，务必带上
                    sin6_scope_id: scope,
                };
                query(&sa as *const _ as *const std::ffi::c_void, std::mem::size_of::<SockAddrIn6>())
            }
        }

        /// 缓冲区元素类型必须写 `c_char`，**不能**硬编码 `i8`：
        /// c_char 在 x86_64 / LoongArch / Windows / macOS 上是 i8，
        /// 但在 **aarch64（飞腾·鲲鹏）与 RISC-V 上是 u8**；
        /// 写死 i8 会让那些架构直接编译失败（`expected *mut u8, found *mut i8`）
        /// —— 这是信创适配实地踩到的坑。
        unsafe fn query(sa: *const std::ffi::c_void, salen: usize) -> Option<String> {
            let mut host = [0 as c_char; 256];
            let rc = getnameinfo(
                sa,
                salen as u32,
                host.as_mut_ptr(),
                host.len() as u32,
                std::ptr::null_mut(),
                0,
                0,
            );
            if rc != 0 {
                return None;
            }
            let bytes: Vec<u8> = host
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| *c as u8)
                .collect();
            let name = String::from_utf8_lossy(&bytes).trim().to_string();
            if name.is_empty() || super::super::is_numeric_host(&name) {
                None
            } else {
                Some(name)
            }
        }
    }

    #[cfg(windows)]
    pub mod netdb {
        use std::ffi::c_void;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use std::os::raw::{c_char, c_int};
        use std::sync::OnceLock;

        use crate::core::addr::NetAddr;

        const AF_INET: c_int = 2;
        const AF_INET6: c_int = 23;
        const WSADATA_SIZE: usize = 400;

        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct SockAddrIn {
            sin_family: u16,
            sin_port: u16,
            sin_addr: u32,
            sin_zero: [u8; 8],
        }

        #[repr(C)]
        #[derive(Clone, Copy, Default)]
        struct SockAddrIn6 {
            sin6_family: u16,
            sin6_port: u16,
            sin6_flowinfo: u32,
            sin6_addr: [u8; 16],
            sin6_scope_id: u32,
        }

        #[link(name = "ws2_32")]
        extern "system" {
            fn WSAStartup(version: u16, data: *mut u8) -> i32;
            fn getnameinfo(
                sa: *const c_void,
                salen: i32,
                host: *mut c_char,
                hostlen: u32,
                serv: *mut c_char,
                servlen: u32,
                flags: c_int,
            ) -> i32;
        }

        fn ensure_wsa() {
            static INIT: OnceLock<()> = OnceLock::new();
            INIT.get_or_init(|| unsafe {
                let mut data = [0u8; WSADATA_SIZE];
                let _ = WSAStartup(0x0202, data.as_mut_ptr());
            });
        }

        pub fn reverse(addr: NetAddr) -> Option<String> {
            ensure_wsa();
            match addr.ip() {
                IpAddr::V4(v4) => reverse_v4(v4),
                IpAddr::V6(v6) => reverse_v6(v6, addr.scope()),
            }
        }

        fn reverse_v4(ip: Ipv4Addr) -> Option<String> {
            unsafe {
                let sa = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: 0,
                    sin_addr: u32::from_ne_bytes(ip.octets()),
                    sin_zero: [0; 8],
                };
                query(&sa as *const _ as *const c_void, std::mem::size_of::<SockAddrIn>() as i32)
            }
        }

        fn reverse_v6(ip: Ipv6Addr, scope: u32) -> Option<String> {
            unsafe {
                let sa = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: ip.octets(),
                    sin6_scope_id: scope,
                };
                query(&sa as *const _ as *const c_void, std::mem::size_of::<SockAddrIn6>() as i32)
            }
        }

        unsafe fn query(sa: *const c_void, salen: i32) -> Option<String> {
            let mut host = [0 as c_char; 256];
            let rc = getnameinfo(
                sa,
                salen,
                host.as_mut_ptr(),
                host.len() as u32,
                std::ptr::null_mut(),
                0,
                0,
            );
            if rc != 0 {
                return None;
            }
            let bytes: Vec<u8> = host
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| *c as u8)
                .collect();
            let name = String::from_utf8_lossy(&bytes).trim().to_string();
            if name.is_empty() || super::super::is_numeric_host(&name) {
                None
            } else {
                Some(name)
            }
        }
    }

    #[cfg(not(any(windows, unix)))]
    pub mod netdb {
        use crate::core::addr::NetAddr;
        pub fn reverse(_ip: NetAddr) -> Option<String> {
            None
        }
    }
}
