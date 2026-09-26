//! TCP 全连接端口扫描 —— IPv4 / IPv6 双栈。
//!
//! 采用 `connect()` 全连接（非 SYN 半开），因此**无需管理员权限**，
//! 也不会被应用层防火墙误判为半开扫描。代价是每个端口一次完整三次握手，
//! 通过高并发（默认 128 路）与短超时（默认 600ms）弥补。
//!
//! 结果集只保留「开放」与「过滤」两类 —— 关闭端口动辄数万个，
//! 全量入库会无意义地吃掉内存；关闭数量由 UI 侧的进度计数器推导。
//!
//! 地址族的分派**不在这里**：套接字地址一律由 `NetAddr::to_socket_addr` 组装，
//! 它会把 IPv6 的作用域一并带上（链路本地目标缺了它连握手都发不出去）。

use std::io::ErrorKind;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::core::addr::NetAddr;
use crate::core::scheduler::{Emitter, Event};
use crate::core::types::*;

/// 最常用的 24 个端口，覆盖绝大多数日常排查场景。
pub static COMMON_24: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8080, 8443, 9200, 11211, 27017,
];

/// 精选 Top 100（含 Web、数据库、远程、消息、容器、监控等高频端口）。
pub static TOP_100: &[u16] = &[
    7, 9, 13, 19, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139,
    143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631,
    636, 646, 873, 990, 993, 995, 1025, 1080, 1110, 1194, 1433, 1434, 1521, 1701, 1720, 1723,
    1755, 1812, 1900, 2049, 2121, 2222, 2323, 2375, 3000, 3128, 3268, 3306, 3389, 3690, 4000,
    4443, 5000, 5060, 5222, 5357, 5432, 5555, 5601, 5672, 5900, 5984, 6000, 6379, 6443, 6667,
    7070, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 11211, 27017, 50000,
];

/// 扫描单个端口并上报（仅上报开放 / 过滤状态）。
pub fn scan_one(ip: NetAddr, port: u16, st: &Settings, em: &Emitter) {
    if em.cancelled() {
        return;
    }
    let timeout = Duration::from_millis(st.port.timeout_ms.clamp(30, 10_000));
    let t0 = Instant::now();

    let state = match TcpStream::connect_timeout(&ip.to_socket_addr(port), timeout) {
        Ok(stream) => {
            let _ = stream.set_nodelay(true);
            PortState::Open
        }
        Err(e) => match e.kind() {
            ErrorKind::ConnectionRefused => PortState::Closed,
            ErrorKind::TimedOut => PortState::Filtered,
            ErrorKind::PermissionDenied => PortState::Filtered,
            _ => PortState::Error,
        },
    };

    if matches!(state, PortState::Open | PortState::Filtered) {
        em.send(Event::Port(PortResult {
            ip,
            port,
            state,
            latency_ms: match state {
                PortState::Open => Some(t0.elapsed().as_secs_f64() * 1000.0),
                _ => None,
            },
        }));
    }
}
