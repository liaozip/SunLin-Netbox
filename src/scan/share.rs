//! 共享发现 —— NetBIOS 名称服务 + SMB2 协商指纹 + 可选共享枚举。
//!
//! 三层递进，全部免提权：
//!
//! 1. **NBSTAT（UDP 137）**：拿到 NetBIOS 计算机名、工作组/域，以及网卡 MAC。
//!    这是局域网主机画像里性价比最高的一次往返。
//! 2. **SMB2 NEGOTIATE（TCP 445，回退 139）**：拿到服务端支持的方言、是否强制签名、
//!    服务端 GUID —— 用于判断 SMB 版本与安全基线。
//! 3. **共享枚举**：仅在检测到 SMB 服务后触发，调用系统工具
//!    （Windows `net view`、Unix `smbclient`）按**当前凭据**枚举。
//!    匿名枚举在 SMB2/3 默认策略下普遍被禁用，因此**枚举失败属正常现象**，
//!    本模块会如实记录原因而非伪造结果。

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};

use crate::core::addr::NetAddr;
use std::time::{Duration, Instant};

use crate::core::scheduler::{Emitter, Event};
use crate::core::types::*;

const NBNS_PORT: u16 = 137;
const SMB_PORTS: [u16; 2] = [445, 139];

// ───────────────────────────── 入口 ─────────────────────────────

pub fn scan_host(ip: NetAddr, st: &Settings, em: &Emitter) {
    if em.cancelled() {
        return;
    }
    let to = Duration::from_millis(st.service_timeout_ms.clamp(200, 5000));
    let mut info = ShareInfo::new(ip);

    // ── 1. NetBIOS 名称服务 ──
    match nbstat(ip, to) {
        Some(nb) => {
            info.netbios = nb.computer;
            info.workgroup = nb.workgroup;
            info.netbios_mac = nb.mac;
        }
        None => info
            .notes
            .push("NetBIOS(137) 无响应：目标可能已禁用 NetBIOS 或跨三层网段".to_string()),
    }

    // ── 2. SMB2 协商指纹 ──
    for p in SMB_PORTS {
        if em.cancelled() {
            break;
        }
        if let Some(smb) = smb2_negotiate(ip, p, to) {
            info.smb = Some(smb);
            break;
        }
    }
    if info.smb.is_none() {
        info.notes.push("未在 445/139 上检测到可用的 SMB 服务".to_string());
    }

    // ── 3. 共享枚举（仅在确认存在 SMB 服务时） ──
    if info.smb.is_some() {
        let (items, raw, notes) = enumerate_shares(ip);
        info.shares = items;
        info.enum_output = raw;
        info.notes.extend(notes);
    }

    if info.smb.is_some() || info.netbios.is_some() {
        em.ok(
            "SMB",
            format!(
                "{} · 名称 {} · 工作组 {}",
                ip,
                info.netbios.as_deref().unwrap_or("-"),
                info.workgroup.as_deref().unwrap_or("-")
            ),
        );
    }
    em.send(Event::Share(info));
}

// ═════════════════════ NetBIOS 名称服务 (NBSTAT) ═════════════════════

struct Nbstat {
    computer: Option<String>,
    workgroup: Option<String>,
    mac: Option<String>,
}

fn nbstat(ip: NetAddr, timeout: Duration) -> Option<Nbstat> {
    // NBSTAT 查询名固定为 '*' + 15 个 0x00，按半字节编码成 32 字节
    let mut name16 = [0u8; 16];
    name16[0] = b'*';

    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&[0x12, 0x34]); // Transaction ID
    q.extend_from_slice(&[0x00, 0x00]); // Flags: 标准查询
    q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    q.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    q.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    q.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    q.push(0x20); // 名称长度（32 字节）
    for b in name16 {
        q.push(b'A' + (b >> 4));
        q.push(b'A' + (b & 0x0F));
    }
    q.push(0x00); // 名称结束
    q.extend_from_slice(&[0x00, 0x21]); // QTYPE = NBSTAT
    q.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;

    for _ in 0..2 {
        if sock.send_to(&q, ip.to_socket_addr(NBNS_PORT)).is_err() {
            continue;
        }
        let mut buf = [0u8; 1024];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                if let Some(v) = parse_nbstat(&buf[..n]) {
                    return Some(v);
                }
            }
            Err(_) => continue,
        }
    }
    None
}

fn parse_nbstat(buf: &[u8]) -> Option<Nbstat> {
    if buf.len() < 12 + 37 + 43 {
        return None;
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if ancount == 0 {
        return None;
    }

    // 跳过 question（1 + 32 + 4）与 answer 的 name/type/class/ttl/rdlength（33 + 2 + 2 + 4 + 2）
    let rdata = 12 + 37 + 43;
    if rdata >= buf.len() {
        return None;
    }
    let num_names = buf[rdata] as usize;
    if num_names == 0 || num_names > 64 {
        return None;
    }
    let names_start = rdata + 1;
    let mac_start = names_start + num_names * 18;
    if mac_start + 6 > buf.len() {
        return None;
    }

    let mut computer = None;
    let mut workgroup = None;

    for i in 0..num_names {
        let off = names_start + i * 18;
        if off + 18 > buf.len() {
            break;
        }
        let raw = &buf[off..off + 15];
        let suffix = buf[off + 15];
        let flags = u16::from_be_bytes([buf[off + 16], buf[off + 17]]);
        let is_group = flags & 0x8000 != 0;

        let name: String = raw
            .iter()
            .take_while(|b| **b != 0 && **b != b' ')
            .map(|b| *b as char)
            .collect();
        if name.is_empty() || name == "*" {
            continue;
        }

        // 0x00 = 工作站/域 名，0x20 = 文件服务
        if (suffix == 0x00 || suffix == 0x20) && !is_group && computer.is_none() {
            computer = Some(name);
        } else if suffix == 0x00 && is_group && workgroup.is_none() {
            workgroup = Some(name);
        }
    }

    let mac = Some(
        buf[mac_start..mac_start + 6]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
    .filter(|m| m != "00:00:00:00:00:00");

    if computer.is_none() && workgroup.is_none() {
        return None;
    }
    Some(Nbstat {
        computer,
        workgroup,
        mac,
    })
}

// ═════════════════════ SMB2 NEGOTIATE ═════════════════════

fn smb2_negotiate(ip: NetAddr, port: u16, timeout: Duration) -> Option<SmbInfo> {
    let dialects: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];

    let mut body = Vec::with_capacity(36 + dialects.len() * 2);
    body.extend_from_slice(&36u16.to_le_bytes()); // StructureSize
    body.extend_from_slice(&(dialects.len() as u16).to_le_bytes()); // DialectCount
    body.extend_from_slice(&1u16.to_le_bytes()); // SecurityMode: 允许签名
    body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    body.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    body.extend_from_slice(&[0u8; 16]); // ClientGuid
    body.extend_from_slice(&[0u8; 8]); // ClientStartTime / NegotiateContextOffset
    for d in dialects {
        body.extend_from_slice(&d.to_le_bytes());
    }

    let mut pkt = Vec::with_capacity(64 + body.len());
    pkt.extend_from_slice(&[0xFE, b'S', b'M', b'B']); // ProtocolId
    pkt.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    pkt.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Status / ChannelSequence
    pkt.extend_from_slice(&0u16.to_le_bytes()); // Command = NEGOTIATE
    pkt.extend_from_slice(&1u16.to_le_bytes()); // CreditRequest
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Flags
    pkt.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
    pkt.extend_from_slice(&0u64.to_le_bytes()); // MessageId
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Reserved (ProcessId)
    pkt.extend_from_slice(&0u32.to_le_bytes()); // TreeId
    pkt.extend_from_slice(&0u64.to_le_bytes()); // SessionId
    pkt.extend_from_slice(&[0u8; 16]); // Signature
    pkt.extend_from_slice(&body);

    // NetBIOS Session Service 头（0x00 + 3 字节大端长度）
    let mut wire = Vec::with_capacity(4 + pkt.len());
    wire.push(0x00);
    let len = pkt.len() as u32;
    wire.push(((len >> 16) & 0xFF) as u8);
    wire.push(((len >> 8) & 0xFF) as u8);
    wire.push((len & 0xFF) as u8);
    wire.extend_from_slice(&pkt);

    let mut stream = TcpStream::connect_timeout(&ip.to_socket_addr(port), timeout).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream.write_all(&wire).ok()?;

    let mut resp = vec![0u8; 1024];
    let mut filled = 0usize;
    let deadline = Instant::now() + timeout;
    while filled < 92 && Instant::now() < deadline {
        match stream.read(&mut resp[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => break,
        }
    }
    if filled < 92 {
        return None;
    }
    parse_negotiate(&resp[..filled], port)
}

fn parse_negotiate(buf: &[u8], port: u16) -> Option<SmbInfo> {
    if buf.len() < 4 + 64 + 8 {
        return None;
    }
    let b = &buf[4..]; // 剥掉 NetBIOS 会话头
    if b[0] != 0xFE || b[1] != b'S' || b[2] != b'M' || b[3] != b'B' {
        return None;
    }
    let status = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    if status != 0 {
        return None;
    }
    let command = u16::from_le_bytes([b[12], b[13]]);
    if command != 0 {
        return None;
    }

    let body = &b[64..];
    if body.len() < 8 {
        return None;
    }
    let security_mode = u16::from_le_bytes([body[2], body[3]]);
    let dialect = u16::from_le_bytes([body[4], body[5]]);
    let guid = if body.len() >= 24 {
        Some(format_guid(&body[8..24]))
    } else {
        None
    };

    Some(SmbInfo {
        ports: vec![port],
        dialects: vec![dialect_name(dialect).to_string()],
        signing: Some(security_mode & 0x0002 != 0),
        server_guid: guid,
    })
}

fn dialect_name(d: u16) -> &'static str {
    match d {
        0x0202 => "SMB 2.0.2",
        0x0210 => "SMB 2.1",
        0x0300 => "SMB 3.0",
        0x0302 => "SMB 3.0.2",
        0x0311 => "SMB 3.1.1",
        0x02FF => "SMB 2.0 (wildcard)",
        0x0200 => "SMB 2.0",
        0x0310 => "SMB 3.1.0",
        _ => "未知方言",
    }
}

fn format_guid(g: &[u8]) -> String {
    if g.len() < 16 {
        return String::new();
    }
    // GUID 前 3 段为小端
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

// ═════════════════════ 共享枚举 ═════════════════════

fn enumerate_shares(ip: NetAddr) -> (Vec<ShareItem>, Option<String>, Vec<String>) {
    let mut notes = Vec::new();

    if cfg!(windows) {
        let target = format!("\\\\{ip}");
        match crate::sys::run_capture_timeout("net", &["view", &target, "/all"], 8000) {
            Some(out) if !out.trim().is_empty() => {
                let items = parse_net_view(&out);
                if items.is_empty() {
                    notes.push(
                        "`net view` 未返回共享项：目标可能禁用匿名枚举、或当前凭据无权限"
                            .to_string(),
                    );
                } else {
                    notes.push(format!("经 `net view` 枚举到 {} 个共享", items.len()));
                }
                let low = out.to_lowercase();
                if low.contains("access is denied") || out.contains("拒绝访问") || out.contains("系统发生 5") {
                    notes.push("系统返回：拒绝访问（需要目标主机凭据）".to_string());
                }
                (items, Some(out.trim().to_string()), notes)
            }
            _ => {
                notes.push("`net view` 执行失败或无输出".to_string());
                (Vec::new(), None, notes)
            }
        }
    } else {
        let ip_s = ip.to_string();
        let out = crate::sys::run_capture_timeout("smbclient", &["-L", &ip_s, "-N", "-g"], 8000)
            .or_else(|| crate::sys::run_capture_timeout("smbclient", &["-L", &ip_s, "-N"], 8000));
        match out {
            Some(o) if !o.trim().is_empty() => {
                let items = parse_smbclient(&o);
                if items.is_empty() {
                    notes.push("smbclient 未枚举到共享（匿名访问通常被服务端拒绝）".to_string());
                }
                (items, Some(o.trim().to_string()), notes)
            }
            _ => {
                notes.push("未找到 smbclient 命令，跳过共享枚举（可安装 samba-client 后重试）".to_string());
                (Vec::new(), None, notes)
            }
        }
    }
}

/// 解析 Windows `net view` 输出：以**分隔线**切分，不依赖本地化的表头文字。
fn parse_net_view(out: &str) -> Vec<ShareItem> {
    let mut items = Vec::new();
    let mut after_sep = false;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let dash_ratio = t.chars().filter(|c| *c == '-').count() as f32 / t.chars().count() as f32;
        if dash_ratio > 0.6 {
            after_sep = true;
            continue;
        }
        if !after_sep {
            continue;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        // 跳过统计性结尾行（如「命令成功完成」）
        if f.len() < 2 || f[0].chars().all(|c| !c.is_ascii_alphanumeric()) {
            continue;
        }
        let remark = if f.len() > 2 { f[2..].join(" ") } else { String::new() };
        items.push(ShareItem {
            name: f[0].to_string(),
            kind: f[1].to_string(),
            remark,
        });
    }
    items
}

/// 解析 `smbclient -g` 的 `Disk|名称|备注` 格式，兼容非 -g 的人类可读格式。
fn parse_smbclient(out: &str) -> Vec<ShareItem> {
    let mut items = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        if t.contains('|') {
            let f: Vec<&str> = t.split('|').collect();
            if f.len() >= 2 && (f[0].eq_ignore_ascii_case("Disk") || f[0].eq_ignore_ascii_case("IPC") || f[0].eq_ignore_ascii_case("Printer")) {
                items.push(ShareItem {
                    name: f[1].to_string(),
                    kind: f[0].to_string(),
                    remark: f.get(2).map(|s| s.to_string()).unwrap_or_default(),
                });
            }
            continue;
        }
        // 人类可读格式：名称  类型  备注
        if t.starts_with("Sharename") || t.starts_with("---------") || t.starts_with("Server") {
            continue;
        }
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() >= 2 && (f[1].eq_ignore_ascii_case("Disk") || f[1].eq_ignore_ascii_case("IPC") || f[1].eq_ignore_ascii_case("Printer")) {
            items.push(ShareItem {
                name: f[0].to_string(),
                kind: f[1].to_string(),
                remark: if f.len() > 2 { f[2..].join(" ") } else { String::new() },
            });
        }
    }
    items
}
