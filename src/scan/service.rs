//! 服务发现 —— 协议指纹识别 + 局域网广播服务发现。
//!
//! 两条腿：
//!
//! * **端口指纹**：对开放端口按内置签名表发起**协议感知**探针
//!   （HTTP HEAD / TLS ClientHello / Redis INFO / Memcached stats / RDP X.224 / SNMP GetRequest），
//!   提取产品名与版本；未收录的端口退化为通用 banner 抓取。
//! * **广播发现**：SSDP（UDP 1900，M-SEARCH）与 mDNS（UDP 5353，PTR 查询）
//!   用于发现 UPnP 设备、打印机、AirPlay、NAS 等自宣告服务。
//!   mDNS 查询置 QU 位，让应答走单播回到临时端口，避免占用 5353 端口。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};

use crate::core::addr::NetAddr;
use std::time::{Duration, Instant};

use crate::core::scheduler::{Emitter, Event};
use crate::core::types::*;

// ───────────────────────────── 签名表 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probe {
    /// 不做主动探针，仅报告端口约定服务
    None,
    /// 通用 banner 抓取
    Banner,
    Http,
    Tls,
    Redis,
    Memcached,
    Rdp,
    Snmp,
}

#[derive(Clone, Copy, Debug)]
pub struct Sig {
    pub port: u16,
    pub proto: Protocol,
    pub name: &'static str,
    pub probe: Probe,
}

const fn t(port: u16, name: &'static str, probe: Probe) -> Sig {
    Sig {
        port,
        proto: Protocol::Tcp,
        name,
        probe,
    }
}

const fn u(port: u16, name: &'static str, probe: Probe) -> Sig {
    Sig {
        port,
        proto: Protocol::Udp,
        name,
        probe,
    }
}

use Probe::{Banner, Http, Memcached, None as NoProbe, Rdp, Redis, Snmp, Tls};

pub static SIGNATURES: &[Sig] = &[
    t(21, "FTP", Banner),
    t(22, "SSH", Banner),
    t(23, "Telnet", Banner),
    t(25, "SMTP", Banner),
    t(53, "DNS", NoProbe),
    t(79, "Finger", Banner),
    t(80, "HTTP", Http),
    t(81, "HTTP", Http),
    t(88, "Kerberos", NoProbe),
    t(110, "POP3", Banner),
    t(111, "rpcbind", NoProbe),
    t(113, "Ident", Banner),
    t(119, "NNTP", Banner),
    t(135, "MSRPC", NoProbe),
    t(139, "NetBIOS-SSN", NoProbe),
    t(143, "IMAP", Banner),
    t(179, "BGP", Banner),
    t(389, "LDAP", NoProbe),
    t(443, "HTTPS", Tls),
    t(445, "SMB", NoProbe),
    t(464, "kpasswd", NoProbe),
    t(465, "SMTPS", Tls),
    t(515, "LPD", Banner),
    t(548, "AFP", Banner),
    t(554, "RTSP", Banner),
    t(587, "SMTP-Submission", Banner),
    t(631, "IPP", Http),
    t(636, "LDAPS", Tls),
    t(873, "Rsync", Banner),
    t(990, "FTPS", Tls),
    t(993, "IMAPS", Tls),
    t(995, "POP3S", Tls),
    t(1025, "NFS-or-IIS", Banner),
    t(1080, "SOCKS", Banner),
    t(1112, "ICP", Banner),
    t(1194, "OpenVPN", NoProbe),
    t(1433, "MSSQL", Banner),
    t(1521, "Oracle", Banner),
    t(1701, "L2TP", NoProbe),
    t(1720, "H.323", Banner),
    t(1723, "PPTP", Banner),
    t(1755, "MMS", Banner),
    t(1812, "RADIUS", NoProbe),
    t(1883, "MQTT", Banner),
    t(2049, "NFS", NoProbe),
    t(2181, "ZooKeeper", Banner),
    t(2222, "EtherNet/IP", Banner),
    t(2375, "Docker API", Http),
    t(2376, "Docker API (TLS)", Tls),
    t(2379, "etcd", Http),
    t(3000, "Web/Node", Http),
    t(3128, "Squid Proxy", Http),
    t(3260, "iSCSI", Banner),
    t(3306, "MySQL", Banner),
    t(3389, "RDP", Rdp),
    t(3690, "Subversion", Banner),
    t(4000, "ICP", Banner),
    t(4369, "Erlang EPMD", Banner),
    t(4443, "HTTPS-alt", Tls),
    t(5000, "UPnP/HTTP", Http),
    t(5060, "SIP", NoProbe),
    t(5222, "XMPP", Banner),
    t(5357, "WSDAPI", Http),
    t(5432, "PostgreSQL", NoProbe),
    t(5555, "ADB", Banner),
    t(5601, "Kibana", Http),
    t(5672, "RabbitMQ", Banner),
    t(5900, "VNC", Banner),
    t(5901, "VNC-1", Banner),
    t(5984, "CouchDB", Http),
    t(6000, "X11", Banner),
    t(6379, "Redis", Redis),
    t(6443, "Kubernetes API", Tls),
    t(6667, "IRC", Banner),
    t(7001, "WebLogic", Http),
    t(7070, "RealServer", Banner),
    t(8000, "HTTP-alt", Http),
    t(8006, "Proxmox VE", Http),
    t(8009, "AJP", Banner),
    t(8080, "HTTP-Proxy", Http),
    t(8081, "HTTP-alt", Http),
    t(8088, "HTTP-alt", Http),
    t(8090, "HTTP-alt", Http),
    t(8161, "ActiveMQ", Http),
    t(8180, "HTTP-alt", Http),
    t(8443, "HTTPS-alt", Tls),
    t(8888, "HTTP-alt", Http),
    t(9000, "HTTP-alt", Http),
    t(9042, "Cassandra", Banner),
    t(9090, "HTTP-alt", Http),
    t(9092, "Kafka", Banner),
    t(9200, "Elasticsearch", Http),
    t(9300, "ES Transport", Banner),
    t(9443, "HTTPS-alt", Tls),
    t(10000, "Webmin", Http),
    t(10250, "Kubelet", Http),
    t(11211, "Memcached", Memcached),
    t(15672, "RabbitMQ Mgmt", Http),
    t(27017, "MongoDB", NoProbe),
    t(50000, "SAP", Banner),
    t(50070, "Hadoop NameNode", Http),
    // UDP
    u(53, "DNS", NoProbe),
    u(123, "NTP", NoProbe),
    u(137, "NetBIOS-NS", NoProbe),
    u(138, "NetBIOS-DGM", NoProbe),
    u(161, "SNMP", Snmp),
    u(162, "SNMP Trap", NoProbe),
    u(500, "ISAKMP", NoProbe),
    u(514, "Syslog", NoProbe),
    u(623, "IPMI", NoProbe),
    u(1434, "MSSQL Browser", NoProbe),
    u(1900, "SSDP", NoProbe),
    u(4500, "IPsec NAT-T", NoProbe),
    u(5353, "mDNS", NoProbe),
];

/// 端口 → 约定服务名（导出报告与 UI 复用）。
pub fn port_name(port: u16) -> &'static str {
    SIGNATURES
        .iter()
        .find(|s| s.port == port && s.proto == Protocol::Tcp)
        .map(|s| s.name)
        .unwrap_or("未知")
}

// ───────────────────────────── 单端口探测 ─────────────────────────────

pub fn probe_one(ip: NetAddr, port: u16, st: &Settings, em: &Emitter) {
    if em.cancelled() {
        return;
    }
    let to = Duration::from_millis(st.service_timeout_ms.clamp(100, 10_000));
    let sig = SIGNATURES.iter().find(|s| s.port == port);

    // ── UDP 签名（SNMP）──
    if let Some(s) = sig {
        if s.proto == Protocol::Udp {
            if s.probe == Snmp {
                let mut info = base_info(ip, port, s.name, Protocol::Udp);
                snmp_probe(ip, &mut info, to);
                if !info.detail.is_empty() {
                    em.send(Event::Service(info));
                }
            }
            return;
        }
    }

    let (name, probe) = match sig {
        Some(s) => (s.name, s.probe),
        None => ("未知服务", Banner),
    };

    let mut stream = match TcpStream::connect_timeout(&ip.to_socket_addr(port), to) {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(to));
    let _ = stream.set_write_timeout(Some(to));

    let mut info = base_info(ip, port, name, Protocol::Tcp);
    match probe {
        Http => http_probe(&mut stream, &mut info),
        Tls => tls_probe(&mut stream, &mut info),
        Redis => redis_probe(&mut stream, &mut info),
        Memcached => memcached_probe(&mut stream, &mut info),
        Rdp => rdp_probe(&mut stream, &mut info),
        Banner => banner_probe(&mut stream, &mut info),
        NoProbe | Snmp => {}
    }
    em.send(Event::Service(info));
}

fn base_info(ip: NetAddr, port: u16, name: &str, protocol: Protocol) -> ServiceInfo {
    ServiceInfo {
        ip,
        port,
        protocol,
        name: name.to_string(),
        product: None,
        version: None,
        banner: None,
        detail: Vec::new(),
    }
}

// ───────────────────────────── 各协议探针 ─────────────────────────────

fn http_probe(s: &mut TcpStream, info: &mut ServiceInfo) {
    let host = info.ip.to_string();
    let req = format!(
        "HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetBox/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        APP_VERSION
    );
    if s.write_all(req.as_bytes()).is_err() {
        return;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    let deadline = Instant::now() + Duration::from_millis(1200);
    while out.len() < 4096 && Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&out).to_string();
    if text.trim().is_empty() {
        // 有些服务只接受 GET
        return;
    }
    let status = text.lines().next().unwrap_or("").trim().to_string();
    if !status.is_empty() {
        info.banner = Some(sanitize(&status, 120));
    }
    for line in text.lines() {
        let l = line.trim();
        let lower = l.to_lowercase();
        for key in ["server:", "x-powered-by:", "www-authenticate:", "location:", "x-frame-options:"] {
            if lower.starts_with(key) {
                let v = l[key.len()..].trim().to_string();
                match key {
                    "server:" => {
                        let (p, ver) = split_product_version(&v);
                        info.product.get_or_insert(p);
                        if info.version.is_none() {
                            info.version = ver;
                        }
                    }
                    _ => info.detail.push((key.trim_end_matches(':').to_string(), sanitize(&v, 60))),
                }
                break;
            }
        }
        // JSON 型 API（Elasticsearch / Docker / etcd）
        if lower.contains("\"number\"") || lower.contains("\"version\"") || lower.contains("\"apiversion\"") {
            if let Some(v) = extract_json_version(l) {
                info.version.get_or_insert(v);
            }
        }
    }
    if info.product.is_none() && info.banner.is_some() {
        info.product = Some("HTTP 服务".to_string());
    }
}

fn tls_probe(s: &mut TcpStream, info: &mut ServiceInfo) {
    // 最小 TLS 1.2 ClientHello（无 SNI，单套件），用于确认加密服务并取记录层版本
    const HELLO: [u8; 52] = [
        0x16, 0x03, 0x01, 0x00, 0x2F, 0x01, 0x00, 0x00, 0x2B, 0x03, 0x03, 0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x2F, 0x01, 0x00, 0x00, 0x00,
    ];
    if s.write_all(&HELLO).is_err() {
        return;
    }
    let mut buf = [0u8; 512];
    let n = match s.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => {
            info.product = Some("TLS 加密服务".to_string());
            info.detail.push(("说明".into(), "未收到握手响应（可能被中间设备拦截）".into()));
            return;
        }
    };
    match buf[0] {
        0x16 => {
            let ver = if n >= 3 {
                u16::from_be_bytes([buf[1], buf[2]])
            } else {
                0
            };
            info.product = Some("TLS 加密服务".to_string());
            info.detail
                .push(("加密".into(), format!("TLS 记录层 0x{ver:04X}（握手成功）")));
        }
        0x15 => {
            info.product = Some("TLS 加密服务".to_string());
            let (lvl, desc) = if n >= 7 {
                (buf[5], buf[6])
            } else {
                (0, 0)
            };
            let reason = match (lvl, desc) {
                (2, 40) => "handshake_failure（服务端拒绝该套件组合）",
                (2, 70) => "protocol_version（协议版本不匹配）",
                (2, 80) => "internal_error",
                _ => "服务端返回告警",
            };
            info.detail.push(("加密".into(), format!("TLS 告警：{reason}")));
        }
        _ => {
            info.banner = Some(sanitize(
                &String::from_utf8_lossy(&buf[..n.min(48)]).replace('\0', "."),
                80,
            ));
        }
    }
}

fn redis_probe(s: &mut TcpStream, info: &mut ServiceInfo) {
    if s.write_all(b"INFO server\r\n").is_err() {
        return;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    let deadline = Instant::now() + Duration::from_millis(900);
    while out.len() < 8192 && Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(2).any(|w| w == b"\r\n") && out.len() > 64 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&out).to_string();
    if text.contains("NOAUTH") {
        info.product = Some("Redis".to_string());
        info.detail.push(("认证".into(), "已启用密码保护（NOAUTH）".into()));
        return;
    }
    if text.contains("NOCOMMAND") {
        info.product = Some("Redis".to_string());
        info.detail.push(("说明".into(), "INFO 命令已被重命名或禁用".into()));
        return;
    }
    info.product = Some("Redis".to_string());
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("redis_version:") {
            info.version = Some(v.trim().to_string());
        }
        if let Some(v) = line.strip_prefix("os:") {
            info.detail.push(("运行系统".into(), sanitize(v, 40)));
        }
        if let Some(v) = line.strip_prefix("mode:") {
            info.detail.push(("模式".into(), sanitize(v, 20)));
        }
    }
    if info.version.is_none() {
        info.banner = Some(sanitize(&text, 100));
    }
}

fn memcached_probe(s: &mut TcpStream, info: &mut ServiceInfo) {
    if s.write_all(b"stats\r\n").is_err() {
        return;
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_millis(900);
    while out.len() < 8192 && Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.ends_with(b"END\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&out).to_string();
    if text.starts_with("ERROR") {
        info.product = Some("Memcached".to_string());
        info.detail.push(("说明".into(), "stats 命令被禁用".into()));
        return;
    }
    info.product = Some("Memcached".to_string());
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("STAT version ") {
            info.version = Some(v.trim().to_string());
        }
    }
}

fn rdp_probe(s: &mut TcpStream, info: &mut ServiceInfo) {
    // X.224 Connection Request + RDP Negotiation Request
    const CR: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    if s.write_all(&CR).is_err() {
        return;
    }
    let mut buf = [0u8; 512];
    let n = match s.read(&mut buf) {
        Ok(n) if n >= 11 => n,
        _ => return,
    };
    info.product = Some("Microsoft RDP".to_string());
    if buf[11] == 0xD0 {
        info.detail.push(("状态".into(), "X.224 连接确认，RDP 服务可用".into()));
    }
    if n >= 19 && buf[11] == 0x02 {
        let sel = u32::from_le_bytes([buf[15], buf[16], buf[17], buf[18]]);
        let label = match sel {
            0 => "标准 RDP 安全（无 TLS）",
            1 => "TLS 加密",
            2 => "CredSSP / NLA（网络级身份验证）",
            4 => "RDSTLS",
            8 => "CredSSP 扩展",
            _ => "未知协商结果",
        };
        info.detail.push(("安全层".into(), label.to_string()));
    }
}

fn banner_probe(s: &mut TcpStream, info: &mut ServiceInfo) {
    let mut buf = [0u8; 512];
    let mut n = match s.read(&mut buf) {
        Ok(n) => n,
        Err(_) => 0,
    };
    if n == 0 {
        // 部分服务需要客户端先开口
        let _ = s.write_all(b"\r\n");
        n = match s.read(&mut buf) {
            Ok(n) => n,
            Err(_) => 0,
        };
    }
    if n == 0 {
        info.detail.push(("说明".into(), "端口开放但服务端未主动发送 banner".into()));
        return;
    }
    let raw = String::from_utf8_lossy(&buf[..n]).to_string();
    let line = raw.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        return;
    }
    info.banner = Some(sanitize(line, 160));

    // SSH: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4
    if let Some(rest) = line.strip_prefix("SSH-") {
        if let Some(sw) = rest.split('-').nth(1) {
            let (p, v) = split_product_version(sw);
            info.product = Some(p);
            info.version = v;
        }
        return;
    }
    // MySQL: 首包含服务器版本，位于 5 字节包头之后的第一个 NUL 结尾字符串
    if info.name == "MySQL" && n > 5 {
        let tail = &buf[5..n];
        if let Some(end) = tail.iter().position(|b| *b == 0) {
            let v = String::from_utf8_lossy(&tail[..end]).to_string();
            let (p, ver) = split_product_version(&v);
            info.product = Some(if p.is_empty() { "MySQL".into() } else { p });
            info.version = ver.or(Some(v.clone()));
        }
        return;
    }
    let (p, v) = split_product_version(line);
    if !p.is_empty() {
        info.product = Some(p);
        info.version = v;
    }
}

fn snmp_probe(ip: NetAddr, info: &mut ServiceInfo, timeout: Duration) {
    // SNMPv1 GetRequest: sysDescr.0, community "public"
    const REQ: [u8; 40] = [
        0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, 0xA0, 0x19,
        0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08,
        0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
    ];
    const OID: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];

    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return,
    };
    if sock.set_read_timeout(Some(timeout)).is_err() {
        return;
    }
    if sock.send_to(&REQ, ip.to_socket_addr(161)).is_err() {
        return;
    }
    let mut buf = [0u8; 2048];
    let n = match sock.recv_from(&mut buf) {
        Ok((n, _)) if n > 0 => n,
        _ => return,
    };
    let resp = &buf[..n];

    // 定位 sysDescr 的 OCTET STRING
    if let Some(pos) = find_subslice(resp, &OID) {
        let mut p = pos + OID.len();
        if p + 1 < resp.len() && resp[p] == 0x04 {
            p += 1;
            let len = resp[p] as usize;
            p += 1;
            if p + len <= resp.len() {
                let descr = String::from_utf8_lossy(&resp[p..p + len]).to_string();
                info.product = Some(vendor_from_descr(&descr));
                info.version = Some(sanitize(&descr, 80));
            }
        }
    }
    info.detail.push(("SNMP".into(), "响应 public 团体名（存在弱配置风险）".into()));
}

fn vendor_from_descr(d: &str) -> String {
    let l = d.to_lowercase();
    if l.contains("cisco") {
        "Cisco 网络设备".into()
    } else if l.contains("huawei") || l.contains("vrp") {
        "华为网络设备".into()
    } else if l.contains("h3c") || l.contains("comware") {
        "H3C 网络设备".into()
    } else if l.contains("ruijie") || l.contains("rgos") {
        "锐捷网络设备".into()
    } else if l.contains("linux") {
        "Linux 主机 (net-snmp)".into()
    } else if l.contains("windows") {
        "Windows 主机".into()
    } else if l.contains("printer") || l.contains("jetdirect") {
        "网络打印机".into()
    } else {
        "SNMP 设备".into()
    }
}

// ═════════════════════ 局域网广播服务发现 ═════════════════════

pub fn lan_discovery(st: &Settings, em: &Emitter) {
    let budget = Duration::from_millis((st.service_timeout_ms * 3).clamp(1500, 6000));

    if em.cancelled() {
        return;
    }
    em.info("SSDP", "发送 M-SEARCH 多播查询（239.255.255.250:1900）");
    ssdp_discover(em, budget);

    if em.cancelled() {
        return;
    }
    em.info("mDNS", "发送 PTR 查询（224.0.0.251:5353，QU 单播应答）");
    mdns_discover(em, budget);
}

fn ssdp_discover(em: &Emitter, budget: Duration) {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            em.warn("SSDP", format!("无法创建 UDP 套接字：{e}"));
            return;
        }
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
    let req = "M-SEARCH * HTTP/1.1\r\n\
               HOST: 239.255.255.250:1900\r\n\
               MAN: \"ssdp:discover\"\r\n\
               MX: 2\r\n\
               ST: ssdp:all\r\n\
               USER-AGENT: NetBox\r\n\r\n";
    let dst = SocketAddr::from(([239, 255, 255, 250], 1900));
    for _ in 0..2 {
        let _ = sock.send_to(req.as_bytes(), dst);
    }

    let deadline = Instant::now() + budget;
    let mut seen: HashMap<String, ()> = HashMap::new();
    let mut count = 0usize;
    let mut buf = [0u8; 4096];

    while Instant::now() < deadline && count < 64 && !em.cancelled() {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let usn = header_value(&text, "USN").unwrap_or_default();
                let st_v = header_value(&text, "ST").unwrap_or_else(|| "ssdp:all".into());
                let loc = header_value(&text, "LOCATION").unwrap_or_default();
                let server = header_value(&text, "SERVER").unwrap_or_default();
                let key = format!("{}|{}", from.ip(), usn);
                if seen.insert(key, ()).is_some() {
                    continue;
                }
                count += 1;
                let (product, version) = split_product_version(&server);
                let mut detail = Vec::new();
                if !loc.is_empty() {
                    detail.push(("位置".to_string(), sanitize(&loc, 90)));
                }
                detail.push(("类型".to_string(), sanitize(&st_v, 60)));
                if !usn.is_empty() {
                    detail.push(("USN".to_string(), sanitize(&usn, 60)));
                }
                em.send(Event::Service(ServiceInfo {
                    // 双栈：直接由套接字地址还原，IPv6 的作用域也一并保留
                    ip: NetAddr::from_socket_addr(from),
                    port: from.port(),
                    protocol: Protocol::Udp,
                    name: "SSDP / UPnP 设备".to_string(),
                    product: Some(if product.is_empty() {
                        "UPnP 设备".to_string()
                    } else {
                        product
                    }),
                    version,
                    banner: if server.is_empty() {
                        None
                    } else {
                        Some(sanitize(&server, 100))
                    },
                    detail,
                }));
            }
            Err(_) => continue,
        }
    }
    if count == 0 {
        em.warn("SSDP", "未收到应答（网络可能禁止多播或本机不在该广播域）");
    } else {
        em.ok("SSDP", format!("发现 {count} 个 SSDP/UPnP 端点"));
    }
}

fn header_value(text: &str, key: &str) -> Option<String> {
    let k = format!("{}:", key.to_lowercase());
    for line in text.lines() {
        let l = line.trim();
        if l.to_lowercase().starts_with(&k) {
            return Some(l[k.len()..].trim().to_string());
        }
    }
    None
}

fn mdns_discover(em: &Emitter, budget: Duration) {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            em.warn("mDNS", format!("无法创建 UDP 套接字：{e}"));
            return;
        }
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));

    let services = [
        "_services._dns-sd._udp.local",
        "_http._tcp.local",
        "_https._tcp.local",
        "_smb._tcp.local",
        "_afpovertcp._tcp.local",
        "_rdp._tcp.local",
        "_ssh._tcp.local",
        "_ipp._tcp.local",
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_printer._tcp.local",
        "_workstation._tcp.local",
    ];

    let dst = SocketAddr::from(([224, 0, 0, 251], 5353));
    for svc in services {
        let q = build_mdns_query(svc);
        let _ = sock.send_to(&q, dst);
    }

    let deadline = Instant::now() + budget;
    let mut seen: HashMap<String, ()> = HashMap::new();
    let mut count = 0usize;
    let mut buf = [0u8; 4096];

    while Instant::now() < deadline && count < 128 && !em.cancelled() {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                // 双栈：由套接字地址还原（IPv6 的作用域一并保留）
                let ip = NetAddr::from_socket_addr(from);
                for found in parse_mdns_response(&buf[..n]) {
                    let key = format!("{ip}|{}", found.instance);
                    if seen.insert(key, ()).is_some() {
                        continue;
                    }
                    count += 1;
                    let mut detail = Vec::new();
                    if let Some(h) = &found.host {
                        detail.push(("主机".to_string(), sanitize(h, 60)));
                    }
                    for t in &found.txt {
                        if let Some((k, v)) = t.split_once('=') {
                            if k.eq_ignore_ascii_case("model")
                                || k.eq_ignore_ascii_case("ty")
                                || k.eq_ignore_ascii_case("md")
                                || k.eq_ignore_ascii_case("product")
                            {
                                detail.push((k.to_string(), sanitize(v, 50)));
                            }
                        }
                    }
                    em.send(Event::Service(ServiceInfo {
                        ip,
                        port: found.port.unwrap_or(0),
                        protocol: Protocol::Udp,
                        name: format!("mDNS {}", found.service_type.trim_end_matches('.')),
                        product: Some(sanitize(&found.instance, 60)),
                        version: None,
                        banner: None,
                        detail,
                    }));
                }
            }
            Err(_) => continue,
        }
    }
    if count == 0 {
        em.warn("mDNS", "未收到应答（网络可能禁止多播）");
    } else {
        em.ok("mDNS", format!("发现 {count} 个 mDNS 服务实例"));
    }
}

fn build_mdns_query(name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&[0x00, 0x00]); // ID = 0（mDNS）
    q.extend_from_slice(&[0x00, 0x00]); // Flags
    q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    q.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    q.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    q.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        // 超长标签截断，避免构造非法报文
        let l = label.len().min(63);
        q.push(l as u8);
        q.extend_from_slice(&label.as_bytes()[..l]);
    }
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR
    q.extend_from_slice(&[0x80, 0x01]); // QCLASS = IN + QU（请求单播应答）
    q
}

struct MdnsFound {
    instance: String,
    service_type: String,
    host: Option<String>,
    port: Option<u16>,
    txt: Vec<String>,
}

fn parse_mdns_response(buf: &[u8]) -> Vec<MdnsFound> {
    let mut out: Vec<MdnsFound> = Vec::new();
    if buf.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;

    // 跳过 question
    for _ in 0..qd {
        match dns_name(buf, pos) {
            Some((_, next)) => pos = next + 4,
            None => return out,
        }
        if pos > buf.len() {
            return out;
        }
    }

    // 收集 SRV / TXT / PTR
    let mut srvs: HashMap<String, (u16, String)> = HashMap::new();
    let mut txts: HashMap<String, Vec<String>> = HashMap::new();

    for _ in 0..an {
        if pos >= buf.len() {
            break;
        }
        let (name, next) = match dns_name(buf, pos) {
            Some(v) => v,
            None => break,
        };
        pos = next;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        let rdata = &buf[pos..pos + rdlen];
        pos += rdlen;

        match rtype {
            12 => {
                // PTR
                if let Some((target, _)) = dns_name(buf, pos - rdlen) {
                    out.push(MdnsFound {
                        instance: target.trim_end_matches('.').to_string(),
                        service_type: name.trim_end_matches('.').to_string(),
                        host: None,
                        port: None,
                        txt: Vec::new(),
                    });
                }
            }
            33 => {
                // SRV: priority(2) weight(2) port(2) target
                if rdlen >= 6 {
                    let port = u16::from_be_bytes([rdata[2], rdata[3]]);
                    if let Some((target, _)) = dns_name(buf, pos - rdlen + 6) {
                        srvs.insert(name.trim_end_matches('.').to_string(), (port, target));
                    }
                }
            }
            16 => {
                // TXT
                let mut list = Vec::new();
                let mut i = 0usize;
                while i < rdata.len() {
                    let l = rdata[i] as usize;
                    i += 1;
                    if i + l > rdata.len() {
                        break;
                    }
                    list.push(String::from_utf8_lossy(&rdata[i..i + l]).to_string());
                    i += l;
                }
                txts.insert(name.trim_end_matches('.').to_string(), list);
            }
            _ => {}
        }
    }

    for item in out.iter_mut() {
        if let Some((port, host)) = srvs.get(&item.instance) {
            item.port = Some(*port);
            item.host = Some(host.trim_end_matches('.').to_string());
        }
        if let Some(t) = txts.get(&item.instance) {
            item.txt = t.clone();
        }
    }
    out.truncate(64);
    out
}

/// 解析 DNS 名称（支持压缩指针）。返回 (名称, 原始流中名称之后的偏移)。
fn dns_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end = start;
    let mut jumped = false;
    let mut hops = 0usize;

    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(buf[pos + 1]);
            if !jumped {
                end = pos + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 32 || ptr >= buf.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        let l = usize::from(len);
        if pos + 1 + l > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + l]).to_string());
        if !jumped {
            end = pos + 1 + l;
        }
        pos += 1 + l;
    }
    Some((labels.join("."), end))
}

// ───────────────────────────── 文本工具 ─────────────────────────────

/// 压成单行、剔除控制字符并限长，保证 UI/报告不会被打断。
pub fn sanitize(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    let mut last_space = false;
    for ch in s.chars() {
        if out.chars().count() >= max {
            out.push('~');
            break;
        }
        if ch.is_control() || ch == '\u{FEFF}' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if ch == ' ' || ch == '\t' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        out.push(ch);
        last_space = false;
    }
    out.trim().to_string()
}

/// 从形如 `nginx/1.24.0`、`OpenSSH 8.9p1`、`Apache/2.4.57 (Ubuntu)` 的串里拆分产品与版本。
fn split_product_version(s: &str) -> (String, Option<String>) {
    let s = s.trim();
    if s.is_empty() {
        return (String::new(), None);
    }
    let cut = s.find(['/', ' ']).unwrap_or(s.len());
    let product = s[..cut].trim().to_string();
    let rest = s[cut..].trim_start_matches(['/', ' ']).trim();
    let version = rest
        .split([' ', '(', ','])
        .next()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && v.chars().any(|c| c.is_ascii_digit()));
    (product, version)
}

fn extract_json_version(line: &str) -> Option<String> {
    for key in ["\"number\"", "\"Version\"", "\"version\"", "\"ApiVersion\""] {
        if let Some(i) = line.find(key) {
            let tail = &line[i + key.len()..];
            if let Some(vstart) = tail.find(':') {
                let v = tail[vstart + 1..]
                    .split([',', '}', '\n'])
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .trim();
                if !v.is_empty() && v.len() < 40 {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}
