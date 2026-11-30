//! SSH 传输层 —— 版本交换、算法协商、密钥交换与加密记录层（RFC 4253）。
//!
//! # 支持的算法（刻意最小集）
//!
//! * 密钥交换：`curve25519-sha256`（RFC 8731）。这是现代 OpenSSH 的默认首选，
//!   实现只需一次 X25519 标量乘，没有 DH 大数运算的额外代码量 ——
//!   而"少写一段大数运算"直接等于"少一类出错可能"。
//! * 主机密钥：`ssh-ed25519`（RFC 8709）。
//! * 加密：`aes128/192/256-ctr`（RFC 4344）。
//! * 完整性：`hmac-sha2-256/512-etm@openssh.com`（RFC 6668 + OpenSSH ETM 扩展）。
//!   **只实现 `-etm` 变体**：先验 MAC 再解密，天然免疫"利用解密副作用"的攻击，
//!   且现代服务端（OpenSSH ≥ 6.6）默认全部启用。若对端不支持，会明确报错，
//!   而不是静默降级到较弱的非 ETM 模式。
//! * 压缩：`none`。
//!
//! # ETM 的报文结构与 MAC 覆盖范围
//!
//! ```text
//!   [packet_length(4) | padding_length(1) | payload | padding]  ← 整体加密
//!   [mac(16 或 32)]                                            ← 明文附在密文之后
//! ```
//! ETM 的 MAC 覆盖 `seq || packet_length || payload` —— **不含填充**。
//! 这是与老式（非 ETM）最容易搞混的一点：老式做法是 MAC 整个明文包。
//! 搞错的后果不是"不安全"，而是**每一包都校验失败**，会话在第 3 个包就崩。

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::core::addr::NetAddr;
use crate::core::crypto::aes::AesCtr;
use crate::core::crypto::ed25519;
use crate::core::crypto::hmac::{ct_eq, hmac_sha256, hmac_sha512};
use crate::core::crypto::sha2::Sha256;
use crate::core::crypto::x25519;

use super::wire::{Reader, Writer};
use super::{rand, SshError, CLIENT_IDENT, MSG_KEX_ECDH_INIT, MSG_KEX_ECDH_REPLY, MSG_KEXINIT, MSG_NEWKEYS};

/// 单包上限（RFC 4253 建议 35000；这里放宽到 256 KiB 以容纳大 banner 与长输出）。
const MAX_PACKET: usize = 256 * 1024;

/// 加密算法实例。
#[derive(Clone)]
pub enum Cipher {
    /// AES-CTR。三种密钥长度共用同一实现，区别只在密钥长度。
    AesCtr(AesCtr),
}

impl Cipher {
    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Cipher::AesCtr(c) => c.apply(data),
        }
    }
}

/// MAC 算法名（同时决定输出长度）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MacAlg {
    HmacSha2_256,
    HmacSha2_512,
}

impl MacAlg {
    fn len(self) -> usize {
        match self {
            MacAlg::HmacSha2_256 => 32,
            MacAlg::HmacSha2_512 => 64,
        }
    }

    fn compute(self, key: &[u8], seq: u32, data: &[u8]) -> Vec<u8> {
        // 逐包新建 HMAC 对象：HMAC 的 ipad 状态与 key 绑定，复用需要 clone，
        // 而在 SSH 的包速率下"重建开销"完全可以忽略，换来的是无状态的清晰代码。
        let mut msg = Vec::with_capacity(4 + data.len());
        msg.extend_from_slice(&seq.to_be_bytes());
        msg.extend_from_slice(data);
        match self {
            MacAlg::HmacSha2_256 => hmac_sha256(key, &msg).to_vec(),
            MacAlg::HmacSha2_512 => hmac_sha512(key, &msg).to_vec(),
        }
    }
}

/// 协商结果。
#[derive(Clone, Debug)]
struct Negotiated {
    kex: String,
    host_key: String,
    cipher_c2s: String,
    cipher_s2c: String,
    mac_c2s: MacAlg,
    mac_s2c: MacAlg,
}

/// 传输层会话。
pub struct Transport {
    stream: TcpStream,
    /// 本端版本串（不含 CRLF）
    client_ident: String,
    /// 对端版本串（不含 CRLF）
    server_ident: String,
    /// 会话标识（首次 KEX 的 H，后续永不改变）
    session_id: Vec<u8>,
    out_cipher: Option<Cipher>,
    out_mac: Option<(MacAlg, Vec<u8>)>,
    out_seq: u32,
    in_cipher: Option<Cipher>,
    in_mac: Option<(MacAlg, Vec<u8>)>,
    in_seq: u32,
}

impl Transport {
    /// 建立 TCP 连接。不在此处发任何 SSH 数据，便于调用方决定超时与日志时机。
    pub fn connect(host: NetAddr, port: u16, timeout: Duration) -> Result<Transport, SshError> {
        let stream = TcpStream::connect_timeout(&host.to_socket_addr(port), timeout)?;
        // 交互式会话：禁用 Nagle，否则每个按键要等一个 ACK 往返
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(10_000)));
        Ok(Transport {
            stream,
            client_ident: CLIENT_IDENT.to_string(),
            server_ident: String::new(),
            session_id: Vec::new(),
            out_cipher: None,
            out_mac: None,
            out_seq: 0,
            in_cipher: None,
            in_mac: None,
            in_seq: 0,
        })
    }

    pub fn set_read_timeout(&self, d: Option<Duration>) {
        let _ = self.stream.set_read_timeout(d);
    }

    /// 完整握手：版本交换 → KEXINIT → 密钥交换 → 主机密钥验签 → NEWKEYS。
    ///
    /// `on_host_key` 收到 `(算法名, 指纹)`，返回 `Ok(true)` 表示接受。
    /// 指纹校验**必须在回调里完成**：本层不做 TOFU 策略判断，
    /// 那是 `known_hosts` 与界面层的事 —— 分层清晰，也让本层可被独立测试。
    pub fn handshake(
        &mut self,
        on_host_key: &mut dyn FnMut(&str, &str) -> Result<bool, SshError>,
    ) -> Result<(), SshError> {
        // 握手（以及其后的认证）阶段放宽读超时。
        //
        // 为什么要动它：`connect` 把读超时设成 500ms 是为了**会话期**能及时响应
        // 取消与输入；但握手时这个窗口太短 —— 跨境或拥塞链路上单次读超时是常态，
        // 一旦把它当失败，握手会在网络稍慢时直接崩掉。实测出现过
        // `✘ 握手失败：网络错误：WouldBlock`。会话数据泵开始前会再调回短超时
        // （见 `client::run`），因此这里放开不会影响取消的及时性。
        self.set_read_timeout(Some(Duration::from_secs(20)));

        self.exchange_ident()?;

        // ── KEXINIT 交换 ──
        let client_kexinit = build_kexinit();
        self.write_packet(&client_kexinit)?;
        let server_kexinit = self.read_packet()?;
        if server_kexinit.first().copied() != Some(MSG_KEXINIT) {
            return Err(SshError::Protocol(format!(
                "期待 KEXINIT(20)，收到 {}",
                server_kexinit.first().copied().unwrap_or(0)
            )));
        }
        let neg = negotiate(&client_kexinit, &server_kexinit)?;

        // ── curve25519-sha256 密钥交换 ──
        let priv_eph = rand::bytes(32)?;
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&priv_eph);
        let pub_eph = x25519::x25519_base(&sk);

        let mut w = Writer::new_msg(MSG_KEX_ECDH_INIT);
        w.string(&pub_eph);
        self.write_packet(w.as_slice())?;

        let reply = self.read_packet()?;

        // 临时诊断（`NETBOX_SSH_DIAG=1` 时启用）：取出客户端临时私钥与对端 REPLY 的
        // 原始字节，以便用**完全独立的实现**（Node/OpenSSL）把 X25519 → H → 验签
        // 整条链路重算一遍，从而判断偏差发生在哪一层。
        //
        // 这些是每次连接随机生成、随会话作废的**临时**密钥材料，不是用户身份凭据；
        // 且仅在显式设置环境变量时输出，定位结束后即会移除。
        if std::env::var("NETBOX_SSH_DIAG").is_ok() {
            let hx = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
            eprintln!("DIAG SK    = {}", hx(&sk));
            eprintln!("DIAG REPLY = {}", hx(&reply));
        }
        let mut r = Reader::new(&reply);
        let msg = r.byte()?;
        if msg != MSG_KEX_ECDH_REPLY {
            return Err(SshError::Protocol(format!(
                "期待 KEX_ECDH_REPLY(31)，收到 {msg}"
            )));
        }
        let host_key_blob = r.string()?.to_vec();
        let server_pub = r.string()?.to_vec();
        let signature = r.string()?.to_vec();

        if server_pub.len() != 32 {
            return Err(SshError::Protocol(format!(
                "服务端临时公钥长度异常：{} 字节",
                server_pub.len()
            )));
        }
        let mut sp = [0u8; 32];
        sp.copy_from_slice(&server_pub);
        let shared = x25519::x25519(&sk, &sp);

        // ── K 的编码：**不**做字节序反转 ──
        //
        // 这里极易想当然地"反转一次"。RFC 8731 §3.1 把两件事分开描述：
        // X25519 的输出是定长**小端**字节串；而在 SSH 中这些**字节**又被
        // 重新解释为定长**大端**整数 K，随后 K 才编成 mpint。
        // 两步合起来的结果恰好等于：**把 X 的字节原样当作大端字节串使用**
        // （与 OpenSSH 的 `sshbuf_put_bignum2_bytes` 行为一致）。
        //
        // 若在此处再 `reverse()`，等于多反转了一次 → K 全错 → H 错 →
        // 表现为"主机密钥签名校验失败"。我一度正是这样改错的，特此留下记录。
        let mut kw = Writer::new();
        kw.mpint(&shared);
        let k_encoded = kw.into_vec();

        let mut h = Sha256::new();
        h.update(self.client_ident.as_bytes());
        h.update(self.server_ident.as_bytes());
        h.update(&client_kexinit);
        h.update(&server_kexinit);
        h.update(&encode_string(&host_key_blob));
        h.update(&encode_string(&pub_eph));
        h.update(&encode_string(&server_pub));
        h.update(&k_encoded);
        let exchange_hash = h.finalize();

        // 受环境变量门控的完整 H 输入转储。
        //
        // 为什么要把**每一个**输入都打出来：H 的拼装若有偏差，唯一能证伪的裁判是
        // 服务端自己（它手里的签名就是对正确 H 的签名）。把所有输入取出后，
        // 可以在外部用参数敏感性分析枚举少量变体（K 是否反转、是否定长编码、
        // 版本串是否含 CRLF…），**能让签名验过的那个变体就是协议的正确拼装**。
        if std::env::var("NETBOX_SSH_DIAG").is_ok() {
            let hx = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
            eprintln!("DIAG V_C = {}", hx(self.client_ident.as_bytes()));
            eprintln!("DIAG V_S = {}", hx(self.server_ident.as_bytes()));
            eprintln!("DIAG I_C = {}", hx(&client_kexinit));
            eprintln!("DIAG I_S = {}", hx(&server_kexinit));
            eprintln!("DIAG K_S = {}", hx(&host_key_blob));
            eprintln!("DIAG Q_C = {}", hx(&pub_eph));
            eprintln!("DIAG Q_S = {}", hx(&server_pub));
            eprintln!("DIAG K   = {}", hx(&shared));
            eprintln!("DIAG H0  = {}", hx(&exchange_hash));
        }

        // ── 主机密钥解析与验签 ──
        let (hk_type, hk_fp, hk_verify_ok) = verify_host_key(&host_key_blob, &signature, &exchange_hash)?;
        if !hk_verify_ok {
            return Err(SshError::Crypto(
                "主机密钥签名校验失败（对端可能不是它自称的主机）".to_string(),
            ));
        }
        let _ = &neg.host_key;
        if !on_host_key(&hk_type, &hk_fp)? {
            return Err(SshError::Auth("已拒绝该主机密钥，会话中止".to_string()));
        }

        // ── NEWKEYS：切换加密 ──
        self.write_packet(&[MSG_NEWKEYS])?;
        let nk = self.read_packet()?;
        if nk.first().copied() != Some(MSG_NEWKEYS) {
            return Err(SshError::Protocol("期待 NEWKEYS(21)".to_string()));
        }

        if self.session_id.is_empty() {
            self.session_id = exchange_hash.to_vec();
        }
        self.install_keys(&neg, &k_encoded, &exchange_hash)?;
        Ok(())
    }

    // ── 版本交换 ──

    fn exchange_ident(&mut self) -> Result<(), SshError> {
        let line = format!("{}\r\n", self.client_ident);
        self.stream.write_all(line.as_bytes())?;
        self.stream.flush()?;

        // 对端可能在版本串之前发若干行说明（RFC 4253 允许）
        for _ in 0..64 {
            let line = self.read_line()?;
            if line.starts_with("SSH-") {
                if !line.starts_with("SSH-2.0-") && !line.starts_with("SSH-1.99-") {
                    return Err(SshError::Unsupported(format!("对端协议版本不受支持：{line}")));
                }
                self.server_ident = line;
                return Ok(());
            }
        }
        Err(SshError::Protocol(
            "对端未在 64 行内给出 SSH 版本串".to_string(),
        ))
    }

    /// 读到换行（兼容 CRLF 与裸 LF），去除行尾控制字符。
    fn read_line(&mut self) -> Result<String, SshError> {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match self.stream.read(&mut b) {
                Ok(0) => {
                    return Err(SshError::Io("对端在版本交换阶段关闭了连接".to_string()))
                }
                Ok(_) => {
                    if b[0] == b'\n' {
                        break;
                    }
                    buf.push(b[0]);
                    if buf.len() > 1024 {
                        return Err(SshError::Protocol("版本串行过长".to_string()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(SshError::Io(e.to_string())),
            }
        }
        let s = String::from_utf8_lossy(&buf).trim().to_string();
        Ok(s)
    }

    // ── 记录层 ──

    /// 写一个报文（自动填充、加密、附加 MAC）。
    pub fn write_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let block = if self.out_cipher.is_some() { 16 } else { 8 };
        // 填充长度：使 (packet_length 字段 + 其余) 为块大小整数倍，且填充 ≥ 4
        let mut padding_len = block - ((payload.len() + 5) % block);
        if padding_len < 4 {
            padding_len += block;
        }
        let packet_len = payload.len() + padding_len + 1;

        let mut pkt = Vec::with_capacity(4 + packet_len);
        pkt.extend_from_slice(&(packet_len as u32).to_be_bytes());
        pkt.push(padding_len as u8);
        pkt.extend_from_slice(payload);
        let pad = rand::bytes(padding_len)?;
        pkt.extend_from_slice(&pad);

        // MAC 覆盖 seq || packet_length || payload（ETM：不含填充与 MAC 自身）
        let mac_covered = 4 + 1 + payload.len();
        let mac = self
            .out_mac
            .as_ref()
            .map(|(alg, key)| alg.compute(key, self.out_seq, &pkt[..mac_covered]));

        if let Some(c) = &mut self.out_cipher {
            c.apply(&mut pkt);
        }
        self.stream.write_all(&pkt)?;
        if let Some(m) = mac {
            self.stream.write_all(&m)?;
        }
        self.stream.flush()?;
        self.out_seq = self.out_seq.wrapping_add(1);
        Ok(())
    }

    /// 读一个报文（自动解密、校验 MAC），返回 payload。
    ///
    /// 读超时（`WouldBlock`）会被**原样上抛**为 `Io("WouldBlock")`，
    /// 由调用方（会话线程）识别并继续轮询 —— 这样本层不必知道"取消"为何物。
    pub fn read_packet(&mut self) -> Result<Vec<u8>, SshError> {
        let mut first = [0u8; 4];
        self.read_exact_or_block(&mut first)?;
        if let Some(c) = &mut self.in_cipher {
            c.apply(&mut first);
        }
        let packet_len = u32::from_be_bytes(first) as usize;
        if !(5..=MAX_PACKET).contains(&packet_len) {
            return Err(SshError::Protocol(format!("非法包长：{packet_len}")));
        }

        let mut rest = vec![0u8; packet_len];
        self.read_exact_or_block(&mut rest)?;
        if let Some(c) = &mut self.in_cipher {
            c.apply(&mut rest);
        }

        let padding_len = rest[0] as usize;
        if padding_len + 1 > packet_len {
            return Err(SshError::Protocol("填充长度超出包范围".to_string()));
        }
        let payload = rest[1..packet_len - padding_len].to_vec();

        // 先把 MAC 参数克隆出来再读包：`read_exact_or_block` 需要 `&mut self`，
        // 而直接借用 `self.in_mac` 会让借用一直活到后面用 key 算 MAC 时。
        // MAC 密钥只有 32/64 字节，克隆成本可以忽略。
        if let Some((alg, key)) = self.in_mac.clone() {
            let mut mac = vec![0u8; alg.len()];
            self.read_exact_or_block(&mut mac)?;
            let mut covered = Vec::with_capacity(4 + 1 + payload.len());
            covered.extend_from_slice(&first); // 已解密的 packet_length
            covered.push(padding_len as u8);
            covered.extend_from_slice(&payload);
            let expect = alg.compute(&key, self.in_seq, &covered);
            if !ct_eq(&expect, &mac) {
                return Err(SshError::Crypto(format!(
                    "第 {} 个报文的 MAC 校验失败（密钥协商不一致或链路被篡改）",
                    self.in_seq
                )));
            }
        }
        self.in_seq = self.in_seq.wrapping_add(1);
        Ok(payload)
    }

    /// 读满缓冲；遇到超时返回 `Io("WouldBlock")` 以便上层轮询。
    fn read_exact_or_block(&mut self, buf: &mut [u8]) -> Result<(), SshError> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => return Err(SshError::Io("对端关闭了连接".to_string())),
                Ok(n) => filled += n,
                Err(e) => match e.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                        return Err(SshError::Io("WouldBlock".to_string()))
                    }
                    _ => return Err(SshError::Io(e.to_string())),
                },
            }
        }
        Ok(())
    }

    // ── 密钥派生（RFC 4253 §7.2）──

    fn install_keys(
        &mut self,
        neg: &Negotiated,
        k_encoded: &[u8],
        h: &[u8],
    ) -> Result<(), SshError> {
        // 显式核对协商结果。这两处检查同时承担一个作用：**使用** `Negotiated`
        // 中的 `kex` 与 `cipher_s2c` 字段 —— 否则它们只是"存了不用"的死数据，
        // 而将来新增算法时最容易漏改的恰恰就是这两个方向的一致性。
        if !neg.kex.starts_with("curve25519-") {
            return Err(SshError::Unsupported(format!(
                "未实现的密钥交换算法 {}",
                neg.kex
            )));
        }
        if neg.cipher_s2c != neg.cipher_c2s {
            return Err(SshError::Unsupported(
                "本实现要求收发双向使用同一加密算法".to_string(),
            ));
        }

        let key_len = cipher_key_len(&neg.cipher_c2s)?;
        let iv_len = 16usize;

        let iv_c2s = derive(iv_len, k_encoded, h, b'A', &self.session_id);
        let iv_s2c = derive(iv_len, k_encoded, h, b'B', &self.session_id);
        let key_c2s = derive(key_len, k_encoded, h, b'C', &self.session_id);
        let key_s2c = derive(key_len, k_encoded, h, b'D', &self.session_id);
        let mac_c2s = derive(neg.mac_c2s.len(), k_encoded, h, b'E', &self.session_id);
        let mac_s2c = derive(neg.mac_s2c.len(), k_encoded, h, b'F', &self.session_id);

        self.out_cipher = Some(Cipher::AesCtr(
            AesCtr::new(&key_c2s, &iv_c2s)
                .ok_or_else(|| SshError::Crypto("构造发送方向 AES 失败".to_string()))?,
        ));
        self.in_cipher = Some(Cipher::AesCtr(
            AesCtr::new(&key_s2c, &iv_s2c)
                .ok_or_else(|| SshError::Crypto("构造接收方向 AES 失败".to_string()))?,
        ));
        self.out_mac = Some((neg.mac_c2s, mac_c2s));
        self.in_mac = Some((neg.mac_s2c, mac_s2c));
        Ok(())
    }
}

/// 密钥派生：`HASH(K ‖ H ‖ X ‖ session_id)`。
///
/// 首次需要超过摘要长度的密钥时（本实现最长 32 字节、摘要 32 字节，
/// 故不会发生）按 RFC 追加 `HASH(K ‖ H ‖ 已得全部字节)`。这里仍完整实现，
/// 以免将来换用更短的摘要时踩坑。
fn derive(need: usize, k: &[u8], h: &[u8], letter: u8, session_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(need);
    let mut acc = Vec::new();
    loop {
        let mut s = Sha256::new();
        s.update(k);
        s.update(h);
        s.update(&[letter]);
        s.update(session_id);
        s.update(&acc);
        let d = s.finalize();
        out.extend_from_slice(&d);
        if out.len() >= need {
            break;
        }
        acc.extend_from_slice(&d);
    }
    out.truncate(need);
    out
}

fn cipher_key_len(name: &str) -> Result<usize, SshError> {
    match name {
        "aes128-ctr" => Ok(16),
        "aes192-ctr" => Ok(24),
        "aes256-ctr" => Ok(32),
        other => Err(SshError::Unsupported(format!("未实现的加密算法 {other}"))),
    }
}

/// 把字节串按 SSH `string` 类型编码（4 字节长度 + 内容），用于拼装交换哈希。
fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(s);
    w.into_vec()
}

// ───────────────────────────── KEXINIT ─────────────────────────────

const KEX_ALGS: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];
const HOSTKEY_ALGS: &[&str] = &["ssh-ed25519"];
const CIPHERS: &[&str] = &["aes128-ctr", "aes192-ctr", "aes256-ctr"];
const MACS: &[&str] = &[
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
];

fn build_kexinit() -> Vec<u8> {
    let cookie = rand::bytes(16).unwrap_or_else(|_| vec![0u8; 16]);
    let mut w = Writer::new_msg(MSG_KEXINIT);
    w.raw(&cookie);
    w.name_list(KEX_ALGS);
    w.name_list(HOSTKEY_ALGS);
    w.name_list(CIPHERS); // 加密客户端→服务端
    w.name_list(CIPHERS); // 加密服务端→客户端
    w.name_list(MACS);
    w.name_list(MACS);
    w.name_list(&["none"]); // 压缩 c2s
    w.name_list(&["none"]); // 压缩 s2c
    w.name_list(&[]); // 语言 c2s
    w.name_list(&[]); // 语言 s2c
    w.boolean(false); // 无 first_kex_packet_follows
    w.u32(0); // 保留字段
    w.into_vec()
}

/// 按 RFC 4253 §7.1 协商：取**客户端列表中最先出现且服务端也支持**的算法。
fn negotiate(client_kexinit: &[u8], server_kexinit: &[u8]) -> Result<Negotiated, SshError> {
    let mut c = Reader::new(client_kexinit);
    let mut s = Reader::new(server_kexinit);
    c.byte()?;
    s.byte()?;
    // 跳过 16 字节 cookie —— 必须逐字节读，**不能**用 `rest()`：
    // 后者会把后面全部字段一并吃掉，紧接着的名表解析必然报"报文被截断"，
    // 而那个错误信息完全指不到 cookie 这一行。
    for _ in 0..16 {
        c.byte()?;
        s.byte()?;
    }
    let (c_kex, s_kex) = (c.name_list()?, s.name_list()?);
    let (c_hk, s_hk) = (c.name_list()?, s.name_list()?);
    let (c_enc_c2s, s_enc_c2s) = (c.name_list()?, s.name_list()?);
    let (c_enc_s2c, s_enc_s2c) = (c.name_list()?, s.name_list()?);
    let (c_mac_c2s, s_mac_c2s) = (c.name_list()?, s.name_list()?);
    let (c_mac_s2c, s_mac_s2c) = (c.name_list()?, s.name_list()?);

    let pick = |client: &[String], server: &[String], what: &str| -> Result<String, SshError> {
        client
            .iter()
            .find(|x| server.iter().any(|y| y == *x))
            .cloned()
            .ok_or_else(|| {
                SshError::Unsupported(format!(
                    "{} 无共同算法（客户端：{}；服务端：{}）",
                    what,
                    client.join(","),
                    server.join(",")
                ))
            })
    };

    let kex = pick(&c_kex, &s_kex, "密钥交换")?;
    let host_key = pick(&c_hk, &s_hk, "主机密钥")?;
    let cipher_c2s = pick(&c_enc_c2s, &s_enc_c2s, "加密(发送)")?;
    let cipher_s2c = pick(&c_enc_s2c, &s_enc_s2c, "加密(接收)")?;
    let mac_c2s_name = pick(&c_mac_c2s, &s_mac_c2s, "完整性(发送)")?;
    let mac_s2c_name = pick(&c_mac_s2c, &s_mac_s2c, "完整性(接收)")?;

    if kex != "curve25519-sha256" && kex != "curve25519-sha256@libssh.org" {
        return Err(SshError::Unsupported(format!("协商到未实现的密钥交换 {kex}")));
    }

    Ok(Negotiated {
        kex,
        host_key,
        cipher_c2s,
        cipher_s2c,
        mac_c2s: mac_alg(&mac_c2s_name)?,
        mac_s2c: mac_alg(&mac_s2c_name)?,
    })
}

fn mac_alg(name: &str) -> Result<MacAlg, SshError> {
    match name {
        "hmac-sha2-256-etm@openssh.com" => Ok(MacAlg::HmacSha2_256),
        "hmac-sha2-512-etm@openssh.com" => Ok(MacAlg::HmacSha2_512),
        other => Err(SshError::Unsupported(format!("未实现的完整性算法 {other}"))),
    }
}

// ───────────────────────────── 主机密钥验签 ─────────────────────────────

/// 解析主机密钥 blob 与签名，验证签名，返回 `(算法名, 指纹, 是否通过)`。
fn verify_host_key(
    host_key_blob: &[u8],
    signature: &[u8],
    exchange_hash: &[u8],
) -> Result<(String, String, bool), SshError> {
    let mut hr = Reader::new(host_key_blob);
    let hk_type = hr.utf8()?;
    let hk_data = hr.string()?.to_vec();
    let fp = super::fingerprint(host_key_blob);

    let mut sr = Reader::new(signature);
    let sig_type = sr.utf8()?;
    let sig_data = sr.string()?.to_vec();

    // 受环境变量门控的握手诊断。只在对不上真实服务器时才需要 ——
    // 这类"离线向量全绿、真机失败"的问题无法靠读代码定位，
    // 必须把 H / 主机密钥 / 签名三者原样取出，交给**独立实现**（OpenSSL）交叉验证。
    if std::env::var("NETBOX_SSH_DIAG").is_ok() {
        let hx = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
        eprintln!("DIAG hk_type  = {hk_type}");
        eprintln!("DIAG hk_blob  = {}", hx(host_key_blob));
        eprintln!("DIAG sig_type = {sig_type}");
        eprintln!("DIAG sig_data = {}", hx(&sig_data));
        eprintln!("DIAG H        = {}", hx(exchange_hash));
    }

    let ok = match (hk_type.as_str(), sig_type.as_str()) {
        ("ssh-ed25519", "ssh-ed25519") => {
            let pk: [u8; 32] = hk_data.as_slice().try_into().map_err(|_| {
                SshError::Protocol(format!("ssh-ed25519 公钥长度应为 32，实为 {}", hk_data.len()))
            })?;
            let sig: [u8; 64] = sig_data.as_slice().try_into().map_err(|_| {
                SshError::Protocol("Ed25519 签名长度应为 64".to_string())
            })?;
            ed25519::verify(&pk, exchange_hash, &sig)
        }
        (hk, _) => {
            return Err(SshError::Unsupported(format!(
                "服务端主机密钥算法 {hk} 暂不支持（本实现目前仅支持 ssh-ed25519）"
            )))
        }
    };
    Ok((hk_type, fp, ok))
}

/// 供 `client` 层读取初始 KEXINIT 的服务端版本串（诊断用）。
impl Transport {
    pub fn banner_line(&self) -> String {
        format!(
            "版本协商完成 · 客户端 {} · 服务端 {}",
            self.client_ident, self.server_ident
        )
    }

    /// 便于测试：以已建立的字节流构造（不实际连网）。
    #[cfg(test)]
    pub fn session_id_for_test(&self) -> &[u8] {
        &self.session_id
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kexinit_is_well_formed_and_named_lists_are_sane() {
        let k = build_kexinit();
        let mut r = Reader::new(&k);
        assert_eq!(r.byte().unwrap(), MSG_KEXINIT, "首字节必须是 KEXINIT");
        // cookie 恰好 16 字节 —— 逐字节读，**不能**用 `rest()`：
        // 那会把后面所有字段一并吞掉，后续断言全部失真。
        for _ in 0..16 {
            r.byte().unwrap();
        }
        assert_eq!(r.name_list().unwrap()[0], "curve25519-sha256");
        assert_eq!(r.name_list().unwrap()[0], "ssh-ed25519");
        assert_eq!(r.name_list().unwrap()[0], "aes128-ctr");
        assert_eq!(r.name_list().unwrap()[0], "aes128-ctr");
        assert_eq!(r.name_list().unwrap()[0], "hmac-sha2-256-etm@openssh.com");
        assert_eq!(r.name_list().unwrap()[0], "hmac-sha2-256-etm@openssh.com");
        assert_eq!(r.name_list().unwrap(), vec!["none"]);
        assert_eq!(r.name_list().unwrap(), vec!["none"]);
        assert!(r.name_list().unwrap().is_empty());
        assert!(r.name_list().unwrap().is_empty());
        assert!(!r.boolean().unwrap());
        assert_eq!(r.u32().unwrap(), 0);
        assert!(r.is_empty(), "KEXINIT 解析完不应有剩余字节");
    }

    /// 构造一个自定义算法列表的服务端 KEXINIT。
    ///
    /// 比"直接在真实 KEXINIT 上按字节改写"可靠得多：后者要求替换串长度完全相等
    /// （`diffie-hellman-x,` 是 17 字节而 `curve25519-sha256,` 是 18 字节，
    /// 差一个字节就会把 name-list 的长度前缀与内容搞错位，报出与病因无关的
    /// "报文被截断"）。这里直接按协议字段拼，长度自然正确。
    fn kexinit_with(algs: (&[&str], &[&str], &[&str], &[&str], &[&str])) -> Vec<u8> {
        let (kex, hk, enc, mac, comp) = algs;
        let mut w = Writer::new_msg(MSG_KEXINIT);
        w.raw(&[0u8; 16]);
        w.name_list(kex);
        w.name_list(hk);
        w.name_list(enc);
        w.name_list(enc);
        w.name_list(mac);
        w.name_list(mac);
        w.name_list(comp);
        w.name_list(comp);
        w.name_list(&[]);
        w.name_list(&[]);
        w.boolean(false);
        w.u32(0);
        w.into_vec()
    }

    #[test]
    fn negotiation_picks_client_preference_order() {
        // 服务端把 aes256 排在前面，但 RFC 4253 规定按**客户端**的列表顺序挑选。
        // 这条断言是防止有人"顺手"改成按服务端顺序选 —— 那会让客户端失去
        // 对自身安全策略的控制权。
        let client = build_kexinit();
        let server = kexinit_with((
            &["curve25519-sha256"],
            &["ssh-ed25519"],
            &["aes256-ctr", "aes192-ctr", "aes128-ctr"],
            &[
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
            ],
            &["none"],
        ));
        let neg = negotiate(&client, &server).unwrap();
        assert_eq!(neg.cipher_c2s, "aes128-ctr", "应遵循客户端偏好顺序");
        assert_eq!(neg.mac_c2s, MacAlg::HmacSha2_256, "客户端首选 256 位 MAC");
    }

    #[test]
    fn negotiation_reports_missing_algorithms() {
        let client = build_kexinit();
        // 服务端只提供 DH 群密钥交换，与客户端（仅 curve25519）无交集
        let server = kexinit_with((
            &["diffie-hellman-group14-sha256"],
            &["ssh-ed25519"],
            &["aes128-ctr"],
            &["hmac-sha2-256-etm@openssh.com"],
            &["none"],
        ));
        let e = negotiate(&client, &server).unwrap_err();
        match e {
            SshError::Unsupported(m) => {
                assert!(m.contains("密钥交换"), "错误信息应指明出错的环节：{m}")
            }
            other => panic!("应为 Unsupported，实际 {other:?}"),
        }
    }

    #[test]
    fn mac_lengths_match_algorithm() {
        assert_eq!(MacAlg::HmacSha2_256.len(), 32);
        assert_eq!(MacAlg::HmacSha2_512.len(), 64);
    }

    #[test]
    fn mac_covers_sequence_number() {
        // 同一密钥与数据，序列号不同 → MAC 必须不同（否则无法抵御重放）
        let key = b"0123456789abcdef0123456789abcdef";
        let data = b"payload";
        let a = MacAlg::HmacSha2_256.compute(key, 1, data);
        let b = MacAlg::HmacSha2_256.compute(key, 2, data);
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn derive_produces_requested_length_and_varies_by_letter() {
        let k = vec![0x41u8; 33];
        let h = vec![0x42u8; 32];
        let sid = vec![0x43u8; 32];
        let a = derive(16, &k, &h, b'A', &sid);
        let b = derive(16, &k, &h, b'B', &sid);
        assert_eq!(a.len(), 16);
        assert_eq!(b.len(), 16);
        assert_ne!(a, b, "不同 letter 必须导出不同密钥");

        let wide = derive(64, &k, &h, b'C', &sid);
        assert_eq!(wide.len(), 64, "超过摘要长度时应正确续接");
    }

    #[test]
    fn cipher_key_len_rejects_unknown() {
        assert_eq!(cipher_key_len("aes256-ctr").unwrap(), 32);
        assert!(cipher_key_len("3des-cbc").is_err());
    }

    #[test]
    fn encode_string_matches_wire_format() {
        assert_eq!(encode_string(b"ab"), vec![0, 0, 0, 2, b'a', b'b']);
        assert_eq!(encode_string(b""), vec![0, 0, 0, 0]);
    }

    /// 真实服务器握手验证（需联网，默认忽略）。
    ///
    /// **这条用例的价值在于把两类故障分开**：默认目标不开放密码认证，
    /// 因此只要握手（KEX → 主机密钥验签 → NEWKEYS）能走完，就证明传输层与
    /// 密码学栈全部正确；随后认证失败反而是**预期结果**。
    ///
    /// 目标可用 `NETBOX_SSH_HOST` / `NETBOX_SSH_PORT` 覆盖 —— 这样同一个用例
    /// 既能打公网服务器，也能打本机的诊断夹具（`nb_sshd.js`）或主公内网的
    /// Linux 机器，不必改动代码。
    ///
    /// 默认 `ssh.github.com:443`（GitHub 的 443 端口 SSH 入口）：与本机常被阻断的
    /// `github.com:22` 是同一台服务器、同一组主机密钥（版本串同为 `SSH-2.0-b2ec264`）。
    ///
    /// ⚠ 连不上时**必须 panic**，绝不能当成"跳过/通过" —— 我最初写成"连不上就 return"，
    /// 结果网络一断测试就显示 ok，制造了绿灯假象、把真实缺陷掩盖了两轮。
    /// 运行：`cargo test --release -- --ignored handshake_with_public_server --nocapture`
    #[test]
    #[ignore]
    fn handshake_with_public_server() {
        use crate::core::ssh::auth::{self, AuthMethod};

        let host_str = std::env::var("NETBOX_SSH_HOST").unwrap_or_else(|_| "140.82.112.35".into());
        let port: u16 = std::env::var("NETBOX_SSH_PORT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(443);
        let host: crate::core::addr::NetAddr = host_str
            .parse()
            .unwrap_or_else(|_| panic!("NETBOX_SSH_HOST 不是合法地址：{host_str}"));

        let mut t = match Transport::connect(host, port, Duration::from_secs(8)) {
            Ok(t) => t,
            Err(e) => panic!(
                "无法连接 {host}:{port}（{e}）—— 本用例需要目标可达。\
                 若确实无网络，请依赖 #[ignore] 跳过，而不是让它「通过」。"
            ),
        };
        t.set_read_timeout(Some(Duration::from_secs(15)));

        let mut seen = String::new();
        match t.handshake(&mut |hk, fp| {
            seen = format!("{hk} {fp}");
            Ok(true)
        }) {
            Ok(()) => eprintln!("✔ 握手完成 · {seen}"),
            Err(e) => panic!("✘ 握手失败：{e}"),
        }

        // 认证：公网目标只允许 publickey，故这里**应当**失败 —— 失败即证明
        // "握手正常、仅缺公钥认证"这一结论成立。对本地夹具则无所谓。
        let r = auth::authenticate(&mut t, "git", &AuthMethod::Password("invalid".to_string()));
        eprintln!("认证结果（公网目标预期为拒绝）：{r:?}");
    }
}
