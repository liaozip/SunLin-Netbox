//! SSH 二进制数据类型编解码（RFC 4251 §5）。
//!
//! SSH 的报文里没有"定长结构体"，全部是自描述字段的串接：
//! `byte` / `boolean` / `uint32` / `uint64` / `string`（4 字节长度 + 内容）/
//! `mpint`（大端有符号，最高位为 1 时须前置 `0x00`）/ `name-list`（逗号分隔）。
//!
//! 之所以独立成模块：解析**不可信**的网络数据是全项目最容易出事的地方，
//! 把边界检查集中在一处，比散落在 kex/auth/channel 里各写一遍安全得多。
//! 因此这里的每个读取方法都返回 `Result`，且**先检查剩余长度再推进游标**。

// 本模块是**成套的编解码 API 面**：SSH 的每种数据类型都提供读、写两侧，
// 而某一版实现只用得到其中一部分（当前不用 `uint64` 与负数 `mpint`）。
// 保留完整类型面，而不是等下次要用时再补一个"当时没用上"的方法 ——
// 与 `gui/widgets.rs`、`core/types.rs` 的豁免同理。
#![allow(dead_code)]

use super::SshError;

/// 只读游标。
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SshError> {
        if self.remaining() < n {
            return Err(SshError::Protocol(format!(
                "报文被截断：需要 {n} 字节，仅剩 {}",
                self.remaining()
            )));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn byte(&mut self) -> Result<u8, SshError> {
        Ok(self.take(1)?[0])
    }

    /// `boolean` 按 RFC 4251：0 为假，**非 0 为真**（不是只看最低位）。
    pub fn boolean(&mut self) -> Result<bool, SshError> {
        Ok(self.byte()? != 0)
    }

    pub fn u32(&mut self) -> Result<u32, SshError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, SshError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    /// `string`：4 字节长度 + 原始字节。长度上限按 RFC 设 256 KiB ——
    /// 超过这个量级的字段一定是对方实现出了问题或恶意构造，直接拒绝比继续分配好。
    pub fn string(&mut self) -> Result<&'a [u8], SshError> {
        let n = self.u32()? as usize;
        if n > 256 * 1024 {
            return Err(SshError::Protocol(format!("字段长度异常：{n} 字节")));
        }
        self.take(n)
    }

    pub fn utf8(&mut self) -> Result<String, SshError> {
        let b = self.string()?;
        String::from_utf8(b.to_vec())
            .map_err(|_| SshError::Protocol("字符串不是合法 UTF-8".to_string()))
    }

    /// `mpint`：大端有符号整数。返回**去除符号位后的无符号大端字节**。
    ///
    /// 用途集中在 DH 群参数与签名 blob：两者都只需按字节做 BN 运算，
    /// 因此这里不做大数解析，只做规范化（去掉前导 0，保留负号语义）。
    pub fn mpint(&mut self) -> Result<Vec<u8>, SshError> {
        let raw = self.string()?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let mut v = raw.to_vec();
        // 负数的最高位为 1（RFC 4251：最高位为 1 表示负数），本实现不做签名运算，
        // 但必须**如实**把负号信息留在数据里，故仅剥离"为补符号位而加的前导 0"
        if v[0] == 0x00 && v.len() > 1 && (v[1] & 0x80) != 0 {
            v.remove(0);
        }
        // 剥离补位之后**不再**检查最高位：正数的最高位本来就可能是 1
        // （密钥交换的共享密钥几乎必然如此），把它当"负数"拒绝会误杀合法数据。
        // 本实现只做字节级运算，不需要符号语义。
        Ok(v)
    }

    /// `name-list`：逗号分隔的字符串，空串表示空列表。
    pub fn name_list(&mut self) -> Result<Vec<String>, SshError> {
        let s = self.string()?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        let text = std::str::from_utf8(s)
            .map_err(|_| SshError::Protocol("name-list 不是合法 UTF-8".to_string()))?;
        Ok(text.split(',').map(|x| x.to_string()).collect())
    }

    /// 剩余全部字节（用于取签名 blob 等不透明数据）。
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
}

/// 追加式写入器。
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new() }
    }

    /// 预置报文类型字节。
    pub fn new_msg(msg: u8) -> Self {
        let mut w = Writer::new();
        w.byte(msg);
        w
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    pub fn boolean(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn string(&mut self, s: &[u8]) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s);
    }

    pub fn utf8(&mut self, s: &str) {
        self.string(s.as_bytes());
    }

    /// `mpint`：去除前导零，并在最高位为 1 时补 `0x00`（RFC 4251 §5）。
    pub fn mpint(&mut self, v: &[u8]) {
        let mut start = 0usize;
        while start + 1 < v.len() && v[start] == 0 {
            start += 1;
        }
        let t = &v[start..];
        if t.is_empty() || (t.len() == 1 && t[0] == 0) {
            self.u32(0);
            return;
        }
        if t[0] & 0x80 != 0 {
            self.u32(t.len() as u32 + 1);
            self.buf.push(0);
            self.buf.extend_from_slice(t);
        } else {
            self.string(t);
        }
    }

    pub fn name_list(&mut self, items: &[&str]) {
        self.utf8(&items.join(","));
    }

    pub fn raw(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip() {
        let mut w = Writer::new();
        w.byte(0x2a);
        w.boolean(true);
        w.boolean(false);
        w.u32(0xdead_beef);
        w.u64(0x0102_0304_0506_0708);
        w.utf8("hello");
        w.name_list(&["a", "b-c", "d"]);

        let bytes = w.into_vec();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.byte().unwrap(), 0x2a);
        assert!(r.boolean().unwrap());
        assert!(!r.boolean().unwrap());
        assert_eq!(r.u32().unwrap(), 0xdead_beef);
        assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.utf8().unwrap(), "hello");
        assert_eq!(r.name_list().unwrap(), vec!["a", "b-c", "d"]);
        assert!(r.is_empty());
    }

    #[test]
    fn boolean_treats_nonzero_as_true() {
        // RFC 4251 规定任何非 0 值都为真
        let bytes = [0u8, 2, 255];
        let mut r = Reader::new(&bytes);
        assert!(!r.boolean().unwrap());
        assert!(r.boolean().unwrap());
        assert!(r.boolean().unwrap());
    }

    #[test]
    fn truncation_is_detected_not_panicked() {
        // 声明 8 字节但只给 3 字节
        let bytes = [0u8, 0, 0, 8, 1, 2, 3];
        let mut r = Reader::new(&bytes);
        let e = r.string().unwrap_err();
        assert!(matches!(e, SshError::Protocol(_)));

        // 连长度字段都不完整
        let mut r = Reader::new(&[0u8, 0]);
        assert!(r.u32().is_err());
        // 空缓冲
        let mut r = Reader::new(&[]);
        assert!(r.byte().is_err());
    }

    #[test]
    fn oversized_field_is_rejected() {
        // 长度声明为 1 MiB，超过本实现的 256 KiB 上限
        let mut bytes = vec![0u8, 0x10, 0, 0];
        bytes.push(0);
        let mut r = Reader::new(&bytes);
        assert!(r.string().is_err());
    }

    #[test]
    fn mpint_adds_sign_byte_when_high_bit_set() {
        let mut w = Writer::new();
        w.mpint(&[0x80, 0x01]);
        let bytes = w.into_vec();
        // 长度 3、前置 0x00、然后是原值
        assert_eq!(bytes, vec![0, 0, 0, 3, 0x00, 0x80, 0x01]);

        let mut r = Reader::new(&bytes);
        assert_eq!(r.mpint().unwrap(), vec![0x80, 0x01]);
    }

    #[test]
    fn mpint_strips_leading_zeros() {
        let mut w = Writer::new();
        w.mpint(&[0x00, 0x00, 0x42]);
        let bytes = w.into_vec();
        assert_eq!(bytes, vec![0, 0, 0, 1, 0x42]);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.mpint().unwrap(), vec![0x42]);
    }

    #[test]
    fn mpint_zero_encodes_as_empty() {
        let mut w = Writer::new();
        w.mpint(&[0x00]);
        assert_eq!(w.as_slice(), &[0, 0, 0, 0]);
        let mut r = Reader::new(w.as_slice());
        assert!(r.mpint().unwrap().is_empty());
    }

    #[test]
    fn empty_name_list_round_trips() {
        let mut w = Writer::new();
        w.name_list(&[]);
        assert_eq!(w.as_slice(), &[0, 0, 0, 0]);
        let mut r = Reader::new(w.as_slice());
        assert!(r.name_list().unwrap().is_empty());
    }

    #[test]
    fn new_msg_prepends_type_byte() {
        let mut w = Writer::new_msg(20);
        w.u32(7);
        assert_eq!(w.as_slice()[0], 20);
        assert_eq!(w.len(), 5);
    }

    #[test]
    fn rest_consumes_tail() {
        let bytes = [1u8, 2, 3, 4];
        let mut r = Reader::new(&bytes);
        assert_eq!(r.byte().unwrap(), 1);
        assert_eq!(r.rest(), &[2, 3, 4]);
        assert!(r.is_empty());
    }
}
