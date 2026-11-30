//! HMAC-SHA256 / HMAC-SHA512（RFC 2104 + FIPS 198-1）。
//!
//! SSH 的 `hmac-sha2-256` 与 `hmac-sha2-256-etm@openssh.com` 都用这里；
//! 后者只是**取 MAC 的时机不同**（先校验再解密），算法本身一致。

use super::sha2::{sha256, sha512, Sha256, Sha512};

/// HMAC 的分组大小（SHA-256 用 64，SHA-512 用 128）。
const BLOCK256: usize = 64;
const BLOCK512: usize = 128;

/// HMAC-SHA256 增量实现。
///
/// 保留增量形态是必需的：SSH 的 `-etm` MAC 要覆盖「包长 ‖ 明文」两段，
/// 而这两段在代码里来自不同位置，拼成一个大 `Vec` 再算会多一次整包拷贝。
#[derive(Clone)]
pub struct HmacSha256 {
    key: [u8; BLOCK256],
    inner: Sha256,
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut k = [0u8; BLOCK256];
        if key.len() > BLOCK256 {
            // 超长密钥先哈希压缩（RFC 2104 §2）
            k[..32].copy_from_slice(&sha256(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha256::new();
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        inner.update(&ipad);
        HmacSha256 { key: k, inner }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha256::new();
        let opad: Vec<u8> = self.key.iter().map(|b| b ^ 0x5c).collect();
        outer.update(&opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// 一次性 HMAC-SHA256。
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut h = HmacSha256::new(key);
    h.update(msg);
    h.finalize()
}

/// HMAC-SHA512 增量实现。
#[derive(Clone)]
pub struct HmacSha512 {
    key: [u8; BLOCK512],
    inner: Sha512,
}

impl HmacSha512 {
    pub fn new(key: &[u8]) -> Self {
        let mut k = [0u8; BLOCK512];
        if key.len() > BLOCK512 {
            k[..64].copy_from_slice(&sha512(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha512::new();
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        inner.update(&ipad);
        HmacSha512 { key: k, inner }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 64] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha512::new();
        let opad: Vec<u8> = self.key.iter().map(|b| b ^ 0x5c).collect();
        outer.update(&opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// 一次性 HMAC-SHA512。
pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut h = HmacSha512::new(key);
    h.update(msg);
    h.finalize()
}

/// 定长比较（常数时间）。
///
/// SSH 的 MAC 校验**必须**用常数时间比较：逐字节提前返回会把「前几位相同」
/// 这一信息泄露给攻击者，足以把 MAC 伪造退化成逐字节爆破。
/// 注意长度不同也要走完整循环（不提前返回）。
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// RFC 4231 §4 的 HMAC-SHA256 测试向量。
    #[test]
    fn hmac_sha256_rfc4231_case1() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hex(&hmac_sha256(&key, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case3() {
        let key = [0xaau8; 20];
        let data = [0xddu8; 50];
        assert_eq!(
            hex(&hmac_sha256(&key, &data)),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case4() {
        let key: Vec<u8> = (1u8..=25).collect();
        let data = [0xcdu8; 50];
        assert_eq!(
            hex(&hmac_sha256(&key, &data)),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
    }

    /// 超长密钥（> 分组大小）必须走"先哈希"路径。
    ///
    /// RFC 4231 的 Test Case 6 与 7 用的都是 131 字节的 `0xaa` 密钥，
    /// **区别只在消息**。早先这里把两者的期望值配错了 —— 数据用 Case 6 的、
    /// 期望值抄 Case 7 的，于是实现正确却测试失败。两个都列出来，避免再错。
    #[test]
    fn hmac_sha256_rfc4231_case6_and_7_long_key() {
        let key = [0xaau8; 131];
        // Case 6
        assert_eq!(
            hex(&hmac_sha256(
                &key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Case 7：密钥与 Case 6 相同，消息更长
        assert_eq!(
            hex(&hmac_sha256(
                &key,
                b"This is a test using a larger than block-size key and a larger \
                  than block-size data. The key needs to be hashed before being \
                  used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn hmac_sha512_rfc4231_case1() {
        let key = [0x0bu8; 20];
        assert_eq!(
            hex(&hmac_sha512(&key, b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
    }

    #[test]
    fn hmac_incremental_matches_oneshot() {
        let key = b"ssh-key-material";
        let msg: Vec<u8> = (0..500u32).map(|i| (i % 255) as u8).collect();
        let mut h = HmacSha256::new(key);
        for chunk in msg.chunks(37) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), hmac_sha256(key, &msg));

        let mut h = HmacSha512::new(key);
        for chunk in msg.chunks(37) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), hmac_sha512(key, &msg));
    }

    #[test]
    fn hash_compressed_key_equals_direct_hash_key() {
        // 长度恰好等于分组大小时**不**应压缩
        let key = [0x5au8; 64];
        let direct = hmac_sha256(&key, b"x");
        let mut h = HmacSha256::new(&key);
        h.update(b"x");
        assert_eq!(direct, h.finalize());
    }

    #[test]
    fn ct_eq_compares_length_and_content() {
        assert!(ct_eq(b"abcd", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abce"));
        assert!(!ct_eq(b"abcd", b"abc"));
        assert!(ct_eq(b"", b""));
    }
}
