//! AES-128 / AES-192 / AES-256（FIPS-197）与 CTR 流模式（NIST SP 800-38A）。
//!
//! SSH 客户端**只需要加密方向的单块变换**：CTR 模式的解密与加密是同一个操作
//! （异或同一段密钥流），因此不必实现逆 S 盒与 InvMixColumns —— 少了近一半
//! 的表与代码，也少一半出错面。
//!
//! # 关于查找表
//!
//! S 盒是 256 字节静态表。查表实现的理论弱点是缓存时序，但在 SSH 客户端这个
//! 位置不构成实际风险（见 `crypto` 模块头的定位说明）。若将来要把这些原语
//! 用于协议设计，请改用位切片或硬件 AES 指令的实现。

/// S 盒（FIPS-197 §5.1.1）。
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// 轮常量（FIPS-197 §5.2）。
const RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

/// AES 分组（含已展开的轮密钥）。
#[derive(Clone)]
pub struct Aes {
    /// 轮密钥，`(rounds + 1) * 16` 字节
    round_keys: Vec<u8>,
    rounds: usize,
}

impl Aes {
    /// 由 16 / 24 / 32 字节密钥构造；其它长度返回 `None`。
    pub fn new(key: &[u8]) -> Option<Aes> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let rounds = nk + 6; // 10 / 12 / 14
        let total = (rounds + 1) * 16;
        let mut w: Vec<u8> = key.to_vec();
        let mut i = nk;
        while w.len() < total {
            let n = w.len();
            let mut t = [w[n - 4], w[n - 3], w[n - 2], w[n - 1]];
            if i % nk == 0 {
                // RotWord + SubWord + Rcon
                t = [t[1], t[2], t[3], t[0]];
                for b in t.iter_mut() {
                    *b = SBOX[*b as usize];
                }
                t[0] ^= RCON[i / nk];
            } else if nk > 6 && i % nk == 4 {
                // AES-256 特有的额外 SubWord
                for b in t.iter_mut() {
                    *b = SBOX[*b as usize];
                }
            }
            let base = w.len() - nk * 4;
            for k in 0..4 {
                let v = w[base + k] ^ t[k];
                w.push(v);
            }
            i += 1;
        }
        Some(Aes {
            round_keys: w,
            rounds,
        })
    }

    /// 单块加密（原地）。
    ///
    /// 状态按 FIPS-197 的**列主序**存放：`s[col * 4 + row]`。
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[0..16]);
        for r in 1..self.rounds {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, &self.round_keys[r * 16..(r + 1) * 16]);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(
            &mut s,
            &self.round_keys[self.rounds * 16..(self.rounds + 1) * 16],
        );
        *block = s;
    }
}

fn add_round_key(s: &mut [u8; 16], k: &[u8]) {
    for i in 0..16 {
        s[i] ^= k[i];
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

/// 第 `r` 行循环左移 `r` 字节（状态为列主序，故同一行跨 4 列）。
fn shift_rows(s: &mut [u8; 16]) {
    let mut t = *s;
    for r in 1..4 {
        for c in 0..4 {
            t[c * 4 + r] = s[((c + r) % 4) * 4 + r];
        }
    }
    *s = t;
}

/// GF(2^8) 上乘以 x（模 x^8 + x^4 + x^3 + x + 1）。
fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0x00 }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a0 = s[c * 4];
        let a1 = s[c * 4 + 1];
        let a2 = s[c * 4 + 2];
        let a3 = s[c * 4 + 3];
        let all = a0 ^ a1 ^ a2 ^ a3;
        s[c * 4] = a0 ^ all ^ xtime(a0 ^ a1);
        s[c * 4 + 1] = a1 ^ all ^ xtime(a1 ^ a2);
        s[c * 4 + 2] = a2 ^ all ^ xtime(a2 ^ a3);
        s[c * 4 + 3] = a3 ^ all ^ xtime(a3 ^ a0);
    }
}

// ───────────────────────────── CTR 模式 ─────────────────────────────

/// CTR 流模式（NIST SP 800-38A §6.5）。
///
/// SSH 的 `aes128-ctr` / `aes192-ctr` / `aes256-ctr`（RFC 4344）直接对应本结构：
/// 初始计数器就是 16 字节 IV，之后**整个 128 位块按大端递增 1**。
#[derive(Clone)]
pub struct AesCtr {
    aes: Aes,
    counter: [u8; 16],
    keystream: [u8; 16],
    /// 当前密钥流的消费位置；`16` 表示需重新生成
    pos: usize,
}

impl AesCtr {
    /// `iv` 必须为 16 字节（SSH 中即 16 字节初始向量）。
    pub fn new(key: &[u8], iv: &[u8]) -> Option<AesCtr> {
        if iv.len() != 16 {
            return None;
        }
        let aes = Aes::new(key)?;
        let mut counter = [0u8; 16];
        counter.copy_from_slice(iv);
        Some(AesCtr {
            aes,
            counter,
            keystream: [0u8; 16],
            pos: 16,
        })
    }

    /// 就地对 `data` 施加密钥流（加密与解密同一操作）。
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.keystream = self.counter;
                self.aes.encrypt_block(&mut self.keystream);
                inc_counter(&mut self.counter);
                self.pos = 0;
            }
            *b ^= self.keystream[self.pos];
            self.pos += 1;
        }
    }
}

/// 128 位大端计数器自增（溢出时回绕，与 OpenSSH 行为一致）。
fn inc_counter(c: &mut [u8; 16]) {
    for i in (0..16).rev() {
        c[i] = c[i].wrapping_add(1);
        if c[i] != 0 {
            break;
        }
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// FIPS-197 附录 C 的单块加密向量（三种密钥长度）。
    #[test]
    fn fips197_cipher_examples() {
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().unwrap();

        let cases = [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ];
        for (key_hex, want) in cases {
            let key = unhex(key_hex);
            let aes = Aes::new(&key).expect("密钥长度合法");
            let mut b = pt;
            aes.encrypt_block(&mut b);
            assert_eq!(hex(&b), want, "key = {key_hex}");
        }
    }

    #[test]
    fn rejects_bad_key_length() {
        assert!(Aes::new(&[0u8; 15]).is_none());
        assert!(Aes::new(&[0u8; 17]).is_none());
        assert!(Aes::new(&[0u8; 0]).is_none());
    }

    /// NIST SP 800-38A §F.5.1 —— AES-128-CTR 的四个分组。
    #[test]
    fn sp800_38a_aes128_ctr() {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let mut data = unhex(
            "6bc1bee22e409f96e93d7e117393172a\
             ae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52ef\
             f69f2445df4f9b17ad2b417be66c3710",
        );
        let want = "874d6191b620e3261bef6864990db6ce\
                    9806f66b7970fdff8617187bb9fffdff\
                    5ae4df3edbd5d35e5b4f09020db03eab\
                    1e031dda2fbe03d1792170a0f3009cee";
        let mut ctr = AesCtr::new(&key, &iv).unwrap();
        ctr.apply(&mut data);
        assert_eq!(hex(&data), want.replace(' ', ""));
    }

    /// CTR 的加密与解密是同一操作：再来一次应还原。
    #[test]
    fn ctr_round_trip() {
        let key = b"0123456789abcdef";
        let iv = [7u8; 16];
        let plain: Vec<u8> = (0..200u32).map(|i| (i % 256) as u8).collect();
        let mut buf = plain.clone();
        AesCtr::new(key, &iv).unwrap().apply(&mut buf);
        assert_ne!(buf, plain);
        AesCtr::new(key, &iv).unwrap().apply(&mut buf);
        assert_eq!(buf, plain);
    }

    /// 逐字节喂入与一次性喂入必须等价 —— SSH 记录层是按段解密的。
    #[test]
    fn ctr_incremental_matches_oneshot() {
        let key = b"0123456789abcdef";
        let iv = [3u8; 16];
        let plain: Vec<u8> = (0..77u32).map(|i| (i * 7 % 256) as u8).collect();
        let mut one = plain.clone();
        AesCtr::new(key, &iv).unwrap().apply(&mut one);

        let mut piece = plain.clone();
        let mut ctr = AesCtr::new(key, &iv).unwrap();
        for chunk in piece.chunks_mut(5) {
            ctr.apply(chunk);
        }
        assert_eq!(one, piece);
    }

    #[test]
    fn counter_wraps_correctly() {
        let mut c = [0u8; 16];
        c[15] = 0xff;
        inc_counter(&mut c);
        assert_eq!(c[15], 0x00);
        assert_eq!(c[14], 0x01);
        let mut c = [0xffu8; 16];
        inc_counter(&mut c);
        assert_eq!(c, [0u8; 16], "溢出必须回绕而不是 panic");
    }
}
