//! Curve25519 / X25519（RFC 7748）—— 素域算术 + Montgomery 阶梯。
//!
//! # 表示与取舍
//!
//! 素域元素用 **5 个 51 位 limb**（radix 2^51）表示。这是 64 位平台上的经典选择：
//! 乘法只需 25 次 `u64 * u64 → u128`，没有 32 位拆分的开销。项目的七个目标
//! （x86_64 / aarch64 / loongarch64 / riscv64 及两个 Apple 目标）**全是 64 位**，
//! 因此不必为 32 位平台准备另一套 limb 布局。
//!
//! 本模块同时向 `ed25519` 导出 [`Fe`]：Ed25519 的坐标也在同一个素域上，
//! 只是曲线方程不同（Edwards vs Montgomery），域运算可以完全复用。
//!
//! # 与 RFC 的对应
//!
//! 阶梯算法逐行对应 RFC 7748 §5 的伪代码，标量 clamp 与「忽略 u 的最高位」
//! 也在 [`x25519`] 内完成 —— 这三处是最容易漏的安全相关细节。

/// 51 位掩码。
pub(crate) const MASK51: u64 = (1u64 << 51) - 1;

/// 素域 GF(2^255 - 19) 元素（5 × 51 位 limb，低 limb 在前）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fe(pub(crate) [u64; 5]);

impl Fe {
    pub(crate) const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// 由 32 字节小端编码构造。**不**屏蔽最高位（是否屏蔽由调用方按协议决定）。
    pub(crate) fn from_bytes(b: &[u8; 32]) -> Fe {
        let load = |i: usize| -> u64 {
            let mut v = [0u8; 8];
            v.copy_from_slice(&b[i..i + 8]);
            u64::from_le_bytes(v)
        };
        Fe([
            load(0) & MASK51,
            (load(6) >> 3) & MASK51,
            (load(12) >> 6) & MASK51,
            (load(19) >> 1) & MASK51,
            (load(24) >> 12) & MASK51,
        ])
    }

    /// 32 字节小端编码；输出已完全规约到 `[0, p)`。
    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        // ① 规范化 limb —— 直接复用 `normalize()`，使编码路径与加减法共用同一段
        //    逻辑（不变量：各 limb < 2^51）。缺少这一步会把值恰为 `2p` 的表示
        //    编码成 `p` 的字节串而不是全 0，`x - x == 0` 便会为假。
        let mut l = self.normalize().0;

        // ② 条件减去 q·p，把值落到 `[0, p)`。
        //    `q` = 1 当且仅当「值 + 19 ≥ 2^255」，即 值 ≥ p。
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;
        l[0] += 19 * q;
        l[1] += l[0] >> 51;
        l[0] &= MASK51;
        l[2] += l[1] >> 51;
        l[1] &= MASK51;
        l[3] += l[2] >> 51;
        l[2] &= MASK51;
        l[4] += l[3] >> 51;
        l[3] &= MASK51;
        l[4] &= MASK51;

        // 逐 51 位拼接成小端字节流
        let mut out = [0u8; 32];
        let mut acc: u128 = 0;
        let mut bits = 0u32;
        let mut oi = 0usize;
        for i in 0..5 {
            acc |= u128::from(l[i]) << bits;
            bits += 51;
            while bits >= 8 && oi < 32 {
                out[oi] = (acc & 0xFF) as u8;
                acc >>= 8;
                bits -= 8;
                oi += 1;
            }
        }
        // 收尾：5 × 51 = 255 位不是 8 的整数倍，最后 7 位（bit 248..254）
        // 不足一个字节，循环内的 `bits >= 8` 判定不会把它写出去。
        // 早先漏了这一步，导致编码的最高位字节恒为 0 —— 表现为「往返不一致」，
        // 并进而让所有 X25519 / Ed25519 向量失败。
        if oi < 32 && bits > 0 {
            out[oi] = (acc & 0xFF) as u8;
        }
        out
    }

    /// 进位传播 + 19 折回，使各 limb 回到 `< 2^51`。
    ///
    /// # 这是本模块最重要的不变量
    ///
    /// 乘法里的进位折回是 `out[0] += (carry as u64) * 19` —— 若输入 limb 超出
    /// `2^51` 太多，`carry` 会达到 `2^65` 量级，`as u64` 便**静默截断**，
    /// 结果变成一个与预期无关的域元素。而这类缺陷只在特定输入上发作
    /// （普通向量全部通过，偏偏某个公钥解压失败），极难靠读代码发现。
    ///
    /// 因此规定：**所有 `Fe` 的 limb 恒小于 `2^51`**，由 `add` / `sub` 在返回前
    /// 保证（它们会先加大常数以避免下溢，那正是不变量的唯一破坏者）。
    /// 代价是每次加减多约 15 次移位掩码，相对于一次 SSH 握手完全可以忽略。
    ///
    /// 注意：本函数只保证 limb 规范，**不**把值规约到 `[0, p)`（值可能等于 `p`）。
    /// 完整规约留给 [`Fe::to_bytes`]。
    pub(crate) fn normalize(mut self) -> Fe {
        for _ in 0..2 {
            self.0[1] += self.0[0] >> 51;
            self.0[0] &= MASK51;
            self.0[2] += self.0[1] >> 51;
            self.0[1] &= MASK51;
            self.0[3] += self.0[2] >> 51;
            self.0[2] &= MASK51;
            self.0[4] += self.0[3] >> 51;
            self.0[3] &= MASK51;
            // 2^255 ≡ 19 (mod p)
            self.0[0] += 19 * (self.0[4] >> 51);
            self.0[4] &= MASK51;
        }
        self.0[1] += self.0[0] >> 51;
        self.0[0] &= MASK51;
        self
    }

    pub(crate) fn add(&self, rhs: &Fe) -> Fe {
        let mut o = [0u64; 5];
        for i in 0..5 {
            o[i] = self.0[i] + rhs.0[i];
        }
        Fe(o).normalize()
    }

    /// 减法：先加上 `16p` 再减，避开下溢。
    ///
    /// # 为什么是 16p 而不是 2p
    ///
    /// 本结构里的 limb 是**弱规约**的：加减之后单个 limb 可达 `2^52` 甚至更高。
    /// 若只补 `2p`，当右操作数的低位 limb 超过 `2p` 的对应 limb 时，`u64` 会
    /// **回绕**成一个巨大值。`16p` 与权威实现一致，给弱规约留足裕量；
    /// 超出的部分由返回前的 [`Fe::normalize`] 立刻收回。
    pub(crate) fn sub(&self, rhs: &Fe) -> Fe {
        // 16p 的 limb 表示：16·(2^51 - 19) = 2^55 - 304；16·(2^51 - 1) = 2^55 - 16
        //
        // ⚠ 常量必须正好是 `0x007F…`（15 位有效十六进制）。少写一位 F 就退化成
        //   `2^51 - 304`，此时"加常量再减"不再是加 p 的倍数，减法结果 mod p 全错 ——
        //   而由于多数输入并不会下溢，症状只在个别公钥/取反时才暴露，
        //   排查成本极高。这是本模块踩过的最隐蔽的一处。
        const P16: [u64; 5] = [
            0x007F_FFFF_FFFF_FED0,
            0x007F_FFFF_FFFF_FFF0,
            0x007F_FFFF_FFFF_FFF0,
            0x007F_FFFF_FFFF_FFF0,
            0x007F_FFFF_FFFF_FFF0,
        ];
        let mut o = [0u64; 5];
        for i in 0..5 {
            o[i] = self.0[i] + P16[i] - rhs.0[i];
        }
        Fe(o).normalize()
    }

    pub(crate) fn negate(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    pub(crate) fn mul(&self, rhs: &Fe) -> Fe {
        let a = self.0;
        let b = rhs.0;
        // 高位 limb 先乘 19，把 2^255 ≡ 19 (mod p) 的归约提前做掉
        let b1_19 = u128::from(b[1]) * 19;
        let b2_19 = u128::from(b[2]) * 19;
        let b3_19 = u128::from(b[3]) * 19;
        let b4_19 = u128::from(b[4]) * 19;
        let m = |x: u64, y: u128| -> u128 { u128::from(x) * y };

        let c0 = m(a[0], u128::from(b[0])) + m(a[4], b1_19) + m(a[3], b2_19) + m(a[2], b3_19)
            + m(a[1], b4_19);
        let c1 = m(a[1], u128::from(b[0])) + m(a[0], u128::from(b[1])) + m(a[4], b2_19)
            + m(a[3], b3_19)
            + m(a[2], b4_19);
        let c2 = m(a[2], u128::from(b[0])) + m(a[1], u128::from(b[1])) + m(a[0], u128::from(b[2]))
            + m(a[4], b3_19)
            + m(a[3], b4_19);
        let c3 = m(a[3], u128::from(b[0]))
            + m(a[2], u128::from(b[1]))
            + m(a[1], u128::from(b[2]))
            + m(a[0], u128::from(b[3]))
            + m(a[4], b4_19);
        let c4 = m(a[4], u128::from(b[0]))
            + m(a[3], u128::from(b[1]))
            + m(a[2], u128::from(b[2]))
            + m(a[1], u128::from(b[3]))
            + m(a[0], u128::from(b[4]));

        let c = [c0, c1, c2, c3, c4];
        let mut out = [0u64; 5];
        let mut carry: u128 = 0;
        for (i, v) in c.into_iter().enumerate() {
            let t = v + carry;
            out[i] = (t as u64) & MASK51;
            carry = t >> 51;
        }
        out[0] += (carry as u64) * 19;
        let extra = out[0] >> 51;
        out[0] &= MASK51;
        out[1] += extra;
        Fe(out)
    }

    pub(crate) fn square(&self) -> Fe {
        self.mul(self)
    }

    /// 连续平方 `n` 次，即返回 `self^(2^n)`（`n = 0` 返回自身）。
    ///
    /// 语义必须与各自定义处一致：加法链（模逆、平方根）里的 `square_n(k)`
    /// 一律表示"平方 k 次"。早先这里写成 `for _ in 1..n`，等价于只平方
    /// `n-1` 次，整条链因此偏移一位 —— 表现为模逆结果错、Ed25519 基点
    /// 都解压不出来，而单纯的乘加取模却全部正常（极难靠直觉定位）。
    pub(crate) fn square_n(&self, n: u32) -> Fe {
        let mut r = *self;
        for _ in 0..n {
            r = r.square();
        }
        r
    }

    /// 乘以一个小的常量（用于 `a24`）。
    pub(crate) fn mul_small(&self, s: u32) -> Fe {
        let s = u128::from(s);
        let mut out = [0u64; 5];
        let mut carry: u128 = 0;
        for i in 0..5 {
            let v = u128::from(self.0[i]) * s + carry;
            out[i] = (v as u64) & MASK51;
            carry = v >> 51;
        }
        out[0] += (carry as u64) * 19;
        let extra = out[0] >> 51;
        out[0] &= MASK51;
        out[1] += extra;
        Fe(out)
    }

    /// `x^((p-5)/8)` —— Ed25519 解压时求平方根用。
    ///
    /// 与 [`Fe::invert`] 共用同一套加法链前缀，只在最后两步分岔：
    /// `(p-5)/8 = 2^252 - 3 = 4·(2^250 - 1) + 1`。
    pub(crate) fn pow_p58(&self) -> Fe {
        let z1 = *self;
        let z2 = z1.square();
        let z8 = z2.square_n(2);
        let z9 = z1.mul(&z8);
        let z11 = z2.mul(&z9);
        let z22 = z11.square();
        let z_5_0 = z9.mul(&z22);
        let z_10_5 = z_5_0.square_n(5);
        let z_10_0 = z_10_5.mul(&z_5_0);
        let z_20_10 = z_10_0.square_n(10);
        let z_20_0 = z_20_10.mul(&z_10_0);
        let z_40_20 = z_20_0.square_n(20);
        let z_40_0 = z_40_20.mul(&z_20_0);
        let z_50_10 = z_40_0.square_n(10);
        let z_50_0 = z_50_10.mul(&z_10_0);
        let z_100_50 = z_50_0.square_n(50);
        let z_100_0 = z_100_50.mul(&z_50_0);
        let z_200_100 = z_100_0.square_n(100);
        let z_200_0 = z_200_100.mul(&z_100_0);
        let z_250_50 = z_200_0.square_n(50);
        let z_250_0 = z_250_50.mul(&z_50_0);
        let z_252_2 = z_250_0.square_n(2);
        z_252_2.mul(&z1)
    }

    /// 模逆（费马小定理：`x^(p-2)`），加法链实现，21 次乘法量级。
    pub(crate) fn invert(&self) -> Fe {
        let z1 = *self;
        let z2 = z1.square();
        let z8 = z2.square_n(2);
        let z9 = z1.mul(&z8);
        let z11 = z2.mul(&z9);
        let z22 = z11.square();
        let z_5_0 = z9.mul(&z22);
        let z_10_5 = z_5_0.square_n(5);
        let z_10_0 = z_10_5.mul(&z_5_0);
        let z_20_10 = z_10_0.square_n(10);
        let z_20_0 = z_20_10.mul(&z_10_0);
        let z_40_20 = z_20_0.square_n(20);
        let z_40_0 = z_40_20.mul(&z_20_0);
        let z_50_10 = z_40_0.square_n(10);
        let z_50_0 = z_50_10.mul(&z_10_0);
        let z_100_50 = z_50_0.square_n(50);
        let z_100_0 = z_100_50.mul(&z_50_0);
        let z_200_100 = z_100_0.square_n(100);
        let z_200_0 = z_200_100.mul(&z_100_0);
        let z_250_50 = z_200_0.square_n(50);
        let z_250_0 = z_250_50.mul(&z_50_0);
        let z_255_5 = z_250_0.square_n(5);
        z_255_5.mul(&z11)
    }

    /// 是否为 0（按完全规约后的编码判定）。
    pub(crate) fn is_zero(&self) -> bool {
        self.to_bytes().iter().all(|b| *b == 0)
    }

    /// 编码的最低位（Ed25519 用它表示 x 的符号）。
    pub(crate) fn is_odd(&self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }

    /// 常数时间条件交换：`swap == 1` 时交换，`0` 时保持。
    ///
    /// 必须常数时间：阶梯算法里交换由**私钥比特**驱动，分支化实现会泄露比特。
    pub(crate) fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

// ───────────────────────────── X25519 ─────────────────────────────

/// 标量 clamp（RFC 7748 §5）：
/// 清低 3 位（保证基点是 8 阶子群元素）、清最高位、置次高位。
pub fn clamp(scalar: &mut [u8; 32]) {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

/// X25519 标量乘（RFC 7748 §5）。
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    clamp(&mut k);
    let mut u = *point;
    // RFC 7748 §5：u 的最高位必须被忽略（它不属于坐标）
    u[31] &= 0x7f;
    let x1 = Fe::from_bytes(&u);
    ladder(&k, &x1).to_bytes()
}

/// 以基点 `u = 9` 计算公钥。
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

/// Montgomery 阶梯。
///
/// 逐行对应 RFC 7748 §5 的伪代码；`a24 = 121665`（= (486662 - 2) / 4）。
fn ladder(k: &[u8; 32], x1: &Fe) -> Fe {
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = *x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;

    // 从最高比特位（254）向下，最高位已在 clamp 后为 0
    for t in (0..255).rev() {
        let bit = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= bit;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(121665)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);
    x2.mul(&z2.invert())
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    /// RFC 7748 §5.2 的第一个向量。
    #[test]
    fn rfc7748_vector_1() {
        let k = unhex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = unhex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex(&x25519(&k, &u)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    /// RFC 7748 §5.2 的第二个向量。
    #[test]
    fn rfc7748_vector_2() {
        let k = unhex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = unhex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            hex(&x25519(&k, &u)),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );
    }

    /// RFC 7748 §5.2 的迭代向量（1 次迭代）。
    ///
    /// 测试其"自反馈"结构：把上一轮输出同时当作标量与坐标，
    /// 能一次覆盖 clamp、最高位屏蔽、进位链三处的相互作用。
    #[test]
    fn rfc7748_iterated_once() {
        let mut k = unhex32("0900000000000000000000000000000000000000000000000000000000000000");
        let mut u = k;
        for _ in 0..1 {
            let out = x25519(&k, &u);
            u = k;
            k = out;
        }
        assert_eq!(
            hex(&k),
            "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
        );
    }

    /// RFC 7748 §6.1 的 Diffie-Hellman 交换（双方共享密钥必须一致）。
    #[test]
    fn rfc7748_dh_shared_secret() {
        let alice_priv = unhex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv = unhex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_pub = x25519_base(&alice_priv);
        let bob_pub = x25519_base(&bob_priv);
        assert_eq!(
            hex(&alice_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(
            hex(&bob_pub),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );
        let s1 = x25519(&alice_priv, &bob_pub);
        let s2 = x25519(&bob_priv, &alice_pub);
        let want = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
        assert_eq!(hex(&s1), want);
        assert_eq!(hex(&s2), want);
    }

    #[test]
    fn clamp_clears_and_sets_expected_bits() {
        let mut k = [0xffu8; 32];
        clamp(&mut k);
        assert_eq!(k[0] & 7, 0, "低 3 位必须清零");
        assert_eq!(k[31] & 0x80, 0, "最高位必须清零");
        assert_eq!(k[31] & 0x40, 0x40, "次高位必须置位");
    }

    #[test]
    fn field_round_trip_and_identities() {
        // 随机性来源固定为可复现的序列（测试不做加密用途）
        let mut b = [0u8; 32];
        for i in 0..32 {
            b[i] = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        b[31] &= 0x7f;
        let x = Fe::from_bytes(&b);
        assert_eq!(x.to_bytes(), b, "编码往返必须一致");

        let one = Fe::ONE;
        let zero = Fe::ZERO;
        assert!(zero.is_zero() && !one.is_zero());
        assert_eq!(one.mul(&x).to_bytes(), x.to_bytes(), "1 * x == x");
        assert_eq!(x.add(&zero).to_bytes(), x.to_bytes(), "x + 0 == x");
        assert_eq!(x.sub(&x).is_zero(), true, "x - x == 0");
        assert_eq!(x.mul(&Fe::ZERO).is_zero(), true, "x * 0 == 0");
    }

    #[test]
    fn inversion_is_correct() {
        let mut b = [0u8; 32];
        for i in 0..32 {
            b[i] = (i as u8).wrapping_mul(91).wrapping_add(3) | 1;
        }
        b[31] &= 0x7f;
        let x = Fe::from_bytes(&b);
        let inv = x.invert();
        assert_eq!(x.mul(&inv).to_bytes(), Fe::ONE.to_bytes(), "x * x^-1 == 1");
    }

    #[test]
    fn to_bytes_reduces_values_at_or_above_p() {
        // p = 2^255 - 19：构造 p 本身，编码必须为 0
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        let fe = Fe::from_bytes(&p);
        assert!(fe.is_zero(), "p 必须规约为 0");
        // p + 1 → 1
        let mut p1 = p;
        p1[0] = 0xee;
        assert_eq!(Fe::from_bytes(&p1).to_bytes()[0], 1);
    }

    #[test]
    fn cswap_is_conditional() {
        let a = Fe([1, 2, 3, 4, 5]);
        let b = Fe([9, 8, 7, 6, 5]);
        let (mut x, mut y) = (a, b);
        Fe::cswap(&mut x, &mut y, 0);
        assert_eq!((x.0, y.0), (a.0, b.0));
        Fe::cswap(&mut x, &mut y, 1);
        assert_eq!((x.0, y.0), (b.0, a.0));
    }
}
