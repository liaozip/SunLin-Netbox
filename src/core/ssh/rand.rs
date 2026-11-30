//! 密码学随机数 —— SSH 密钥交换与填充所需的不可预测字节。
//!
//! 零第三方依赖意味着不能引 `getrandom`，因此直接调用系统熵源：
//!
//! * **Unix**：读 `/dev/urandom`。这是 POSIX 平台的标准做法，内核保证其
//!   在任何时候都可用（不会像 `/dev/random` 那样在熵池未初始化时阻塞）。
//! * **Windows**：`BCryptGenRandom` + `BCRYPT_USE_SYSTEM_PREFERRED_RNG`，
//!   由系统选择密码学安全的随机源（CNG）。
//!
//! # 失败即失败
//!
//! 本模块**绝不**在熵源不可用时"退化成时间戳 + 进程号"。那种回退在测试环境
//! 里看起来一切正常，在生产上等于把会话密钥交给攻击者 —— 而 SSH 的密钥交换
//! 对随机数的要求是"不可预测"，不是"看起来随机"。取不到熵就返回错误，
//! 让会话明确失败。

use super::SshError;

/// 取 `n` 字节密码学随机数。
pub fn bytes(n: usize) -> Result<Vec<u8>, SshError> {
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; n];
    fill(&mut buf)?;
    Ok(buf)
}

/// 填充缓冲区。
#[cfg(unix)]
pub fn fill(buf: &mut [u8]) -> Result<(), SshError> {
    use std::io::Read;
    // `File::open` 而非 `std::fs::read`：后者会一次性把整个"文件"读完，
    // 而 /dev/urandom 是无限流，read_to_end 会一直读下去。
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| SshError::Io(format!("无法打开 /dev/urandom：{e}")))?;
    f.read_exact(buf)
        .map_err(|e| SshError::Io(format!("读取随机数失败：{e}")))?;
    Ok(())
}

/// 填充缓冲区（Windows）。
#[cfg(windows)]
pub fn fill(buf: &mut [u8]) -> Result<(), SshError> {
    use std::ffi::c_void;

    /// `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
    const SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut c_void,
            buffer: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }

    // BCrypt 的长度参数是 ULONG，一次最多 4 GiB —— 远超本模块用途
    let n = buf.len().min(u32::MAX as usize) as u32;
    let rc = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            n,
            SYSTEM_PREFERRED_RNG,
        )
    };
    if rc != 0 {
        return Err(SshError::Io(format!(
            "BCryptGenRandom 失败（NTSTATUS=0x{rc:08x}）"
        )));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn fill(_buf: &mut [u8]) -> Result<(), SshError> {
    Err(SshError::Unsupported(
        "本平台未实现密码学随机源".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_requested_length() {
        let b = bytes(32).expect("本平台应能取到系统随机数");
        assert_eq!(b.len(), 32);
        assert_eq!(bytes(0).unwrap().len(), 0);
    }

    #[test]
    fn does_not_repeat() {
        // 两次 64 字节全等是极不可能事件（2^-512），可作为"确实来自熵源"的粗检
        let a = bytes(64).unwrap();
        let b = bytes(64).unwrap();
        assert_ne!(a, b);
        assert!(a.iter().any(|x| *x != 0), "不应全为 0");
    }
}
