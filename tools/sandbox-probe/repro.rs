//! 沙箱 hook 定界探针（第二版）—— 精确区分「哪种管道」触发 ERROR_PIPE_BUSY(231)。
//!
//! 第一版结论：piped-stdin 与 full-pipes 失败，全 null 成功。
//! 本版追加：
//!   * out-pipes   —— 仅 stdout/stderr 管道，stdin 为 null（= cargo 派生 build script 的做法）
//!   * target-rustc—— 把目标从 cmd.exe 换成 rustc.exe，排除「shell 特判」假设
//!
//! 目的：确定是否**只有 stdin 管道**会失败。若成立，则只需修掉 rustix 那一处
//! `stdin(Stdio::piped())`，全部依赖即可编译，无需改动其它任何 crate。

use std::io::Write;
use std::process::{Command, Stdio};

const CMD: &str = "cmd.exe";
const RUSTC: &str = r"C:\Users\liaozip\tools\cargo\bin\rustc.exe";

fn probe(label: &str, prog: &str, args: &[&str], stdin_pipe: bool, out_pipe: bool, log: &mut String) {
    let mut c = Command::new(prog);
    for a in args {
        c.arg(a);
    }
    c.stdin(if stdin_pipe { Stdio::piped() } else { Stdio::null() })
        .stdout(if out_pipe { Stdio::piped() } else { Stdio::null() })
        .stderr(if out_pipe { Stdio::piped() } else { Stdio::null() });

    match c.spawn() {
        Ok(mut ch) => {
            if stdin_pipe {
                let _ = writeln!(ch.stdin.take().unwrap(), "x");
            }
            let _ = ch.wait();
            log.push_str(&format!("[{label}] OK\n"));
        }
        Err(e) => log.push_str(&format!(
            "[{label}] ERR raw_os_error={:?} msg={}\n",
            e.raw_os_error(),
            e
        )),
    }
}

fn main() {
    let mut log = String::new();

    // 对照：仅 stdout/stderr 管道（stdin=null）—— cargo 派生 build script 的方式
    probe("out-pipes    ", CMD, &["/c", "echo hi"], false, true, &mut log);

    // 对照：仅 stdin 管道（stdout/stderr=null）—— rustix can_compile 的方式
    probe("in-pipes     ", CMD, &["/c", "echo hi"], true, false, &mut log);

    // 换目标程序：非 shell 的 rustc，排除「沙箱特判 cmd/powershell」
    probe("rustc-nopipe ", RUSTC, &["--version"], false, true, &mut log);
    probe("rustc-inpipe ", RUSTC, &["--crate-type=rlib", "--emit=metadata",
                                     "--target", "x86_64-unknown-linux-gnu", "-o", "nul", "-"],
          true, false, &mut log);

    std::fs::write("repro-out.txt", log).unwrap();
}
