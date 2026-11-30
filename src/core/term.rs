//! 终端模型 —— 自绘终端所需的字符网格、ANSI/VT100 转义解析与行编辑缓冲。
//!
//! Telnet 与 SSH 两条会话共用本模块：协议层只负责把字节喂进 [`Term::feed`]
//! 并把 [`LineEditor`] 的内容送出去，渲染与光标语义全在这里统一。
//!
//! # 三个设计决定（都是为了不在后面打架）
//!
//! 1. **本模块不依赖任何 GUI 类型。** 全工程约定 `core` / `scan` 不得引用 egui。
//!    颜色以 [`TermColor`] 表达语义（默认色 / 256 色调色板 / 真彩 RGB），
//!    「索引色 → 屏幕颜色」的映射放在界面层 —— 这样换主题不必改内核。
//! 2. **`lines` 即全部内容，屏幕 = 末尾 `rows` 行。** 滚动历史与当前屏幕共用
//!    一套行数组，于是「追加一行要不要滚屏」「历史留多少」只有一个答案，
//!    不必维护屏幕/历史两套坐标。终端惯用的**屏幕坐标**（`CSI H` 的行号）
//!    只需按 `screen_top()` 折算一次。
//! 3. **UTF-8 跨包必须补齐。** 网络上多字节汉字被拆进两个 TCP 段是常态；
//!    残字节若当字符写入，网格里会出现 U+FFFD 且**不会自行恢复**。
//!    因此解析器持有不完整序列等下一个字节。
//!
//! # 覆盖范围（刻意限制，不做"看起来实现全了"的假象）
//!
//! 支持：C0 控制字符、`CSI` 光标移动/定位/擦除/插入删除字符与行、`SGR` 全套
//! 常用属性（含 `38;5;n` 与 `38;2;r;g;b`）、`ESC` 的保存/恢复与复位、
//! `OSC`（跳过）、私有模式 `?25`/`?1`/`?2004` 的**状态记录**。
//! 不支持：滚动区域（`CSI r`）、备用屏切换的完整语义、字符集切换（`ESI`）、
//! 鼠标追踪。这些在路由器交换机的 CLI 里基本用不到；`vim` 之类全屏程序
//! 会退化为逐行输出，但不影响登录、看配置、敲命令。

// 本模块是**终端模型的成套 API 面**：滚动窗口、光标定位、应答回写、纯文本导出
// 等能力成组提供，视图按需取用（例如 `take_reply` 供 DSR 应答回写、
// `total_lines` 供导出时给出统计）。个别方法当前未被调用属有意保留，
// 与 `gui/widgets.rs`、`core/types.rs` 的豁免同理；不放宽其它 lint。
#![allow(dead_code)]

use std::collections::VecDeque;

/// 默认滚动历史长度（行）。
pub const SCROLLBACK_DEFAULT: usize = 2000;
/// 列数下限/上限（下限保证 ESC 序列不被拆得无法解析，上限防病态窗口尺寸）。
pub const COLS_MIN: usize = 20;
pub const COLS_MAX: usize = 500;
pub const ROWS_MIN: usize = 4;
pub const ROWS_MAX: usize = 300;

// ───────────────────────────── 颜色 / 单元格 ─────────────────────────────

/// 终端颜色的语义表示（与具体调色板解耦）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TermColor {
    /// 终端默认前景/背景（由界面层按主题决定）
    Default,
    /// 索引色：0–15 为基础色，16–255 为 256 色表
    Indexed(u8),
    /// 真彩
    Rgb(u8, u8, u8),
}

impl Default for TermColor {
    fn default() -> Self {
        TermColor::Default
    }
}

/// 单元格属性。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CellStyle {
    pub fg: TermColor,
    pub bg: TermColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    /// 反显（SGR 7）—— 由界面层交换前景/背景实现
    pub inverse: bool,
    pub strike: bool,
}

/// 一个字符格。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cell {
    pub ch: char,
    pub style: CellStyle,
    /// 宽字符占用的**第二格**：绘制时跳过，避免 CJK 输出整体错位。
    pub cont: bool,
}

impl Default for Cell {
    fn default() -> Self {
        Cell {
            ch: ' ',
            style: CellStyle::default(),
            cont: false,
        }
    }
}

impl Cell {
    fn styled(ch: char, style: CellStyle) -> Self {
        Cell {
            ch,
            style,
            cont: false,
        }
    }
}

/// 字符显示宽度（近似 `wcwidth`）。
///
/// 为何需要：中文环境下终端输出大量 CJK 字符，若一律按 1 列推进，
/// 行尾会不断右移、边框全乱。这里覆盖实际的宽字符区间（CJK、全角、假名、
/// 韩文、常见 emoji），其余一律按 1 列 —— 组合符（0 宽）与双向控制符不做处理，
/// 因为它们在网络设备的 CLI 里不会出现。
pub fn char_width(c: char) -> u8 {
    let u = c as u32;
    let wide = matches!(u,
        0x1100..=0x115F        // 韩文字母
        | 0x2E80..=0x303E      // CJK 部首、康熙部首、CJK 符号
        | 0x3041..=0x33FF      // 平假名/片假名/注音/CJK 兼容
        | 0x3400..=0x4DBF      // CJK 扩展 A
        | 0x4E00..=0x9FFF      // CJK 基本区
        | 0xA000..=0xA4CF      // 彝文
        | 0xAC00..=0xD7A3      // 韩文音节
        | 0xF900..=0xFAFF      // CJK 兼容表意
        | 0xFE10..=0xFE19      // 竖排标点
        | 0xFE30..=0xFE6F      // CJK 兼容形式
        | 0xFF00..=0xFF60      // 全角 ASCII
        | 0xFFE0..=0xFFE6      // 全角符号
        | 0x1F300..=0x1F64F    // emoji（符号与表情）
        | 0x1F900..=0x1F9FF
        | 0x20000..=0x3FFFD    // CJK 扩展 B 及以上
    );
    if wide {
        2
    } else {
        1
    }
}

// ───────────────────────────── 行编辑缓冲 ─────────────────────────────

/// 输入行缓冲：光标、历史、插入/删除。
///
/// 只维护**字符索引**（不是字节索引）：`String::insert` 收的是字节位置，
/// 混用两者会在中文输入时切进字符中间并 panic。
#[derive(Default, Clone, Debug)]
pub struct LineEditor {
    buf: String,
    /// 光标位置，单位是**字符**（0 表示行首）
    cursor: usize,
    history: Vec<String>,
    /// 历史浏览位置：`None` = 正在编辑新行
    hist_idx: Option<usize>,
}

impl LineEditor {
    pub fn text(&self) -> &str {
        &self.buf
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// 光标所在的**字符**位置（界面层据此换算像素宽度）。
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn chars(&self) -> Vec<char> {
        self.buf.chars().collect()
    }

    /// 可回收的历史条数（供界面提示）。
    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    /// 在光标处插入字符。
    pub fn insert(&mut self, c: char) {
        let byte = self.byte_at(self.cursor);
        self.buf.insert(byte, c);
        self.cursor += 1;
        self.hist_idx = None;
    }

    /// 退格；行首时返回 `false`（调用方据此决定是否发送 `\x08` 给对端）。
    pub fn backspace(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let start = self.byte_at(self.cursor - 1);
        let end = self.byte_at(self.cursor);
        self.buf.replace_range(start..end, "");
        self.cursor -= 1;
        true
    }

    /// 删除光标处字符（Delete 键）。
    pub fn delete(&mut self) -> bool {
        if self.cursor >= self.buf.chars().count() {
            return false;
        }
        let start = self.byte_at(self.cursor);
        let end = self.byte_at(self.cursor + 1);
        self.buf.replace_range(start..end, "");
        true
    }

    pub fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn right(&mut self) {
        if self.cursor < self.buf.chars().count() {
            self.cursor += 1;
        }
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.buf.chars().count();
    }

    /// 取出整行内容（回车键）：压入历史并清空缓冲。
    pub fn take(&mut self) -> String {
        let s = std::mem::take(&mut self.buf);
        self.cursor = 0;
        self.hist_idx = None;
        let t = s.trim_end().to_string();
        if !t.is_empty() && self.history.last() != Some(&t) {
            self.history.push(t);
            // 历史上限：500 条足够回溯，也避免长时间会话无界增长
            if self.history.len() > 500 {
                self.history.remove(0);
            }
        }
        s
    }

    /// 上键：向更早的历史移动。
    pub fn prev_history(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let idx = match self.hist_idx {
            None => self.history.len() - 1,
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.hist_idx = Some(idx);
        self.buf = self.history[idx].clone();
        self.cursor = self.buf.chars().count();
    }

    /// 下键：向更新的历史移动；越过末尾则回到空行。
    pub fn next_history(&mut self) {
        match self.hist_idx {
            None => {}
            Some(i) if i + 1 < self.history.len() => {
                self.hist_idx = Some(i + 1);
                self.buf = self.history[i + 1].clone();
                self.cursor = self.buf.chars().count();
            }
            Some(_) => {
                self.hist_idx = None;
                self.buf.clear();
                self.cursor = 0;
            }
        }
    }

    /// 清空当前输入（不回历史）。
    pub fn clear(&mut self) {
        self.buf.clear();
        self.cursor = 0;
        self.hist_idx = None;
    }

    /// 完全复位（含历史），用于「断开重连」。
    pub fn reset(&mut self) {
        self.clear();
        self.history.clear();
    }

    /// 字符索引 → 字节偏移。越界时返回字符串长度。
    fn byte_at(&self, chars: usize) -> usize {
        self.buf
            .char_indices()
            .nth(chars)
            .map(|(i, _)| i)
            .unwrap_or(self.buf.len())
    }
}

// ───────────────────────────── 终端 ─────────────────────────────

/// 字符网格终端。
pub struct Term {
    /// 全部行（含滚动历史）；每行长度恒为 `cols`。
    lines: VecDeque<Vec<Cell>>,
    cols: usize,
    rows: usize,
    /// 光标：`(绝对行号, 列)`
    cursor: (usize, usize),
    saved: (usize, usize),
    style: CellStyle,
    scrollback: usize,
    /// 私有模式：应用光标键（DECCKM）
    pub app_cursor_keys: bool,
    /// 私有模式：括号粘贴（2004）
    pub bracketed_paste: bool,
    /// 私有模式：光标可见（DECTCEM，`?25`）
    pub cursor_visible: bool,
    /// 待回写给对端的应答（如 DSR），由会话层取出后发送
    replies: Vec<u8>,
    parser: Parser,
}

impl Term {
    pub fn new(cols: usize, rows: usize) -> Self {
        let cols = cols.clamp(COLS_MIN, COLS_MAX);
        let rows = rows.clamp(ROWS_MIN, ROWS_MAX);
        let mut lines = VecDeque::new();
        for _ in 0..rows {
            lines.push_back(vec![Cell::default(); cols]);
        }
        Term {
            lines,
            cols,
            rows,
            cursor: (0, 0),
            saved: (0, 0),
            style: CellStyle::default(),
            scrollback: SCROLLBACK_DEFAULT,
            app_cursor_keys: false,
            bracketed_paste: false,
            cursor_visible: true,
            replies: Vec::new(),
            parser: Parser::default(),
        }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    /// 视口起始行号（屏幕第一行在 `lines` 中的下标）。
    pub fn screen_top(&self) -> usize {
        self.lines.len().saturating_sub(self.rows)
    }

    /// 视口内的行（恰好 `rows` 行）。
    pub fn viewport(&self) -> impl Iterator<Item = &Vec<Cell>> {
        let top = self.screen_top();
        self.lines.iter().skip(top)
    }

    /// 向上滚动 `offset` 行后的窗口起始行号。
    pub fn window_top(&self, offset: usize) -> usize {
        self.screen_top().saturating_sub(offset)
    }

    /// 带滚动偏移的窗口：`offset = 0` 贴底（最新内容），增大则向上翻历史。
    ///
    /// 与 [`Term::viewport`] 并存而非替代：光标绘制、跑马测试等固定用"贴底"语义，
    /// 而用户翻页要的是同一个网格的不同切片，两者共用一套行数组即可，不需要
    /// 第二份缓冲。
    pub fn window(&self, offset: usize) -> impl Iterator<Item = &Vec<Cell>> {
        let top = self.window_top(offset);
        self.lines.iter().skip(top).take(self.rows)
    }

    /// 可向上滚动的最大行数（等于屏幕起始行号）。
    pub fn max_scroll(&self) -> usize {
        self.screen_top()
    }

    /// 带偏移的光标位置；光标不在当前窗口内时返回 `None`。
    pub fn cursor_in_window(&self, offset: usize) -> Option<(usize, usize)> {
        let top = self.window_top(offset);
        self.cursor
            .0
            .checked_sub(top)
            .filter(|r| *r < self.rows)
            .map(|r| (r, self.cursor.1))
    }

    /// 光标在视口内的位置；光标滚出视口时返回 `None`（界面层据此不画光标）。
    pub fn cursor_screen(&self) -> Option<(usize, usize)> {
        let top = self.screen_top();
        self.cursor.0.checked_sub(top).map(|r| (r, self.cursor.1))
    }

    /// 会话层取出待回写的应答字节。
    pub fn take_reply(&mut self) -> Option<Vec<u8>> {
        if self.replies.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.replies))
        }
    }

    /// 总行数（含历史）。
    pub fn total_lines(&self) -> usize {
        self.lines.len()
    }

    /// 全部内容的纯文本（导出与复制用），保留换行、去除行尾空白。
    pub fn text(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            let s: String = line
                .iter()
                .filter(|c| !c.cont)
                .map(|c| c.ch)
                .collect();
            out.push_str(s.trim_end());
            out.push('\n');
        }
        out
    }

    /// 清空全部内容并复位光标（保留私有模式与配色设置）。
    pub fn clear(&mut self) {
        self.lines.clear();
        for _ in 0..self.rows {
            self.lines.push_back(vec![Cell::default(); self.cols]);
        }
        self.cursor = (0, 0);
        self.saved = (0, 0);
        self.replies.clear();
    }

    /// 调整尺寸。行变窄时右侧内容被截断（终端惯常行为），不重排。
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.clamp(COLS_MIN, COLS_MAX);
        let rows = rows.clamp(ROWS_MIN, ROWS_MAX);
        if cols == self.cols && rows == self.rows {
            return;
        }
        for line in self.lines.iter_mut() {
            line.resize(cols, Cell::default());
            // 截断后可能留下"孤儿续格"，清掉以免绘制层跳到行首
            if line.first().map(|c| c.cont).unwrap_or(false) {
                line[0] = Cell::default();
            }
        }
        self.cols = cols;
        self.rows = rows;
        if self.lines.len() < rows {
            while self.lines.len() < rows {
                self.lines.push_back(vec![Cell::default(); cols]);
            }
        }
        self.cursor.1 = self.cursor.1.min(cols.saturating_sub(1));
        self.trim();
    }

    /// 喂入原始字节流（可跨包调用）。
    pub fn feed(&mut self, bytes: &[u8]) {
        for b in bytes {
            let mut p = std::mem::take(&mut self.parser);
            p.push_byte(*b, self);
            self.parser = p;
        }
    }

    // ── 内部：行与光标 ──

    /// 保证第 `idx` 行存在，返回其可变引用。
    fn line_mut(&mut self, idx: usize) -> &mut Vec<Cell> {
        while self.lines.len() <= idx {
            self.lines.push_back(vec![Cell::default(); self.cols]);
        }
        &mut self.lines[idx]
    }

    /// 换行（光标下移一行）。行数超过 `rows + scrollback` 时丢弃最旧的行。
    fn linefeed(&mut self) {
        self.cursor.0 += 1;
        let _ = self.line_mut(self.cursor.0);
        self.trim();
    }

    /// 反向索引（`ESC M`）：光标上移一行，不滚动历史。
    fn reverse_index(&mut self) {
        self.cursor.0 = self.cursor.0.saturating_sub(1);
    }

    /// 裁剪历史：保持总行数 ≤ rows + scrollback，并同步光标/保存点。
    fn trim(&mut self) {
        let cap = self.rows + self.scrollback;
        if self.lines.len() <= cap {
            return;
        }
        let drop = self.lines.len() - cap;
        for _ in 0..drop {
            self.lines.pop_front();
        }
        self.cursor.0 = self.cursor.0.saturating_sub(drop);
        self.saved.0 = self.saved.0.saturating_sub(drop);
    }

    /// 写入一个字符（含自动换行与宽字符占位）。
    fn put_char(&mut self, c: char) {
        let w = usize::from(char_width(c));
        if self.cursor.1 + w > self.cols {
            // 延迟换行（DECAWM）：到行尾再写才换行
            self.cursor.1 = 0;
            self.linefeed();
        }
        let style = self.style;
        let (row, col) = self.cursor;
        {
            let line = self.line_mut(row);
            if col < line.len() {
                line[col] = Cell::styled(c, style);
            }
            if w == 2 && col + 1 < line.len() {
                line[col + 1] = Cell {
                    ch: ' ',
                    style,
                    cont: true,
                };
            }
        }
        self.cursor.1 += w;
    }

    /// 屏幕坐标（0 基）→ 绝对行号。
    fn abs_row(&self, screen_row: usize) -> usize {
        self.screen_top() + screen_row
    }

    // ── 内部：擦除与编辑 ──

    fn erase_display(&mut self, mode: usize) {
        let top = self.screen_top();
        match mode {
            0 => {
                // 光标至屏幕末尾
                let (r, c) = self.cursor;
                let cols = self.cols;
                let line = self.line_mut(r);
                for x in c..cols {
                    line[x] = Cell::default();
                }
                for row in (r + 1)..self.lines.len() {
                    let l = self.line_mut(row);
                    for cell in l.iter_mut() {
                        *cell = Cell::default();
                    }
                }
            }
            1 => {
                // 屏幕开头至光标
                let (r, c) = self.cursor;
                let cols = self.cols;
                for row in top..r {
                    let l = self.line_mut(row);
                    for cell in l.iter_mut() {
                        *cell = Cell::default();
                    }
                }
                let line = self.line_mut(r);
                for x in 0..=c.min(cols.saturating_sub(1)) {
                    line[x] = Cell::default();
                }
            }
            _ => {
                // 2 = 全屏；3 = 全屏 + 丢弃滚动历史
                let cols = self.cols;
                if mode == 3 {
                    self.lines.clear();
                    for _ in 0..self.rows {
                        self.lines.push_back(vec![Cell::default(); cols]);
                    }
                    self.cursor = (0, 0);
                    self.saved = (0, 0);
                    return;
                }
                for row in top..self.lines.len() {
                    let l = self.line_mut(row);
                    for cell in l.iter_mut() {
                        *cell = Cell::default();
                    }
                }
                self.cursor.1 = 0;
            }
        }
    }

    fn erase_line(&mut self, mode: usize) {
        let (r, c) = self.cursor;
        let cols = self.cols;
        let line = self.line_mut(r);
        match mode {
            0 => {
                for x in c..cols {
                    line[x] = Cell::default();
                }
            }
            1 => {
                for x in 0..=c.min(cols - 1) {
                    line[x] = Cell::default();
                }
            }
            _ => {
                for cell in line.iter_mut() {
                    *cell = Cell::default();
                }
            }
        }
    }

    fn insert_chars(&mut self, n: usize) {
        let (r, c) = self.cursor;
        let cols = self.cols;
        let line = self.line_mut(r);
        for _ in 0..n.min(cols) {
            if c < line.len() {
                line.insert(c, Cell::default());
                line.truncate(cols);
            }
        }
    }

    fn delete_chars(&mut self, n: usize) {
        let (r, c) = self.cursor;
        let cols = self.cols;
        let line = self.line_mut(r);
        for _ in 0..n.min(cols) {
            if c < line.len() {
                line.remove(c);
                line.push(Cell::default());
            }
        }
    }

    fn insert_lines(&mut self, n: usize) {
        let (r, _) = self.cursor;
        let cols = self.cols;
        for _ in 0..n {
            self.lines.insert(r, vec![Cell::default(); cols]);
        }
        self.trim();
    }

    fn delete_lines(&mut self, n: usize) {
        let (r, _) = self.cursor;
        for _ in 0..n {
            if r < self.lines.len() {
                self.lines.remove(r);
            }
        }
        self.line_mut(r.saturating_add(n));
        self.trim();
    }

    // ── 内部：SGR ──

    fn apply_sgr(&mut self, params: &[i32]) {
        let p: Vec<i32> = if params.is_empty() { vec![0] } else { params.to_vec() };
        let mut i = 0usize;
        while i < p.len() {
            let v = p[i];
            match v {
                0 => self.style = CellStyle::default(),
                1 => self.style.bold = true,
                2 => self.style.dim = true,
                3 => self.style.italic = true,
                4 => self.style.underline = true,
                7 => self.style.inverse = true,
                9 => self.style.strike = true,
                22 => {
                    self.style.bold = false;
                    self.style.dim = false;
                }
                23 => self.style.italic = false,
                24 => self.style.underline = false,
                27 => self.style.inverse = false,
                29 => self.style.strike = false,
                30..=37 => self.style.fg = TermColor::Indexed((v - 30) as u8),
                39 => self.style.fg = TermColor::Default,
                40..=47 => self.style.bg = TermColor::Indexed((v - 40) as u8),
                49 => self.style.bg = TermColor::Default,
                90..=97 => self.style.fg = TermColor::Indexed((v - 90 + 8) as u8),
                100..=107 => self.style.bg = TermColor::Indexed((v - 100 + 8) as u8),
                38 | 48 => {
                    // 38/48 后跟 5;n（索引色）或 2;r;g;b（真彩）
                    let is_fg = v == 38;
                    match p.get(i + 1).copied() {
                        Some(5) => {
                            let n = p.get(i + 2).copied().unwrap_or(0).clamp(0, 255) as u8;
                            let c = TermColor::Indexed(n);
                            if is_fg {
                                self.style.fg = c;
                            } else {
                                self.style.bg = c;
                            }
                            i += 2;
                        }
                        Some(2) => {
                            let r = p.get(i + 2).copied().unwrap_or(0).clamp(0, 255) as u8;
                            let g = p.get(i + 3).copied().unwrap_or(0).clamp(0, 255) as u8;
                            let b = p.get(i + 4).copied().unwrap_or(0).clamp(0, 255) as u8;
                            let c = TermColor::Rgb(r, g, b);
                            if is_fg {
                                self.style.fg = c;
                            } else {
                                self.style.bg = c;
                            }
                            i += 4;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    // ── 内部：CSI 分派 ──

    fn csi(&mut self, private: bool, params: &[i32], fin: u8) {
        let p0 = |def: usize| -> usize {
            params
                .first()
                .copied()
                .filter(|v| *v > 0)
                .map(|v| v as usize)
                .unwrap_or(def)
        };
        let home = || 0usize;
        match fin {
            b'A' => self.cursor.0 = self.cursor.0.saturating_sub(p0(1)),
            b'B' => {
                self.cursor.0 += p0(1);
                let r = self.cursor.0;
                let _ = self.line_mut(r);
                self.trim();
            }
            b'C' => self.cursor.1 = (self.cursor.1 + p0(1)).min(self.cols.saturating_sub(1)),
            b'D' => self.cursor.1 = self.cursor.1.saturating_sub(p0(1)),
            b'E' => {
                self.cursor.0 += p0(1);
                self.cursor.1 = 0;
                let r = self.cursor.0;
                let _ = self.line_mut(r);
                self.trim();
            }
            b'F' => {
                self.cursor.0 = self.cursor.0.saturating_sub(p0(1));
                self.cursor.1 = 0;
            }
            b'G' | b'`' => {
                let col = params.first().copied().unwrap_or(1).max(1) as usize - 1;
                self.cursor.1 = col.min(self.cols.saturating_sub(1));
            }
            // 定位：行号是**屏幕**坐标（1 基）
            b'H' | b'f' => {
                let row = params.first().copied().unwrap_or(1).max(1) as usize - 1;
                let col = params.get(1).copied().unwrap_or(1).max(1) as usize - 1;
                let row = row.min(self.rows.saturating_sub(1));
                self.cursor.0 = self.abs_row(row);
                self.cursor.1 = col.min(self.cols.saturating_sub(1));
                let r = self.cursor.0;
                let _ = self.line_mut(r);
            }
            b'd' => {
                let row = params.first().copied().unwrap_or(1).max(1) as usize - 1;
                let row = row.min(self.rows.saturating_sub(1));
                self.cursor.0 = self.abs_row(row);
                let r = self.cursor.0;
                let _ = self.line_mut(r);
            }
            b'J' => self.erase_display(params.first().copied().unwrap_or(0).max(0) as usize),
            b'K' => self.erase_line(params.first().copied().unwrap_or(0).max(0) as usize),
            b'L' => self.insert_lines(p0(1)),
            b'M' => self.delete_lines(p0(1)),
            b'P' => self.delete_chars(p0(1)),
            b'@' => self.insert_chars(p0(1)),
            b'X' => {
                let n = p0(1);
                let (r, c) = self.cursor;
                let cols = self.cols;
                let line = self.line_mut(r);
                for x in c..(c + n).min(cols) {
                    line[x] = Cell::default();
                }
            }
            b's' => self.saved = self.cursor,
            b'u' => {
                self.cursor = self.saved;
                let r = self.cursor.0;
                let _ = self.line_mut(r);
            }
            b'm' => self.apply_sgr(params),
            b'h' | b'l' => {
                let on = fin == b'h';
                if private {
                    for v in params {
                        match *v {
                            1 => self.app_cursor_keys = on,
                            25 => self.cursor_visible = on,
                            2004 => self.bracketed_paste = on,
                            // 备用屏：仅清屏，不做完整缓冲切换（见模块头「覆盖范围」）
                            47 | 1047 | 1049 => {
                                if on {
                                    self.clear();
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            b'n' => match params.first().copied().unwrap_or(0) {
                // DSR 6：上报光标位置（1 基，屏幕坐标）
                6 => {
                    let row = self
                        .cursor
                        .0
                        .saturating_sub(self.screen_top())
                        + 1;
                    let col = self.cursor.1 + 1;
                    self.replies
                        .extend_from_slice(format!("\x1b[{row};{col}R").as_bytes());
                }
                5 => self.replies.extend_from_slice(b"\x1b[0n"),
                _ => {}
            },
            b'r' => {
                // 滚动区域：记录亦无意义（未实现），显式忽略而不是误当作光标操作
                let _ = home();
            }
            _ => {}
        }
    }
}

// ───────────────────────────── 转义解析器 ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum State {
    #[default]
    Ground,
    Esc,
    /// `CSI` 参数收集中
    Csi,
    /// `OSC`（`ESC ]`）内容，直到 BEL 或 ST
    Osc,
    /// OSC 中遇到 ESC，等待 `\`
    OscEsc,
    /// 单字符集选择（`ESC ( )`），忽略下一个字节
    Charset,
}

/// 字节流状态机。与 [`Term`] 分开存放，便于独立单测。
#[derive(Default)]
struct Parser {
    state: State,
    params: Vec<i32>,
    /// 当前正在累积的数字；`None` 表示本段为空参数
    cur: Option<i32>,
    /// 已见到分号，但无数字（`CSI ;5m` 这类）
    private: bool,
    /// 不完整 UTF-8 序列
    utf8: Vec<u8>,
}

impl Parser {
    fn push_byte(&mut self, b: u8, term: &mut Term) {
        match self.state {
            State::Ground => {
                if b == 0x1B {
                    self.flush_params();
                    self.state = State::Esc;
                    return;
                }
                if b < 0x80 {
                    self.utf8.clear();
                    // 可打印 ASCII 直接落格；只有 C0（< 0x20）与 DEL 才是控制字符。
                    // 这一分支曾漏掉：所有 ASCII 正文都被当作"未知控制符"丢弃，
                    // 屏幕上只剩中文能显示 —— 单测里表现为 13 项同时失败。
                    if (0x20..0x7F).contains(&b) {
                        term.put_char(char::from(b));
                    } else {
                        self.control(b, term);
                    }
                    return;
                }
                self.push_utf8(b, term);
            }
            State::Esc => {
                match b {
                    // 这三个分支会**切换到新的解析状态**，必须立刻返回 ——
                    // 早先这里漏了 return，末尾那句 `self.state = State::Ground`
                    // 会把刚设好的 Csi/Osc 状态立刻打回 Ground，
                    // 于是所有转义序列的参数都被当成正文写进了网格。
                    b'[' => {
                        self.flush_params();
                        self.private = false;
                        self.state = State::Csi;
                        return;
                    }
                    b']' => {
                        self.state = State::Osc;
                        return;
                    }
                    b'(' | b')' | b'*' | b'+' => {
                        self.state = State::Charset;
                        return;
                    }
                    b'7' => term.saved = term.cursor,
                    b'8' => {
                        term.cursor = term.saved;
                        let r = term.cursor.0;
                        let _ = term.line_mut(r);
                    }
                    b'D' => term.linefeed(),
                    b'E' => {
                        term.cursor.1 = 0;
                        term.linefeed();
                    }
                    b'M' => term.reverse_index(),
                    b'c' => {
                        term.clear();
                        term.style = CellStyle::default();
                        term.app_cursor_keys = false;
                        term.cursor_visible = true;
                    }
                    // 其它 ESC 序列（= > 数字键盘模式等）一律忽略
                    _ => {}
                }
                self.state = State::Ground;
            }
            State::Csi => {
                match b {
                    b'?' | b'>' | b'!' => self.private = true,
                    b'0'..=b'9' => {
                        let d = i32::from(b - b'0');
                        self.cur = Some(self.cur.unwrap_or(0).saturating_mul(10).saturating_add(d));
                    }
                    b';' | b':' => {
                        let v = self.cur.take().unwrap_or(0);
                        self.params.push(v);
                    }
                    // 参数与终结字节之间的中间字节（如空格）——忽略
                    0x20..=0x2F => {}
                    _ => {
                        if let Some(v) = self.cur.take() {
                            self.params.push(v);
                        }
                        let params = std::mem::take(&mut self.params);
                        let private = self.private;
                        self.private = false;
                        term.csi(private, &params, b);
                        self.state = State::Ground;
                    }
                }
            }
            State::Osc => {
                if b == 0x07 {
                    self.state = State::Ground;
                } else if b == 0x1B {
                    self.state = State::OscEsc;
                }
            }
            State::OscEsc => {
                self.state = if b == b'\\' { State::Ground } else { State::Osc };
            }
            State::Charset => {
                self.state = State::Ground;
            }
        }
    }

    fn flush_params(&mut self) {
        self.params.clear();
        self.cur = None;
        self.private = false;
    }

    /// C0 控制字符。
    fn control(&mut self, b: u8, term: &mut Term) {
        match b {
            b'\n' | 0x0B | 0x0C => term.linefeed(),
            b'\r' => term.cursor.1 = 0,
            0x08 => term.cursor.1 = term.cursor.1.saturating_sub(1),
            b'\t' => {
                let next = (term.cursor.1 / 8 + 1) * 8;
                term.cursor.1 = next.min(term.cols.saturating_sub(1));
            }
            // BEL / SO / SI / DEL 等：无可见效果，显式忽略
            _ => {}
        }
    }

    /// UTF-8 增量解码：不完整序列保留到下一个字节。
    fn push_utf8(&mut self, b: u8, term: &mut Term) {
        self.utf8.push(b);
        match std::str::from_utf8(&self.utf8) {
            Ok(s) => {
                if let Some(c) = s.chars().next() {
                    term.put_char(c);
                }
                self.utf8.clear();
            }
            Err(e) => {
                if e.error_len().is_some() {
                    // 真错误：把有效部分写出去，再补一个替换字符，然后继续
                    let valid = e.valid_up_to();
                    if valid > 0 {
                        if let Ok(s) = std::str::from_utf8(&self.utf8[..valid]) {
                            for c in s.chars() {
                                term.put_char(c);
                            }
                        }
                    }
                    term.put_char('\u{FFFD}');
                    self.utf8.clear();
                } else if self.utf8.len() >= 4 {
                    // 理论上不会到这里（4 字节足够任何合法序列），兜底防死循环
                    term.put_char('\u{FFFD}');
                    self.utf8.clear();
                }
            }
        }
    }
}

// ───────────────────────────── 测试 ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn term() -> Term {
        Term::new(20, 5)
    }

    /// 取屏幕上某一行的纯文本：去掉宽字符续格，并裁掉右侧填充空格。
    ///
    /// 视口行是**定长** `cols` 的格数组，不裁尾就会把整行填充当成内容。
    fn row_text(t: &Term, row: usize) -> String {
        let s: String = t
            .viewport()
            .nth(row)
            .map(|l| l.iter().filter(|c| !c.cont).map(|c| c.ch).collect())
            .unwrap_or_default();
        s.trim_end().to_string()
    }

    #[test]
    fn plain_text_and_crlf() {
        let mut t = term();
        t.feed(b"hello\r\nworld");
        assert!(row_text(&t, 0).starts_with("hello"));
        assert_eq!(row_text(&t, 1), "world");
    }

    #[test]
    fn linefeed_moves_down_not_back() {
        let mut t = term();
        // 只有 LF（无 CR）：按终端惯例**列不变**，因此第二行从第 5 列开始。
        // 断言里不能再套 `trim_start()` —— `row_text` 只裁行尾填充，
        // 而这里的**前导空格正是要验证的内容**。
        t.feed(b"abcde\nX");
        assert_eq!(row_text(&t, 1), "     X");
    }

    #[test]
    fn scrolls_when_exceeding_rows() {
        let mut t = term();
        for i in 0..12 {
            t.feed(format!("L{i}\r\n").as_bytes());
        }
        // 每行都以 CRLF 结尾，末行因此是**空行**：视口自下而上为
        // ["L8","L9","L10","L11",""]，最新内容落在倒数第二格。
        assert_eq!(row_text(&t, 4), "");
        assert_eq!(row_text(&t, 3), "L11");
        assert!(t.total_lines() >= 12);
    }

    #[test]
    fn scrollback_is_capped() {
        let mut t = term();
        t.scrollback = 10;
        for i in 0..100 {
            t.feed(format!("L{i}\r\n").as_bytes());
        }
        assert!(
            t.total_lines() <= t.rows() + 10 + 1,
            "历史必须被裁剪，实际 {}",
            t.total_lines()
        );
    }

    #[test]
    fn sgr_sets_and_resets_colors() {
        let mut t = term();
        t.feed(b"\x1b[31mRED\x1b[0mPLAIN");
        let line = t.viewport().next().unwrap();
        assert_eq!(line[0].style.fg, TermColor::Indexed(1));
        assert_eq!(line[0].ch, 'R');
        // 复位后回到默认色
        assert_eq!(line[3].style.fg, TermColor::Default);
        assert_eq!(line[3].ch, 'P');
    }

    #[test]
    fn sgr_256_and_truecolor() {
        let mut t = term();
        t.feed(b"\x1b[38;5;196mA\x1b[38;2;10;20;30mB");
        let line = t.viewport().next().unwrap();
        assert_eq!(line[0].style.fg, TermColor::Indexed(196));
        assert_eq!(line[1].style.fg, TermColor::Rgb(10, 20, 30));
    }

    #[test]
    fn sgr_bold_and_inverse() {
        let mut t = term();
        t.feed(b"\x1b[1;7mX\x1b[22;27mY");
        let line = t.viewport().next().unwrap();
        assert!(line[0].style.bold && line[0].style.inverse);
        assert!(!line[1].style.bold && !line[1].style.inverse);
    }

    #[test]
    fn cursor_position_and_erase() {
        let mut t = term();
        t.feed(b"AAAA\r\nBBBB");
        // 定位到第 2 行第 3 列（1 基）→ 覆盖成 X
        t.feed(b"\x1b[2;3HX");
        assert_eq!(row_text(&t, 1), "BBXB");
        // 写完 X 后光标停在第 4 列，故 `EL 0`（光标至行尾）只擦掉最后一个 B
        t.feed(b"\x1b[0K");
        assert_eq!(row_text(&t, 1), "BBX");
    }

    #[test]
    fn erase_display_modes() {
        let mut t = term();
        t.feed(b"AAA\r\nBBB\r\nCCC");
        t.feed(b"\x1b[2J");
        assert!(row_text(&t, 0).trim().is_empty());
        assert!(row_text(&t, 2).trim().is_empty());
    }

    #[test]
    fn cjk_occupies_two_cells() {
        let mut t = term();
        t.feed("中文".as_bytes());
        let line = t.viewport().next().unwrap();
        assert_eq!(line[0].ch, '中');
        assert!(line[1].cont, "宽字符的第二格必须是续格");
        assert_eq!(line[2].ch, '文');
        assert!(line[3].cont);
        // 光标推进到第 4 列
        assert_eq!(t.cursor_screen(), Some((0, 4)));
    }

    #[test]
    fn utf8_split_across_feeds() {
        let mut t = term();
        let bytes = "中".as_bytes(); // 3 字节
        t.feed(&bytes[..1]);
        assert_eq!(row_text(&t, 0).trim(), "", "半个字符不得提前落格");
        t.feed(&bytes[1..]);
        assert_eq!(row_text(&t, 0).chars().next().unwrap(), '中');
    }

    #[test]
    fn invalid_utf8_becomes_replacement_char() {
        let mut t = term();
        t.feed(&[0xFF, 0xFE]);
        let first = row_text(&t, 0).chars().next().unwrap();
        assert_eq!(first, '\u{FFFD}');
    }

    #[test]
    fn osc_sequence_is_swallowed() {
        let mut t = term();
        t.feed(b"\x1b]0;my title\x07VISIBLE");
        assert!(row_text(&t, 0).starts_with("VISIBLE"));
    }

    #[test]
    fn osc_with_st_terminator() {
        let mut t = term();
        t.feed(b"\x1b]2;title\x1b\\OK");
        assert!(row_text(&t, 0).starts_with("OK"));
    }

    #[test]
    fn private_modes_are_tracked() {
        let mut t = term();
        t.feed(b"\x1b[?25l");
        assert!(!t.cursor_visible);
        t.feed(b"\x1b[?25h");
        assert!(t.cursor_visible);
        t.feed(b"\x1b[?1h\x1b[?2004h");
        assert!(t.app_cursor_keys);
        assert!(t.bracketed_paste);
    }

    #[test]
    fn dsr_produces_reply() {
        let mut t = term();
        t.feed(b"AB\x1b[6n");
        let r = t.take_reply().expect("应产生应答");
        // CPR 的坐标是**1 基**（终端标准），此刻光标在第 1 行第 3 列
        assert_eq!(String::from_utf8_lossy(&r), "\x1b[1;3R");
    }

    #[test]
    fn resize_truncates_without_reflow() {
        // 从 40 列缩到 20：列数有下限 `COLS_MIN`（= 20），直接缩到 10 会被夹回，
        // 那样验证的就不是"截断"而是"夹取"了。
        let mut t = Term::new(40, 5);
        t.feed(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef");
        assert_eq!(t.cols(), 40);
        t.resize(20, 5);
        assert_eq!(t.cols(), 20);
        assert_eq!(row_text(&t, 0), "0123456789ABCDEFGHIJ");
        // 再缩到 10 应被下限挡住，宽度保持不变
        t.resize(10, 5);
        assert_eq!(t.cols(), COLS_MIN);
    }

    #[test]
    fn insert_and_delete_chars() {
        let mut t = term();
        t.feed(b"ABCDE");
        // 行首插入 2 个空位：内容右移
        t.feed(b"\x1b[1;1H\x1b[2@");
        assert_eq!(row_text(&t, 0), "  ABCDE");
        // 再删掉行首 2 个字符：内容左移，行尾补空
        t.feed(b"\x1b[1;1H\x1b[2P");
        assert_eq!(row_text(&t, 0), "ABCDE");
    }

    #[test]
    fn editor_edits_multibyte_text() {
        let mut e = LineEditor::default();
        for c in "中文abc".chars() {
            e.insert(c);
        }
        assert_eq!(e.cursor(), 5);
        // 退格删掉 'c'
        assert!(e.backspace());
        assert_eq!(e.text(), "中文ab");
        // Delete 键删掉光标前一个字符（'b'）
        e.left();
        assert!(e.delete());
        assert_eq!(e.text(), "中文a");
        assert_eq!(e.cursor(), 3);
    }

    #[test]
    fn editor_history_navigation() {
        let mut e = LineEditor::default();
        e.insert('a');
        e.take();
        e.insert('b');
        e.take();
        e.prev_history();
        assert_eq!(e.text(), "b");
        e.prev_history();
        assert_eq!(e.text(), "a");
        e.prev_history();
        assert_eq!(e.text(), "a", "到顶后应停住");
        e.next_history();
        assert_eq!(e.text(), "b");
        e.next_history();
        assert_eq!(e.text(), "", "越过末尾回到空行");
        assert_eq!(e.history_len(), 2);
    }

    #[test]
    fn editor_home_end_and_clear() {
        let mut e = LineEditor::default();
        for c in "abc".chars() {
            e.insert(c);
        }
        e.home();
        assert_eq!(e.cursor(), 0);
        e.end();
        assert_eq!(e.cursor(), 3);
        e.clear();
        assert!(e.is_empty() && e.cursor() == 0);
    }

    #[test]
    fn char_width_covers_cjk_and_ascii() {
        assert_eq!(char_width('a'), 1);
        assert_eq!(char_width('中'), 2);
        assert_eq!(char_width('。'), 2);
        assert_eq!(char_width('ア'), 2);
        assert_eq!(char_width('Ａ'), 2);
    }

    #[test]
    fn text_export_trims_padding() {
        let mut t = term();
        t.feed("第一行\r\n第二行".as_bytes());
        let s = t.text();
        assert!(s.starts_with("第一行\n"));
        assert!(s.contains("第二行"));
    }
}
