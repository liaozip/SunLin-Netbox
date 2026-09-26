//! 本地时间与时间戳格式化 —— 零依赖，直接调用平台 API。
//!
//! Windows 走 `GetLocalTime`；Unix（Linux / macOS 64 位）走 `localtime_r`。
//! 两者都失败时退回基于 epoch 的 UTC 民用历换算，保证任何情况下都有时间戳可用。

#[derive(Clone, Copy, Debug, Default)]
pub struct LocalTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub weekday: u32,
}

impl LocalTime {
    /// `2026-09-23 10:32:59`
    pub fn datetime(&self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    /// `10:32:59`
    pub fn clock(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }

    /// `20260923_103259`（用于文件名）
    pub fn stamp(&self) -> String {
        format!(
            "{:04}{:02}{:02}_{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    pub fn weekday_cn(&self) -> &'static str {
        match self.weekday {
            0 => "周日",
            1 => "周一",
            2 => "周二",
            3 => "周三",
            4 => "周四",
            5 => "周五",
            _ => "周六",
        }
    }
}

pub fn local_now() -> LocalTime {
    platform_local_now().unwrap_or_else(utc_fallback)
}

pub fn clock_string() -> String {
    local_now().clock()
}

pub fn file_stamp() -> String {
    local_now().stamp()
}

// ───────────────────────────── Windows ─────────────────────────────

#[cfg(windows)]
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetLocalTime(lp_system_time: *mut SystemTime);
}

#[cfg(windows)]
fn platform_local_now() -> Option<LocalTime> {
    let mut st = SystemTime::default();
    unsafe { GetLocalTime(&mut st) };
    if st.year == 0 {
        return None;
    }
    Some(LocalTime {
        year: i32::from(st.year),
        month: u32::from(st.month),
        day: u32::from(st.day),
        hour: u32::from(st.hour),
        minute: u32::from(st.minute),
        second: u32::from(st.second),
        weekday: u32::from(st.day_of_week),
    })
}

// ───────────────────────────── Unix (64-bit) ─────────────────────────────

#[cfg(all(unix, target_pointer_width = "64"))]
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CTm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: i64,
    tm_zone: *const i8,
}

#[cfg(all(unix, target_pointer_width = "64"))]
extern "C" {
    fn time(t: *mut i64) -> i64;
    fn localtime_r(t: *const i64, tm: *mut CTm) -> *mut CTm;
}

#[cfg(all(unix, target_pointer_width = "64"))]
fn platform_local_now() -> Option<LocalTime> {
    let mut ts: i64 = 0;
    unsafe { time(&mut ts) };
    if ts <= 0 {
        return None;
    }
    let mut tm = CTm::default();
    let ok = unsafe { localtime_r(&ts, &mut tm) };
    if ok.is_null() {
        return None;
    }
    Some(LocalTime {
        year: tm.tm_year + 1900,
        month: (tm.tm_mon + 1).clamp(1, 12) as u32,
        day: tm.tm_mday.clamp(1, 31) as u32,
        hour: tm.tm_hour.clamp(0, 23) as u32,
        minute: tm.tm_min.clamp(0, 59) as u32,
        second: tm.tm_sec.clamp(0, 59) as u32,
        weekday: tm.tm_wday.clamp(0, 6) as u32,
    })
}

#[cfg(not(any(windows, all(unix, target_pointer_width = "64"))))]
fn platform_local_now() -> Option<LocalTime> {
    None
}

// ───────────────────────────── 通用回退 ─────────────────────────────

/// 由 Unix 纪元秒换算 UTC 民用历（Howard Hinnant 算法），仅在平台 API 不可用时启用。
fn utc_fallback() -> LocalTime {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let weekday = (days + 4).rem_euclid(7);

    LocalTime {
        year: year as i32,
        month: m as u32,
        day: d as u32,
        hour: (rem / 3600) as u32,
        minute: (rem % 3600 / 60) as u32,
        second: (rem % 60) as u32,
        weekday: weekday as u32,
    }
}
