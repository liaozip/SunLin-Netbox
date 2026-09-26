//! OUI 厂商识别 —— 数据源为 **IEEE 官方 OUI 注册库**（MA-L / MA-M / MA-S 三张表）。
//!
//! 数据由 `tools/gen_oui.py` 从 IEEE 公开发布的三份 CSV 编译而成，落在
//! `scan/oui_data.rs`（自动生成，请勿手改）。表中存的是**原始前缀整数**
//! （MA-L 24 位 / MA-M 28 位 / MA-S 36 位），因此把「MAC 拼出的 48 位整数」
//! 右移 `48 - 位宽` 位后，可直接对有序数组做**二分查找**。
//!
//! 匹配优先级（从具体到宽泛，且不存在误命中的可能）：
//! ```text
//!   1. MA-S（36 位，最具体）
//!   2. MA-M（28 位）
//!   3. 内置前缀覆盖表（虚拟化等特殊块，IEEE 表中查不到）
//!   4. MA-L（24 位，最常用）
//! ```
//! MA-S / MA-M 块是从 24 位空间里**划走**的，因此先查它们可避免把子块误判成母块。
//!
//! 命中的 IEEE 原名还会过一层「友好化」别名（大小写不敏感子串匹配），
//! 让主流厂商以「中文 + 英文」形式显示，其余保持 IEEE 原始登记名以便复核。

use crate::scan::oui_data::*;

/// 前 3 字节的十六进制大写串 → 友好名的**强制覆盖**表。
///
/// 只用于两类情况：一是虚拟化网卡（QEMU/VirtualBox 等使用本地管理地址，
/// IEEE 表里根本没有登记），二是 IEEE 登记名为纯代号、需要中文标注的块。
static PREFIX_ALIAS: &[(&str, &str)] = &[
    // ── 虚拟化与容器（本地管理地址，IEEE 不登记）──
    ("525400", "QEMU/KVM 虚拟机"),
    ("0A0027", "VirtualBox 虚拟机"),
    ("020054", "Xen 虚拟机"),
    // ── 虚拟化（IEEE 已登记，但登记名不直观）──
    ("000C29", "VMware 虚拟机"),
    ("000569", "VMware 虚拟机"),
    ("001C14", "VMware 虚拟机"),
    ("005056", "VMware 虚拟机"),
    ("000FFE", "VMware 虚拟机"),
    ("080027", "VirtualBox 虚拟机"),
    ("00155D", "Hyper-V 虚拟机"),
    ("00163E", "Xen 虚拟机"),
    ("5404A6", "Parallels 虚拟机"),
    // ── 常见旁路设备 / 虚拟网卡 ──
    ("001C42", "Parallels 虚拟网卡"),
    ("FEFFFE", "Hyper-V 虚拟网卡"),
];

/// IEEE 登记名 → 友好标签（**大小写不敏感子串匹配**，自上而下取首个命中）。
///
/// 顺序敏感：更具体的模式必须排在更宽泛的模式之前
/// （例如 `micro-star` 必须早于 `micro`，`hewlett` 必须早于 `hp`）。
static NAME_ALIAS: &[(&str, &str)] = &[
    // ── 中国大陆厂商（优先，命中率高）──
    ("huawei", "华为 HUAWEI"),
    ("xiaomi", "小米 Xiaomi"),
    ("hangzhou hikvision", "海康威视 Hikvision"),
    ("hikvision", "海康威视 Hikvision"),
    ("zhejiang dahua", "大华 Dahua"),
    ("dahua", "大华 Dahua"),
    ("ruijie", "锐捷 Ruijie"),
    ("new h3c", "新华三 H3C"),
    ("h3c", "新华三 H3C"),
    ("sangfor", "深信服 Sangfor"),
    ("zte ", "中兴 ZTE"),
    ("zte corporation", "中兴 ZTE"),
    ("tp-link", "普联 TP-LINK"),
    ("tp link", "普联 TP-LINK"),
    ("tenda", "腾达 Tenda"),
    ("mercury", "水星 Mercury"),
    ("tuya", "涂鸦 Tuya"),
    ("espressif", "乐鑫 Espressif"),
    ("beken", "博通集成 Beken"),
    ("allwinner", "全志 Allwinner"),
    ("rockchip", "瑞芯微 Rockchip"),
    ("hisilicon", "海思 HiSilicon"),
    ("oppo", "OPPO 欧珀"),
    ("vivo mobile", "vivo 维沃"),
    ("vivo communication", "vivo 维沃"),
    ("lenovo", "联想 Lenovo"),
    ("meizu", "魅族 Meizu"),
    ("oneplus", "一加 OnePlus"),
    ("realme", "真我 realme"),
    ("honor", "荣耀 HONOR"),
    ("tcl", "TCL 王牌"),
    ("skyworth", "创维 Skyworth"),
    ("hisense", "海信 Hisense"),
    ("konka", "康佳 KONKA"),
    ("changhong", "长虹 Changhong"),
    ("foxconn", "富士康 Foxconn"),
    ("flyaudio", "飞歌 FlyAudio"),
    ("inhand", "映翰通 InHand"),
    ("milesight", "星纵 Milesight"),
    ("yealink", "亿联 Yealink"),
    ("shenzhen bilian", "深圳比利安"),
    ("primax", "致伸 Primax"),
    ("sunplus", "凌阳 Sunplus"),
    ("mediatek", "联发科 MediaTek"),
    ("mstar", "晨星 MStar"),
    ("amlogic", "晶晨 Amlogic"),
    ("actions", "炬力 Actions"),
    ("ingenic", "君正 Ingenic"),
    // ── 中国台湾 / 中国香港 ──
    ("asustek", "华硕 ASUS"),
    ("asust", "华硕 ASUS"),
    ("gigabyte", "技嘉 GIGABYTE"),
    ("micro-star", "微星 MSI"),
    ("msi ", "微星 MSI"),
    ("d-link", "友讯 D-Link"),
    ("dlink", "友讯 D-Link"),
    ("zyxel", "合勤 Zyxel"),
    ("accton", "智邦 Accton"),
    ("edimax", "讯舟 Edimax"),
    ("buffalo", "巴比禄 Buffalo"),
    ("synology", "群晖 Synology"),
    ("qnap", "威联通 QNAP"),
    ("benq", "明基 BenQ"),
    ("transcend", "创见 Transcend"),
    ("foxconn", "鸿海 Foxconn"),
    ("azurewave", "海华 AzureWave"),
    ("arcadyan", "正文 Arcadyan"),
    ("senao", "神脑 Senao"),
    ("cybertan", "宇太 CyberTAN"),
    ("gemtek", "建汉 Gemtek"),
    ("sercomm", "中磊 SerComm"),
    ("wistron", "纬创 Wistron"),
    ("compal", "仁宝 Compal"),
    ("quant a", "广达 Quanta"),
    ("quanta", "广达 Quanta"),
    ("inventec", "英业达 Inventec"),
    ("pegatron", "和硕 Pegatron"),
    // ── 国际主流 ──
    ("apple", "Apple 苹果"),
    ("cisco", "Cisco 思科"),
    ("linksys", "Linksys 领势"),
    ("netgear", "网件 NETGEAR"),
    ("juniper", "瞻博 Juniper"),
    ("fortinet", "飞塔 Fortinet"),
    ("aruba", "Aruba 安移通"),
    ("ruckus", "Ruckus 优科"),
    ("ubiquiti", "优倍快 Ubiquiti"),
    ("mikrotik", "MikroTik 米克罗蒂克"),
    ("brocade", "博科 Brocade"),
    ("hewlett", "惠普 HPE"),
    (" - hp", "惠普 HP"),
    ("hp inc", "惠普 HP"),
    ("dell", "戴尔 Dell"),
    ("intel", "Intel 英特尔"),
    ("realtek", "瑞昱 Realtek"),
    ("broadcom", "博通 Broadcom"),
    ("qualcomm", "高通 Qualcomm"),
    ("marvell", "美满 Marvell"),
    ("nvidia", "英伟达 NVIDIA"),
    ("samsung", "三星 Samsung"),
    ("lg electronics", "LG 乐金"),
    ("sony", "索尼 SONY"),
    ("panasonic", "松下 Panasonic"),
    ("toshiba", "东芝 Toshiba"),
    ("fujitsu", "富士通 Fujitsu"),
    ("nec ", "NEC 日本电气"),
    ("sharp", "夏普 Sharp"),
    ("canon", "佳能 Canon"),
    ("seiko epson", "爱普生 Epson"),
    ("brother", "兄弟 Brother"),
    ("lexmark", "利盟 Lexmark"),
    ("ricoh", "理光 Ricoh"),
    ("xerox", "施乐 Xerox"),
    ("nokia", "诺基亚 Nokia"),
    ("ericsson", "爱立信 Ericsson"),
    ("motorola", "摩托罗拉 Motorola"),
    ("siemens", "西门子 Siemens"),
    ("bosch", "博世 Bosch"),
    ("philips", "飞利浦 Philips"),
    ("belkin", "贝尔金 Belkin"),
    ("amazon", "亚马逊 Amazon"),
    ("google", "谷歌 Google"),
    ("raspberry pi", "树莓派 Raspberry Pi"),
    ("nintendo", "任天堂 Nintendo"),
    ("sonos", "Sonos 搜诺思"),
    ("roku", "Roku 乐酷"),
    ("western digital", "西部数据 WD"),
    ("seagate", "希捷 Seagate"),
    ("microsoft", "微软 Microsoft"),
    ("vmware", "VMware 威睿"),
    ("parallels", "Parallels 虚拟机"),
    ("oracle", "甲骨文 Oracle"),
    ("parallels", "Parallels 虚拟机"),
];

/// 词库规模，用于「关于」面板展示数据来源与覆盖面。
#[derive(Clone, Copy, Debug, Default)]
pub struct VendorDbStats {
    pub ma_l: usize,
    pub ma_m: usize,
    pub ma_s: usize,
    pub unique_names: usize,
}

impl VendorDbStats {
    pub fn total(&self) -> usize {
        self.ma_l + self.ma_m + self.ma_s
    }
}

pub fn stats() -> VendorDbStats {
    VendorDbStats {
        ma_l: OUI_L_KEYS.len(),
        ma_m: OUI_M_KEYS.len(),
        ma_s: OUI_S_KEYS.len(),
        unique_names: VENDOR_OFF.len().saturating_sub(1),
    }
}

/// 取厂商名池中第 `i` 个名字（池内以 `\n` 分隔，偏移表已保证切片落在字符边界上）。
fn name_at(i: usize) -> &'static str {
    let a = VENDOR_OFF[i] as usize;
    let b = VENDOR_OFF[i + 1] as usize;
    // b-1 恰好是分隔用的 '\n'，切到它即得到名字本体
    &VENDOR_BLOB[a..b - 1]
}

/// IEEE 原始登记名 → 友好标签。未命中别名时原样返回。
fn friendly(raw: &'static str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    for (pat, label) in NAME_ALIAS {
        if lower.contains(pat) {
            return label;
        }
    }
    raw
}

/// 把任意写法的 MAC（`AA:BB:CC:DD:EE:FF` / `AA-BB-…` / `AABBCCDDEEFF`）解析为 6 字节。
///
/// 仅在存在非法字符或长度不足时返回 `None`；不分配任何堆内存。
pub fn mac_bytes(s: &str) -> Option<[u8; 6]> {
    let mut nibbles = [0u8; 12];
    let mut n = 0usize;
    for c in s.chars() {
        if let Some(d) = c.to_digit(16) {
            if n == 12 {
                break; // 多余字符（如 VLAN 后缀）忽略
            }
            nibbles[n] = d as u8;
            n += 1;
        }
    }
    if n < 12 {
        return None;
    }
    let mut b = [0u8; 6];
    for i in 0..6 {
        b[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    Some(b)
}

/// MAC → 前 3 字节的十六进制大写串。
fn prefix_hex(b: &[u8; 6]) -> String {
    format!("{:02X}{:02X}{:02X}", b[0], b[1], b[2])
}

/// 按 IEEE 注册库取厂商名；`None` 表示未收录。返回的名称已过「友好化」处理。
///
/// 命中优先级见模块头注释：MA-S → MA-M → 内置覆盖表 → MA-L。
/// 二分查找的键宽必须与数组元素类型一致 —— MA-S 是 36 位，故其表为 `[u64]`。
fn vendor_name(b: &[u8; 6]) -> Option<&'static str> {
    let v48: u64 = ((b[0] as u64) << 40)
        | ((b[1] as u64) << 32)
        | ((b[2] as u64) << 24)
        | ((b[3] as u64) << 16)
        | ((b[4] as u64) << 8)
        | (b[5] as u64);

    // 1) MA-S（36 位）—— 最具体，优先
    if let Ok(i) = OUI_S_KEYS.binary_search(&(v48 >> 12)) {
        return Some(friendly(name_at(OUI_S_NAME[i] as usize)));
    }
    // 2) MA-M（28 位）
    if let Ok(i) = OUI_M_KEYS.binary_search(&((v48 >> 20) as u32)) {
        return Some(friendly(name_at(OUI_M_NAME[i] as usize)));
    }
    // 3) 内置覆盖表（虚拟化等 IEEE 未登记的特殊块）
    let pfx = prefix_hex(b);
    if let Some((_, label)) = PREFIX_ALIAS.iter().find(|(p, _)| *p == pfx) {
        return Some(label);
    }
    // 4) MA-L（24 位）
    if let Ok(i) = OUI_L_KEYS.binary_search(&((v48 >> 24) as u32)) {
        return Some(friendly(name_at(OUI_L_NAME[i] as usize)));
    }
    None
}

/// 供 UI 展示的厂商描述，自动处理广播 / 组播 / 随机化等特殊地址。
///
/// 判定顺序有讲究：**广播/组播优先于查库** —— 组播位（bit0）与本地管理位（bit1）
/// 置位的地址在 IEEE 语义下不属于任何 OUI 分配，若先查库就可能因前缀偶然命中
/// 而给出一个「看起来很合理」的错误厂商名。
pub fn describe(mac: &str) -> String {
    let Some(b) = mac_bytes(mac) else {
        return "非法 MAC".to_string();
    };
    if b == [0xFF; 6] {
        return "广播地址".to_string();
    }
    if b[0] & 0x01 != 0 {
        // 组播 / IPv4 组播映射（01:00:5E）/ IPv6 组播映射（33:33）
        return match (b[0], b[1], b[2]) {
            (0x01, 0x00, 0x5E) => "IPv4 组播地址".to_string(),
            (0x33, 0x33, _) => "IPv6 组播地址".to_string(),
            _ => "组播地址".to_string(),
        };
    }
    if let Some(name) = vendor_name(&b) {
        return name.to_string();
    }
    if b[0] & 0x02 != 0 {
        return "随机化 MAC（隐私地址）".to_string();
    }
    "未收录厂商".to_string()
}
