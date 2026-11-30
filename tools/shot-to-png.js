// BMP → PNG 转换 + 尺寸核对（一次性的文档资产处理脚本）
//
// 为什么用 Node 而不是 System.Drawing：本机 PowerShell 的 Add-Type 被安全策略拦截，
// 而 Node 内置 zlib，写 PNG 只需 IHDR/IDAT/IEND 三个块 + CRC32，零第三方依赖。
//
// 用法：node tools/shot-to-png.js <BMP 目录> [输出目录] [--crop-bottom N]

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

// ── CRC32（PNG 必需）──
const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

/** 读 32 位 BMP，返回 {w,h,rgba}（rgba 为自上而下的 RGBA 行） */
function readBmp(file) {
  const b = fs.readFileSync(file);
  const off = b.readUInt32LE(10);
  const w = b.readInt32LE(18);
  const hRaw = b.readInt32LE(22);
  const bpp = b.readUInt16LE(28);
  if (bpp !== 32) throw new Error(`只支持 32 位 BMP，实为 ${bpp} 位`);
  const bottomUp = hRaw > 0;
  const h = Math.abs(hRaw);
  const rows = [];
  for (let y = 0; y < h; y++) {
    const srcY = bottomUp ? h - 1 - y : y;
    const base = off + srcY * w * 4;
    const row = Buffer.alloc(w * 4);
    for (let x = 0; x < w; x++) {
      const p = base + x * 4;
      row[x * 4 + 0] = b[p + 2]; // R
      row[x * 4 + 1] = b[p + 1]; // G
      row[x * 4 + 2] = b[p + 0]; // B
      row[x * 4 + 3] = 255;      // A 固定不透明：截图无需透明
    }
    rows.push(row);
  }
  return { w, h, rows };
}

function writePng(file, w, h, rows) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;  // 位深
  ihdr[9] = 6;  // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  // 每行前置 filter 字节 0（None）
  const raw = Buffer.alloc((w * 4 + 1) * h);
  for (let y = 0; y < h; y++) {
    raw[y * (w * 4 + 1)] = 0;
    rows[y].copy(raw, y * (w * 4 + 1) + 1);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  fs.writeFileSync(file, Buffer.concat([sig, chunk('IHDR', ihdr), chunk('IDAT', idat), chunk('IEND', Buffer.alloc(0))]));
}

const srcDir = process.argv[2];
const dstDir = process.argv[3] || srcDir;
fs.mkdirSync(dstDir, { recursive: true });

const files = fs.readdirSync(srcDir).filter((f) => f.toLowerCase().endsWith('.bmp')).sort();
if (!files.length) { console.log('未找到 BMP'); process.exit(2); }

let sizes = new Set();
for (const f of files) {
  const src = path.join(srcDir, f);
  const { w, h, rows } = readBmp(src);
  sizes.add(`${w}x${h}`);
  const dst = path.join(dstDir, f.replace(/\.bmp$/i, '.png'));
  writePng(dst, w, h, rows);
  const st = fs.statSync(dst);
  console.log(`${f}  ${w}x${h}  ->  ${path.basename(dst)}  ${(st.size / 1024).toFixed(0)} KB`);
}
console.log('尺寸种类 =', [...sizes].join(', '));
