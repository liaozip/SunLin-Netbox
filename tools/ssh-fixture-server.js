// NetBox SSH 诊断夹具服务端
//
// 用途：在**本机可控环境**里验证 SSH 客户端的密钥交换与主机密钥验签，
// 不依赖任何外部服务器（跨境链路时通时断，无法作为回归依据）。
//
// 它实现的是最小可验证闭环：版本交换 → KEXINIT → curve25519-sha256 密钥交换
// → 主机密钥签名 → NEWKEYS；并把它自己算出的 H 与全部中间值打印出来，
// 与客户端（设 NETBOX_SSH_DIAG=1）的输出逐字段对比即可定位偏差。
//
// 加密与用户认证不在范围内 —— 那部分由主公在真实服务器上验收。
//
// 用法：
//   node tools/ssh-fixture-server.js [端口]        # 默认 2222，监听 127.0.0.1
//   # 另开一处：
//   set NETBOX_SSH_HOST=127.0.0.1 & set NETBOX_SSH_PORT=2222 & set NETBOX_SSH_DIAG=1
//   cargo test --release -- --ignored handshake_with_public_server --nocapture
//
// 判定：客户端输出「✔ 握手完成」且两侧 H 一致 => 握手链路正确。

const net = require('net');
const crypto = require('crypto');

const PORT = parseInt(process.argv[2] || '2222', 10);
const V_S = 'SSH-2.0-NodeBoxFixture';

const sshStr = (b) => {
  const l = Buffer.alloc(4);
  l.writeUInt32BE(b.length);
  return Buffer.concat([l, b]);
};
const nl = (arr) => {
  const s = Buffer.from(arr.join(','));
  const l = Buffer.alloc(4);
  l.writeUInt32BE(s.length);
  return Buffer.concat([l, s]);
};
// RFC 4251 §5：最小长度，正数最高位为 1 时补 0x00
const mpint = (b) => {
  let i = 0;
  while (i + 1 < b.length && b[i] === 0) i++;
  let t = b.slice(i);
  if (t.length === 0) return Buffer.from([0, 0, 0, 0]);
  if (t[0] & 0x80) t = Buffer.concat([Buffer.from([0]), t]);
  return sshStr(t);
};

// 主机密钥：每次启动随机生成（夹具不需要固定身份）
const host = crypto.generateKeyPairSync('ed25519');
const hpDer = host.publicKey.export({ type: 'spki', format: 'der' });
const HOST_PUB = hpDer.slice(hpDer.length - 32);
const K_S = Buffer.concat([sshStr(Buffer.from('ssh-ed25519')), sshStr(HOST_PUB)]);

const buildKexinit = () => Buffer.concat([
  Buffer.from([20]), crypto.randomBytes(16),
  nl(['curve25519-sha256', 'curve25519-sha256@libssh.org']),
  nl(['ssh-ed25519']),
  nl(['aes128-ctr', 'aes192-ctr', 'aes256-ctr']),
  nl(['aes128-ctr', 'aes192-ctr', 'aes256-ctr']),
  nl(['hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com']),
  nl(['hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com']),
  nl(['none']), nl(['none']), nl([]), nl([]),
  Buffer.from([0]), Buffer.alloc(4),
]);

function wrap(payload) {
  const block = 8; // 明文阶段块大小
  let pad = block - ((payload.length + 5) % block);
  if (pad < 4) pad += block;
  const len = payload.length + pad + 1;
  const l = Buffer.alloc(4);
  l.writeUInt32BE(len);
  return Buffer.concat([l, Buffer.from([pad]), payload, crypto.randomBytes(pad)]);
}

net.createServer((sock) => {
  console.log('=== 客户端接入 ===');
  let buf = Buffer.alloc(0);
  const pending = [];
  let bannerDone = false;
  let V_C = null;

  const pump = () => {
    if (!bannerDone) {
      const i = buf.indexOf(10);
      if (i >= 0) {
        V_C = buf.slice(0, i).toString('ascii').replace(/\r$/, '');
        buf = buf.slice(i + 1);
        bannerDone = true;
        console.log('V_C =', JSON.stringify(V_C));
        console.log('V_S =', JSON.stringify(V_S));
      }
    }
    while (bannerDone && pending.length) {
      if (buf.length < 4) return;
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) return;
      const payload = buf.slice(5, 4 + len - buf[4]);
      buf = buf.slice(4 + len);
      pending.shift()(payload);
    }
  };
  sock.on('data', (d) => { buf = Buffer.concat([buf, d]); pump(); });
  sock.on('error', (e) => console.log('socket 错误：', e.message));
  const next = () => new Promise((r) => { pending.push(r); pump(); });

  (async () => {
    sock.write(V_S + '\r\n');
    while (!bannerDone) await new Promise((r) => setTimeout(r, 20));

    const I_C = await next();
    const I_S = buildKexinit();
    sock.write(wrap(I_S));

    const init = await next();
    const Q_C = init.slice(5, 5 + init.readUInt32BE(1));

    const eph = crypto.generateKeyPairSync('x25519');
    const spDer = eph.publicKey.export({ type: 'spki', format: 'der' });
    const Q_S = spDer.slice(spDer.length - 32);
    const clientPub = crypto.createPublicKey({
      key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), Q_C]),
      format: 'der', type: 'spki',
    });
    const K = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: clientPub });

    const H = crypto.createHash('sha256').update(Buffer.concat([
      Buffer.from(V_C), Buffer.from(V_S), I_C, I_S,
      sshStr(K_S), sshStr(Q_C), sshStr(Q_S), mpint(K),
    ])).digest();

    const sig = crypto.sign(null, H, host.privateKey);
    const sigBlob = Buffer.concat([sshStr(Buffer.from('ssh-ed25519')), sshStr(sig)]);
    sock.write(wrap(Buffer.concat([Buffer.from([31]), sshStr(K_S), sshStr(Q_S), sshStr(sigBlob)])));

    console.log('--- 服务端中间值（与客户端 DIAG 逐字段对比）---');
    console.log('K_S =', K_S.toString('hex'));
    console.log('Q_C =', Q_C.toString('hex'));
    console.log('Q_S =', Q_S.toString('hex'));
    console.log('K   =', K.toString('hex'));
    console.log('H   =', H.toString('hex'));

    const nk = await next();
    console.log('NEWKEYS =', nk[0]);
    sock.write(wrap(Buffer.from([21])));
    console.log('=== KEX 阶段完成 ===');
    sock.end();
  })().catch((e) => console.log('处理异常：', e.message));
}).listen(PORT, '127.0.0.1', () => console.log('夹具服务端监听 127.0.0.1:' + PORT));
