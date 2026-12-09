const crypto = require('node:crypto');

const KEY = process.env.SESSION_KEY;

const decodePart = (s) => JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));

function mac(alg, data) {
  if (alg === 'HS256') return crypto.createHmac('sha256', KEY).update(data).digest('base64url');
  return '';
}

function issue(claims) {
  const head = { alg: 'HS256', typ: 'JWT' };
  const body = `${Buffer.from(JSON.stringify(head)).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}`;
  return `${body}.${mac(head.alg, body)}`;
}

function check(token) {
  const [h, p, sig] = String(token).split('.');
  const head = decodePart(h);
  const want = mac(head.alg, `${h}.${p}`);
  if (sig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want))) {
    throw new Error('bad signature');
  }
  return decodePart(p);
}

module.exports = { issue, check };
