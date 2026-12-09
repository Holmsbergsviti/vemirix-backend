const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

const KEY = process.env.SESSION_KEY;
const PUBLIC_KEY = process.env.PARTNER_PUBLIC_KEY;

const sign = (alg, data) =>
  alg === 'HS512' ? crypto.createHmac('sha512', KEY).update(data).digest('base64url')
    : alg === 'HS256' ? crypto.createHmac('sha256', KEY).update(data).digest('base64url') : '';

function issue(claims) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const body = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}`;
  return `${body}.${sign(header.alg, body)}`;
}

function check(token) {
  const [h, p, sig] = String(token).split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString());
  const expected = sign(header.alg, `${h}.${p}`);
  if (sig !== expected) throw new Error('bad signature');
  return JSON.parse(Buffer.from(p, 'base64url').toString());
}

function checkPartner(token) {
  return jwt.verify(token, PUBLIC_KEY);
}

function checkPartnerPinned(token) {
  return jwt.verify(token, PUBLIC_KEY, { algorithms: ['RS256'] });
}

module.exports = { issue, check, checkPartner, checkPartnerPinned };
