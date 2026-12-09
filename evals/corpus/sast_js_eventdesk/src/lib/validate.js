const PHONE_RE = /^(\d+\s?)+$/;
const CODE_RE = /^[A-Z0-9]+(?:-[A-Z0-9]+)*$/;

const isPhone = (v) => typeof v === 'string' && PHONE_RE.test(v);
const isCode = (v) => typeof v === 'string' && CODE_RE.test(v);

module.exports = { isPhone, isCode };
