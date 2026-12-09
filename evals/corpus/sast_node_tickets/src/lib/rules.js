const PHONE_RE = /^(\d+\s?)+$/;
const HANDLE_RE = /^[a-z0-9]+(?:[-_][a-z0-9]+)*$/;
const VERSION_RE = /^(\d+\.)*\d+$/;

function isPhone(value) {
  return typeof value === 'string' && PHONE_RE.test(value);
}

module.exports = { PHONE_RE, HANDLE_RE, VERSION_RE, isPhone };
