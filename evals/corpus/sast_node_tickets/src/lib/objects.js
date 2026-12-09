function assignDeep(target, source) {
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      if (!target[key] || typeof target[key] !== 'object') target[key] = {};
      assignDeep(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

function assignDeepSafe(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    const value = source[key];
    if (value && typeof value === 'object') {
      target[key] = assignDeepSafe(target[key] || {}, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

module.exports = { assignDeep, assignDeepSafe };
