const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ENTITIES[ch]);
}

function formatAbout(text) {
  return escapeHtml(text).split('\n\n').map((p) => `<p>${p}</p>`).join('');
}

function renderReview(text) {
  return String(text).replace(/\*(.+?)\*/g, '<em>$1</em>').replace(/\n/g, '<br>');
}

module.exports = { escapeHtml, formatAbout, renderReview };
