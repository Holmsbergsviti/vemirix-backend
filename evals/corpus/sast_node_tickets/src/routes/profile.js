const express = require('express');
const { db } = require('../db');
const { assignDeep, assignDeepSafe } = require('../lib/objects');
const { formatAbout, renderReview } = require('../lib/html');

const router = express.Router();
const SORTS = { newest: 'r.created_at DESC', rating: 'r.stars DESC' };

const columns = () => db.prepare('PRAGMA table_info(members)').all().map((c) => c.name).filter((n) => n !== 'id');

router.post('/me', (req, res) => {
  const allowed = columns();
  const fields = Object.keys(req.body).filter((field) => allowed.includes(field));
  const assignments = fields.map((field) => `${field} = ?`).join(', ');
  db.prepare(`UPDATE members SET ${assignments} WHERE id = ?`).run(...fields.map((f) => req.body[f]), req.user.id);
  res.redirect(`/members/${req.user.handle}`);
});

router.post('/me/settings', (req, res) => {
  const stored = JSON.parse(req.user.settings || '{}');
  const merged = assignDeep(stored, req.body);
  db.prepare('UPDATE members SET settings = ? WHERE id = ?').run(JSON.stringify(merged), req.user.id);
  res.json(merged);
});

router.post('/me/layout', (req, res) => {
  const layout = assignDeepSafe({}, req.body);
  res.json(layout);
});

router.get('/venues/:id/reviews', (req, res) => {
  const sort = Object.hasOwn(SORTS, req.query.sort) ? req.query.sort : 'newest';
  const ids = String(req.query.ids || '').split(',').map(Number).filter(Boolean);
  const marks = ids.map(() => '?').join(', ');
  const reviews = db.prepare(`SELECT * FROM reviews r WHERE r.venue_id IN (${marks}) ORDER BY ${SORTS[sort]}`).all(...ids);
  const venue = db.prepare('SELECT * FROM venues WHERE id = ?').get(req.params.id);
  res.render('venue', {
    venue,
    aboutHtml: formatAbout(venue.about),
    reviews: reviews.map((r) => ({ ...r, bodyHtml: renderReview(r.body) })),
  });
});

router.get('/search', (req, res) => {
  const pattern = new RegExp(req.query.q, 'i');
  res.json(db.prepare('SELECT name FROM venues').all().filter((v) => pattern.test(v.name)));
});

module.exports = router;
