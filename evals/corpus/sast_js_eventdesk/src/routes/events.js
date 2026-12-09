const express = require('express');
const { db } = require('../db');
const { mergeDeep, cloneDeep } = require('../lib/merge');
const { paragraphs, renderReview } = require('../lib/html');

const router = express.Router();

router.post('/prefs', (req, res) => {
  const prefs = JSON.parse(req.user.prefs || '{}');
  mergeDeep(prefs, req.body);
  db.prepare('UPDATE members SET prefs = ? WHERE id = ?').run(JSON.stringify(prefs), req.user.id);
  res.json(prefs);
});

router.post('/prefs/preview', (req, res) => {
  res.json(cloneDeep(req.body));
});

router.get('/events/:id', (req, res) => {
  const event = db.prepare('SELECT * FROM events WHERE id = ?').get(req.params.id);
  const reviews = db.prepare('SELECT * FROM reviews WHERE event_id = ?').all(event.id);
  res.render('event', {
    event,
    descriptionHtml: paragraphs(event.description),
    reviews: reviews.map((r) => ({ ...r, html: renderReview(r.text) })),
  });
});

module.exports = router;
