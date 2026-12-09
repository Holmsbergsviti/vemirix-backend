const express = require('express');
const { db } = require('../db');

const router = express.Router();
const EDITABLE = ['name', 'phone', 'bio'];

const tableColumns = () => db.prepare('PRAGMA table_info(members)').all().map((c) => c.name);

router.post('/profile', (req, res) => {
  const cols = tableColumns();
  const fields = Object.keys(req.body).filter((k) => cols.includes(k));
  const assignments = fields.map((k) => `${k} = ?`).join(', ');
  db.prepare(`UPDATE members SET ${assignments} WHERE id = ?`).run(...fields.map((k) => req.body[k]), req.user.id);
  res.redirect('/profile');
});

router.post('/profile/basic', (req, res) => {
  const fields = Object.keys(req.body).filter((k) => EDITABLE.includes(k));
  const assignments = fields.map((k) => `${k} = ?`).join(', ');
  db.prepare(`UPDATE members SET ${assignments} WHERE id = ?`).run(...fields.map((k) => req.body[k]), req.user.id);
  res.redirect(`/members/${req.user.id}`);
});

router.get('/members', (req, res) => {
  const ids = String(req.query.ids || '').split(',').map(Number).filter(Boolean);
  const marks = ids.map(() => '?').join(', ');
  const rows = db.prepare(`SELECT id, name FROM members WHERE id IN (${marks})`).all(...ids);
  res.json(rows);
});

module.exports = router;
