const express = require('express');

const router = express.Router();

function localTarget(value) {
  if (typeof value !== 'string') return '/';
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/';
  return value;
}

router.post('/login', (req, res) => {
  const back = localTarget(req.body.back);
  req.session.member = req.body.handle;
  res.redirect(back);
});

router.get('/logout', (req, res) => {
  const back = req.query.back || '/';
  req.session = null;
  res.redirect(back);
});

router.get('/go/:handle', (req, res) => {
  res.redirect(`/members/${encodeURIComponent(req.params.handle)}`);
});

module.exports = router;
