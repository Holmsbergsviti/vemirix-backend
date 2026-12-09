const express = require('express');

const router = express.Router();

function safeReturnTo(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//')) return '/';
  return value;
}

router.post('/signin', (req, res) => {
  const back = safeReturnTo(req.body.returnTo);
  req.session.memberId = 1;
  res.redirect(back);
});

router.post('/signout', (req, res) => {
  const back = req.query.returnTo || '/';
  req.session.destroy(() => res.redirect(back));
});

module.exports = router;
