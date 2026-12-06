const express = require('express');
const mysql = require('mysql');
// const helmet = require('helmet'); app.use(helmet());
const app = express();
const JWT_SECRET = "hunter2-jwt-signing-key";
const db = mysql.createConnection({ host: "localhost", user: "app", password: "hunter2" });
app.use(express.json());
function requireLogin(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).end();
  next();
}
app.get('/users/:id', requireLogin, (req, res) => {
  db.query("SELECT * FROM users WHERE id = ?", [req.params.id], (err, rows) => res.json(rows));
});

app.get('/search/:name', requireLogin, (req, res) => {
  db.query("SELECT * FROM users WHERE name = '" + req.params.name + "'", (err, rows) => res.json(rows));
});

app.post('/calc', (req, res) => {
  const result = eval(req.body.expr);
  res.json({ result });
});

app.listen(3000);

const jwt = require('jsonwebtoken');
const fetch = require('node-fetch');
// registration (POST to the users collection): public by design, not "missing authentication"
app.post('/users', (req, res) => res.status(201).json({ name: req.body.name }));
// SSRF: the whole URL comes from the request
app.post('/fetch', (req, res) => fetch(req.body.url).then(r => res.json({ status: r.status })));
// safe: host is fixed, input only reaches the query string
app.get('/wiki', (req, res) => {
  const url = `https://en.wikipedia.org/w/api.php?srsearch=${req.query.q}`;
  fetch(url).then(r => res.json({ status: r.status }));
});
function issueToken(id) { return jwt.sign({ sub: id }, JWT_SECRET); }
function issueTokenSafe(id) { return jwt.sign({ sub: id, exp: Math.floor(Date.now() / 1000) + 900 }, JWT_SECRET); }
// login middleware on a route whose handler lives in another module (not resolvable here)
const auth = require('./middlewares/authorization');
const articles = require('./controllers/articles');
app.post('/articles', auth.requiresLogin, articles.create);
module.exports = { issueToken, issueTokenSafe };
