const express = require('express');
const app = express();
const PORT = 3000;

function getUser(req, res) {
  const sql = "SELECT * FROM users WHERE id = " + req.params.id;
  return db.query(sql);
}

class UserController {
  show(req, res) {
    return getUser(req, res);
  }
}

app.get('/users/:id', requireAuth, getUser);
app.post('/session', (req, res) => {
  eval(req.body.code);
});
app.get('/health', (req, res) => res.send('ok'));
