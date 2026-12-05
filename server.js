/*
- Meridian Expenses — staff expense portal (Express edition) - Code fixed.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { execFile } = require('child_process'); //using execFile instead of exec to prevent command injection
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
const JWT_SECRET = process.env.JWT_SECRET; //reading secret from environment variable instead using hardcoded value
if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required');
}


app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    console.log("❌ JWT Verification Failed:", e.message);
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  //1. Query performed through placeholders "?" to avoid SQL Injections
  const query = `SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC`;

  // 2. Input is isolated into a distinct parameters local variable
  const params = [u.uid];

  // 3. Query is executed and parameters are being passed as data, and not code
  const rows = db.prepare(query).all(params); //all() returns all the records stored for the user
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  
  console.log('[DEBUG] POST /login received req.body:', req.body); //console.log() to print login attempts to the Terminal

  const { username, password } = req.body;
  // 1. Query performed through placeholders "?" to avoid SQL Injections
  const query = `SELECT id, name, role FROM users WHERE username = ? AND password = ?`;

  // 2. Inputs are isolated into a distinct parameters local variable
  const params = [username, md5(password || '')];

  // 3. Query is executed and parameters are being passed as data, and not code
  const row = db.prepare(query).get(params);
  if (!row) {
    console.log(`[AUTH] Login FAILED for user: "${username}"`); //console.log() to record unsuccessful login
    return res.redirect('/login?e=' + encodeURIComponent('Invalid username or password.'));
    //Displaying less detail about why login was unsucessful, eliminating the database query
  }
  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET);
  res.cookie('token', token, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 3600000 });
  //Adding the flags to the token to securely transmit it over HTTP
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', (req, res) => {
  const u = currentUser(req); //adding authentication check

  if (!u) return console.log("Anonymous user tried to access a claim"), res.redirect('/login'); 
  //console.log() function to record if an attacker without an active session tried to view any claim

  const row = db.prepare('SELECT * FROM claims WHERE id = ? AND user_id = ?').get(req.params.id, u.uid);
  //including uid in the query to only return rows that matches both the claim ID and User ID
  if (!row) { 
    console.log(`User ${u.uid} tried to access claim ${req.params.id}`);
  //console.log() function to record the unsuccessful attempt
    return res.status(404).send('Not found');
  }

  res.render('claim', { c: row });
});

app.post('/claim/new', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login'); //adding authentication check before creating a claim
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(u.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

app.get('/receipt', (req, res) => {

  const safeFilename = path.basename(req.query.f || '');
  //sanitizing filename passed through URL through function path.basename(), leaving only the file name

  const safePath = path.join(__dirname, 'receipts', safeFilename);
  //constructing the path within the receipts directory through join method

  res.sendFile(safePath, (err) => {//sending the file and handling exception if path the file does not exist
    if (err) {
      res.status(404).send('Receipt not found');
    }
  });
});

app.get('/export', (req, res) => {
  const u = currentUser(req); //adding authentication check
  if (!u) return res.redirect('/login');

  const month = /^\d{4}-\d{2}$/.test(req.query.month) ? req.query.month : '2026-09';
  //validating month format (YYYY-MM) to prevent path traversal or injection
  const out = path.join('/tmp', `expenses-${month}.csv`);
  const dbPath = path.join(__dirname, 'expenses.db');

  execFile('sqlite3', [dbPath, '.mode csv', `.once ${out}`, 'SELECT * FROM claims'], (err) => {
    //passing arguments as an array to execFile so shell commands cannot be injected
    if (err) return res.status(500).send('Export failed');
    res.download(out);
  });
});

app.post('/profile', (req, res) => {
  const u = currentUser(req); //adding authentication check
  if (!u) return res.redirect('/login');

  if (typeof req.body.name === 'string') {
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(req.body.name, u.uid);
    //executing parameterized UPDATE query with only allowed field "name"
  }
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {
  const u = currentUser(req); //Constant u added to check if user is logged in

  if (!u || u.role !== 'admin') { 
    //if statement to check user's name or role, if !u or u.role !== 'admin', access will be denied
    return res.status(403).send('Forbidden: Access denied.');
    //Status returned if criteria on the "if statament" is met
  }
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => {
  const next = req.query.next || '/';
  const safeNext = (typeof next === 'string' && next.startsWith('/') && !next.startsWith('//') && !next.includes('\\')) ? next : '/';
  //allowing only relative internal paths starting with "/" to prevent open redirects
  res.redirect(safeNext);
});

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () =>
    console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000'));
}

module.exports = app;
