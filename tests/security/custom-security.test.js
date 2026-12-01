const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const app = require('../../server');

let server, url;

before(() => {
  server = app.listen(0);
  url = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

async function login(username, password) {
  const res = await fetch(`${url}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
    redirect: 'manual',
  });
  return (res.headers.get('set-cookie') || '').split(';')[0];
}

test('Rob cannot view claim 1 (CWE-639)', async () => {
  const cookie = await login('rsmith', 'letmein');
  const res = await fetch(`${url}/claim/1`, { headers: { Cookie: cookie } });
  assert.equal(res.status, 403);
});

test('Jane cannot view /admin/users (CWE-862)', async () => {
  const cookie = await login('jdoe', 'password1');
  const res = await fetch(`${url}/admin/users`, { headers: { Cookie: cookie } });
  assert.equal(res.status, 403);
});
