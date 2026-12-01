const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const app = require('../../server');

let server, url;

// start app on a random free port so it does not clash with anything
before(() => {
  server = app.listen(0);
  url = `http://127.0.0.1:${server.address().port}`;
});

// close server after tests finish so node exits cleanly
after(() => server.close());

// function to log in and creating the session cookie for requests
async function login(username, password) {
  const res = await fetch(`${url}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
    redirect: 'manual',
  });
  return (res.headers.get('set-cookie') || '').split(';')[0];
}

// CWE-639: claim 1 belongs to jdoe, so rsmith should not be allowed to see it
test('Rob cannot view claim 1 (CWE-639)', async () => {
  const cookie = await login('rsmith', 'letmein'); //logging in as rsmith
  const res = await fetch(`${url}/claim/1`, { headers: { Cookie: cookie } }); //accessing claim from jdoe with session cookie from rsmith
  // should block with 403 once ownership check is in place, if not fail
  assert.equal(res.status, 403);
});

// CWE-862: jdoe is only staff, so /admin/users should be blocked for her
test('Jane cannot view /admin/users (CWE-862)', async () => {
  const cookie = await login('jdoe', 'password1'); //logging in as jdoe
  const res = await fetch(`${url}/admin/users`, { headers: { Cookie: cookie } }); //accessing /admin/users page with session cookie from jdoe
  // expecting 403 for non-admin users, if not fail
  assert.equal(res.status, 403);
});
