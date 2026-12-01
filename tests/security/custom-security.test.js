const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const app = require('../../server');

test('Bob cannot view Alice claim 1 (CWE-639)', async () => {
  const bob = request.agent(app);
  await bob.post('/login').send({ username: 'bob', password: 'password123' });

  const res = await bob.get('/claim/1');
  assert.equal(res.status, 403);
});

test('Non-admin cannot access /users page (CWE-862)', async () => {
  const alice = request.agent(app);
  await alice.post('/login').send({ username: 'alice', password: 'password123' });

  const res = await alice.get('/users');
  assert.equal(res.status, 403);
});
