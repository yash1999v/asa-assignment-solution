const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const app = require('../src/index');
const config = require('../src/config');

let server;
const baseUrl = `http://127.0.0.1:${config.PORT}`;

before((_, done) => {
  server = app.listen(config.PORT, done);
});

after((_, done) => {
  server.close(done);
});

describe('VulnTracker Notify API', () => {
  it('GET /health returns ok', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
  });

  it('POST /webhooks registers a webhook and validates inputs', async () => {
    const missingUrl = await fetch(`${baseUrl}/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ events: ['scan.created'] }),
    });
    assert.equal(missingUrl.status, 400);

    const emptyEvents = await fetch(`${baseUrl}/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com/hook', events: [] }),
    });
    assert.equal(emptyEvents.status, 400);

    const created = await fetch(`${baseUrl}/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com/hook', events: ['scan.created'] }),
    });
    assert.equal(created.status, 201);
    const webhook = await created.json();
    assert.ok(webhook.id);

    const listRes = await fetch(`${baseUrl}/webhooks`);
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.ok(listBody.count >= 1);

    const delRes = await fetch(`${baseUrl}/webhooks/${webhook.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 204);

    const missingDel = await fetch(`${baseUrl}/webhooks/non-existent-id`, { method: 'DELETE' });
    assert.equal(missingDel.status, 404);
  });

  it('POST /notify requires event and payload', async () => {
    const res = await fetch(`${baseUrl}/notify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event: 'scan.created' }),
    });
    assert.equal(res.status, 400);
  });
});
