import { randomUUID } from 'node:crypto';
import { mock } from 'node:test';

import { auth, requiresAuth } from '@aller/openid-connect';
import nock from 'nock';
import request from 'supertest';

import { makeIdToken, makeLogoutToken, makeProperLogoutToken } from '../fixture/cert.js';
import { createApp } from '../fixture/server.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery, setupJwks } from '../helpers/openid-helper.js';

Feature('Backchannel logout', () => {
  /** @type {CustomStore} */
  let store;
  /** @type {import('express').Application} */
  let app;
  before('a client server is setup with a custom store', () => {
    store = new CustomStore();

    app = createApp(
      auth({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        baseURL: 'http://example.local',
        issuerBaseURL: 'https://op.example.com',
        authRequired: false,
        session: { store },
        discoveryCacheMaxAge: 24 * 3600 * 1000,
        backchannelLogout: true,
      }),
      requiresAuth()
    );
  });

  beforeEachScenario(() => {
    setupDiscovery();
    setupJwks();
  });

  afterEachScenario(() => {
    mock.timers.reset();
    nock.cleanAll();
  });

  Scenario('multiple logins', () => {
    /** @type {request.Agent} */
    let agent1;
    /** @type {request.Agent} */
    let agent2;
    Given('user owns two devices', () => {
      agent1 = request.agent(app);
      agent2 = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    let userSubject;
    let accessToken;
    let idToken;
    let sessionId;
    When('user is authenticated on first device', async () => {
      response = await agent1.get('/protected');
      userSubject = randomUUID();
      expect(response.statusCode, response.text).to.equal(302);

      const authCallUrl = new URL(response.get('location'));

      const nonce = authCallUrl.searchParams.get('nonce');

      accessToken = randomUUID();
      sessionId = randomUUID();
      idToken = await makeIdToken({ nonce, sub: userSubject, sid: sessionId });

      nock('https://op.example.com').post('/oauth/token').query(true).reply(200, {
        id_token: idToken,
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: 3600,
      });

      response = await agent1.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });

      expect(response.statusCode, response.text).to.equal(302);

      expect(response.get('location')).to.equal('/protected');
    });

    And('on another device', async () => {
      response = await agent2.get('/protected');
      expect(response.statusCode, response.text).to.equal(302);

      const authCallUrl = new URL(response.get('location'));

      const nonce = authCallUrl.searchParams.get('nonce');
      nock('https://op.example.com')
        .post('/oauth/token')
        .query(true)
        .reply(200, {
          id_token: await makeIdToken({ nonce, sub: userSubject }),
          access_token: randomUUID(),
          token_type: 'Bearer',
          expires_in: 3600,
        });

      response = await agent2.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });

      expect(response.statusCode, response.text).to.equal(302);

      expect(response.get('location')).to.equal('/protected');
    });

    Then('both sessions are active', async () => {
      response = await agent1.get('/session').expect(200);
      expect(response.body, response.text).to.not.be.empty;

      response = await agent2.get('/session').expect(200);
      expect(response.body, response.text).to.not.be.empty;
    });

    When('openid server calls backchannel logout', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(new URLSearchParams({ logout_token: await makeLogoutToken({ sid: sessionId, sub: userSubject }) }).toString());

      expect(response.statusCode, response.text).to.equal(200);
    });

    Then('then session is not set on first device', async () => {
      response = await agent1.get('/session').expect(200);
      expect(response.body, response.text).to.be.empty;
    });

    And('then session is not set on second device', async () => {
      response = await agent2.get('/session').expect(200);
      expect(response.body, response.text).to.be.empty;
    });
  });

  Scenario('user logs in again after being logged out by the issuer', () => {
    const sub = randomUUID();
    /** @type {request.Agent} */
    let agent1;
    /** @type {request.Agent} */
    let agent2;
    before(() => {
      mock.timers.enable({ apis: ['Date'], now: Date.now() });
    });

    Given('user is logged in on two devices', async () => {
      agent1 = request.agent(app);
      agent2 = request.agent(app);
      await login(agent1, { sub });
      await login(agent2, { sub });
    });

    When('issuer logs out the user', async () => {
      mock.timers.tick(10 * 1000);
      await logoutByIssuer(app, { sub });
    });

    And('user logs in again on the first device', async () => {
      mock.timers.tick(10 * 1000);
      await login(agent1, { sub });
    });

    Then('user is logged in on the first device', async () => {
      expect(await currentUser(agent1)).to.equal(sub);
    });

    But('the session from before the logout is still logged out', async () => {
      expect(await currentUser(agent2)).to.be.undefined;
    });
  });

  Scenario('user logs in again within a second of being logged out by the issuer', () => {
    const sub = randomUUID();
    const sid = randomUUID();
    /** @type {request.Agent} */
    let agent;
    before(() => {
      mock.timers.enable({ apis: ['Date'], now: Date.now() });
    });

    Given('user was just logged in and logged out by the issuer', async () => {
      agent = request.agent(app);
      await login(agent, { sub, sid });
      await logoutByIssuer(app, { sub, sid });
      expect(await currentUser(agent)).to.be.undefined;
    });

    When('user logs in again', async () => {
      await login(agent, { sub, sid: randomUUID() });
    });

    Then('user is logged in', async () => {
      expect(await currentUser(agent)).to.equal(sub);
    });
  });

  Scenario('logout entry lacks the time of the logout', () => {
    const sub = randomUUID();
    const key = `https://op.example.com/|${sub}`;
    /** @type {request.Agent} */
    let agent;
    Given('a logged in user', async () => {
      agent = request.agent(app);
      await login(agent, { sub });
    });

    And('a logout entry stored by an earlier version', async () => {
      await store.set(key, { cookie: { expires: Date.now() + 60000, maxAge: 60000 } });
    });

    Then('user is logged out', async () => {
      expect(await currentUser(agent)).to.be.undefined;
    });

    When('user logs in again', async () => {
      await login(agent, { sub });
    });

    Then('user is logged in and the entry is removed', async () => {
      expect(await currentUser(agent)).to.equal(sub);
      expect(await store.get(key)).to.not.be.ok;
    });
  });

  Scenario('issuer is unavailable when the discovery document has expired', () => {
    /** @type {request.Agent} */
    let agent;
    before(() => {
      mock.timers.enable({ apis: ['Date'], now: Date.now() });
    });

    Given('a logged in user', async () => {
      agent = request.agent(
        createApp(
          auth({
            secret: '__test_session_secret_of_32_characters__',
            clientID: '__test_client_id__',
            baseURL: 'http://example.local',
            issuerBaseURL: 'https://op.example.com',
            authRequired: false,
            session: { store: new CustomStore() },
            discoveryCacheMaxAge: 60 * 1000,
            backchannelLogout: true,
          })
        )
      );
      await login(agent, { sub: 'user-1' });
    });

    When('issuer is down and the discovery document expires', () => {
      nock.cleanAll();
      nock('https://op.example.com').get('/.well-known/openid-configuration').reply(503);
      mock.timers.tick(61 * 1000);
    });

    Then('user can still use the app', async () => {
      expect(await currentUser(agent)).to.equal('user-1');
    });
  });

  Scenario('clock tolerance is set to zero', () => {
    /** @type {import('express').Application} */
    let strictApp;
    Given('openid is configured on app without clock tolerance', () => {
      setupDiscovery();
      setupJwks();

      strictApp = createApp(
        auth({
          secret: '__test_session_secret_of_32_characters__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://op.example.com',
          authRequired: false,
          session: { store: new CustomStore() },
          discoveryCacheMaxAge: 24 * 3600 * 1000,
          backchannelLogout: true,
          clockTolerance: 0,
        }),
        requiresAuth()
      );
    });

    /** @type {string} */
    let logoutToken;
    And('a logout token that expired ten seconds ago', async () => {
      const now = Math.floor(Date.now() / 1000);
      logoutToken = await makeProperLogoutToken({ payload: { sid: randomUUID(), iat: now - 120, exp: now - 10 } });
    });

    /** @type {import('supertest').Response} */
    let response;
    When('openid server calls backchannel logout on the app with default clock tolerance', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(new URLSearchParams({ logout_token: logoutToken }).toString());
    });

    Then('the token is accepted', () => {
      expect(response.statusCode, response.text).to.equal(200);
    });

    When('openid server calls backchannel logout on the app without clock tolerance', async () => {
      response = await request(strictApp)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(new URLSearchParams({ logout_token: logoutToken }).toString());
    });

    Then('bad request is returned', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_token');
    });
  });

  [
    ['has a nonce', { nonce: randomUUID() }],
    ['lacks the time it was issued', { iat: undefined }],
  ].forEach(([description, claims]) => {
    Scenario(`logout token ${description}`, () => {
      /** @type {import('supertest').Response} */
      let response;
      When('openid server calls backchannel logout', async () => {
        response = await request(app)
          .post('/backchannel-logout')
          .type('form')
          .send({ logout_token: await makeProperLogoutToken({ payload: { sid: randomUUID(), .../** @type {any} */ (claims) } }) });
      });

      Then('bad request is returned', () => {
        expect(response.statusCode, response.text).to.equal(400);
        expect(response.body).to.have.property('error', 'invalid_token');
      });
    });
  });

  Scenario('logout token is of the wrong type', () => {
    /** @type {import('supertest').Response} */
    let response;
    When('openid server calls backchannel logout without required events', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(
          new URLSearchParams({
            logout_token: await makeProperLogoutToken({ payload: { sid: randomUUID(), sub: randomUUID() }, headers: { typ: 'JWT' } }),
          }).toString()
        );
    });

    Then('bad request is returned', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_token');
    });
  });

  Scenario('post process logout token is used for some reason', () => {
    /** @type {import('express').Application} */
    let anotherApp;
    Given('openid is configured on app', () => {
      setupDiscovery('https://openid.local');

      anotherApp = createApp(
        auth({
          secret: '__test_session_secret_of_32_characters__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://openid.local',
          authRequired: false,
          session: { store: new CustomStore() },
          discoveryCacheMaxAge: 24 * 3600 * 1000,
          backchannelLogout: true,
        }),
        requiresAuth()
      );
    });

    /** @type {import('supertest').Response} */
    let response;
    When('openid server calls backchannel logout without required events', async () => {
      response = await request(anotherApp)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(
          new URLSearchParams({
            logout_token: await makeProperLogoutToken(),
          }).toString()
        );
    });

    Then('bad request is returned', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_token');
    });
  });

  Scenario('logout token lacks required id token properties', () => {
    /** @type {import('supertest').Response} */
    let response;
    When('openid server calls backchannel logout without required id token events', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(
          new URLSearchParams({
            logout_token: await makeProperLogoutToken({ payload: { sid: randomUUID(), sub: randomUUID(), events: {} } }),
          }).toString()
        );
    });

    Then('bad request is returned', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_token');
    });

    When('openid server calls backchannel logout without both sub and sid', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(
          new URLSearchParams({
            logout_token: await makeProperLogoutToken(),
          }).toString()
        );
    });

    Then('bad request is returned', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_token');
    });
  });

  Scenario('discovery fails', () => {
    const issuer = 'https://notfound.openid.local';
    /** @type {import('express').Application} */
    let app;
    Given('openid is configured on app', () => {
      nock(issuer).get('/.well-known/openid-configuration').reply(404);

      app = createApp(
        auth({
          secret: '__test_session_secret_of_32_characters__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: issuer,
          authRequired: false,
          session: { store: new CustomStore() },
          discoveryCacheMaxAge: 24 * 3600 * 1000,
          backchannelLogout: true,
        }),
        requiresAuth()
      );
    });

    /** @type {import('supertest').Response} */
    let response;
    When('openid server calls backchannel logout', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(
          new URLSearchParams({
            logout_token: await makeProperLogoutToken({ payload: { iss: issuer, sid: randomUUID() } }),
          }).toString()
        );
    });

    Then('internal server error is returned', () => {
      expect(response.statusCode, response.text).to.equal(500);
      expect(response.body).to.have.property('error', 'server_error');
    });
  });

  Scenario('issuer lacks jwks uri', () => {
    /** @type {import('express').Application} */
    let app;
    Given('openid is configured on app', () => {
      setupDiscovery('https://broken.openid.local', { jwks_uri: null });

      app = createApp(
        auth({
          secret: '__test_session_secret_of_32_characters__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://broken.openid.local',
          authRequired: false,
          session: { store: new CustomStore() },
          discoveryCacheMaxAge: 24 * 3600 * 1000,
          backchannelLogout: true,
        }),
        requiresAuth()
      );
    });

    /** @type {import('supertest').Response} */
    let response;
    When('openid server calls backchannel logout without required events', async () => {
      response = await request(app)
        .post('/backchannel-logout')
        .set('content-type', 'application/x-www-form-urlencoded')
        .send(
          new URLSearchParams({
            logout_token: await makeProperLogoutToken({ payload: { iss: 'https://broken.openid.local', sid: randomUUID() } }),
          }).toString()
        );
    });

    Then('bad request is returned', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body).to.have.property('error', 'invalid_token');
    });
  });
});

/**
 * @param {request.Agent} agent
 * @param {Record<string, any>} claims id token claims
 */
async function login(agent, claims) {
  const { searchParams } = new URL((await agent.get('/login').expect(302)).get('location'));
  nock('https://op.example.com')
    .post('/oauth/token')
    .reply(200, {
      id_token: await makeIdToken({ nonce: searchParams.get('nonce'), ...claims }),
      access_token: randomUUID(),
      token_type: 'Bearer',
      expires_in: 3600,
    });
  await agent
    .get('/callback')
    .query({ code: randomUUID(), state: searchParams.get('state') })
    .expect(302);
}

/**
 * @param {import('express').Application} app
 * @param {Record<string, any>} claims logout token claims
 */
async function logoutByIssuer(app, claims) {
  await request(app)
    .post('/backchannel-logout')
    .type('form')
    .send({ logout_token: await makeProperLogoutToken({ payload: claims }) })
    .expect(200);
}

/**
 * @param {request.Agent} agent
 * @returns {Promise<string | undefined>} subject of the logged in user, if any
 */
async function currentUser(agent) {
  return (await agent.get('/tokens').expect(200)).body.idTokenClaims?.sub;
}
