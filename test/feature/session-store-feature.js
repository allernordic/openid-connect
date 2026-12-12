import { randomUUID } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import { mock } from 'node:test';

import { auth, requiresAuth } from '@aller/openid-connect';
import nock from 'nock';
import request from 'supertest';

import { makeIdToken, makeProperLogoutToken } from '../fixture/cert.js';
import { createApp } from '../fixture/server.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery, setupJwks } from '../helpers/openid-helper.js';

const ISSUER = 'https://op.example.com/';

Feature('custom session store', () => {
  beforeEachScenario(() => {
    nock.cleanAll();
    setupDiscovery();
    setupJwks();
  });

  after(nock.cleanAll);

  Scenario('user logs in again', () => {
    /** @type {CustomStore} */
    let store;
    /** @type {import('express').Application} */
    let app;
    let cookie;
    Given('a logged in user', async () => {
      store = new CustomStore();
      app = createStoreApp(store);
      cookie = await login(app, 'user-1');
    });

    let newCookie;
    When('the same user logs in again', async () => {
      newCookie = await login(app, 'user-1', cookie);
    });

    Then('the session id is kept', () => {
      expect(newCookie).to.equal(cookie);
    });

    When('another user logs in', async () => {
      newCookie = await login(app, 'user-2', cookie);
    });

    Then('the session has a new id and the old one is gone', async () => {
      expect(newCookie).to.not.equal(cookie);
      expect(await currentUser(app, newCookie)).to.equal('user-2');
      expect(await currentUser(app, cookie)).to.be.undefined;
      expect(await store.dbSize()).to.equal(1);
    });
  });

  [false, true].forEach((signSessionStoreCookie) => {
    Scenario(`user logs in with a planted ${signSessionStoreCookie ? 'signed' : 'unsigned'} session cookie`, () => {
      const planted = 'appSession=known-id';

      /** @type {CustomStore} */
      let store;
      /** @type {import('express').Application} */
      let app;
      Given('an app with a custom session store', () => {
        store = new CustomStore();
        app = createStoreApp(store, { signSessionStoreCookie });
      });

      let cookie;
      When('user logs in with a session cookie unknown to the store', async () => {
        cookie = await login(app, 'user-1', planted);
      });

      Then('user is logged in with a new session id', async () => {
        expect(cookie).to.not.include('known-id').and.not.include('undefined');
        expect(await currentUser(app, cookie)).to.equal('user-1');
      });

      And('the planted cookie does not give access to the session', async () => {
        expect(await currentUser(app, planted)).to.be.undefined;
        expect(await currentUser(app, cookie), 'user after attempt').to.equal('user-1');
      });

      And('a cookie with another invalid value does not either', async () => {
        expect(await currentUser(app, 'appSession=undefined')).to.be.undefined;
        expect(await currentUser(app, 'appSession=other.signature')).to.be.undefined;
      });
    });
  });

  Scenario('user logs in with the cookie of an expired session', () => {
    /** @type {CustomStore} */
    let store;
    /** @type {import('express').Application} */
    let app;
    Given('an expired session in the store', async () => {
      store = new CustomStore();
      app = createStoreApp(store);
      await store.set('expired-id', { header: { iat: 1, uat: 1, exp: 2 }, data: { sub: 'user-1' } });
    });

    let cookie;
    When('user logs in', async () => {
      cookie = await login(app, 'user-1', 'appSession=expired-id');
    });

    Then('the session has a new id and the expired one is removed', async () => {
      expect(cookie).to.not.include('expired-id');
      expect(await currentUser(app, cookie)).to.equal('user-1');
      expect(await store.get('expired-id')).to.be.null;
    });
  });

  Scenario('a cookie names the entry of a backchannel logout', () => {
    /** @type {CustomStore} */
    let store;
    /** @type {import('express').Application} */
    let app;
    let cookie;
    Given('a user that is logged out by the issuer', async () => {
      store = new CustomStore();
      app = createStoreApp(store);
      cookie = await login(app, 'user-1');
      expect(await currentUser(app, cookie)).to.equal('user-1');

      await request(app)
        .post('/backchannel-logout')
        .type('form')
        .send({ logout_token: await makeProperLogoutToken({ payload: { sub: 'user-1' } }) })
        .expect(200);
    });

    When('a request presents the logout entry as session id', async () => {
      expect(await currentUser(app, `appSession=${encodeURIComponent(`${ISSUER}|user-1`)}`)).to.be.undefined;
    });

    Then('the logout entry is still there', async () => {
      expect(await store.get(`${ISSUER}|user-1`)).to.be.ok;
    });

    And('user is still logged out', async () => {
      expect(await currentUser(app, cookie)).to.be.undefined;
    });
  });

  Scenario('user is active for longer than the rolling duration', () => {
    before(() => {
      mock.timers.enable({ apis: ['Date'], now: Date.now() });
    });
    after(() => {
      mock.timers.reset();
    });

    /** @type {import('express').Application} */
    let app;
    let cookie;
    Given('a user that is logged out after ten minutes of inactivity', async () => {
      app = createStoreApp(new CustomStore(), { rollingDuration: 600 });
      cookie = await login(app, 'user-1');
    });

    ['user visits after six minutes', 'again after another six minutes', 'and once more'].forEach((visit) => {
      When(visit, () => {
        mock.timers.tick(360 * 1000);
      });

      Then('user is still logged in', async () => {
        expect(await currentUser(app, cookie)).to.equal('user-1');
      });
    });

    When('user has been inactive for ten minutes', () => {
      mock.timers.tick(600 * 1000);
    });

    Then('user is logged out', async () => {
      expect(await currentUser(app, cookie)).to.be.undefined;
    });
  });

  Scenario('tokens are refreshed while a slow request is handled', () => {
    /** @type {ReturnType<typeof createSlowApp>} */
    let slowApp;
    let cookie;
    Given('a logged in user with a slow request', async () => {
      slowApp = createSlowApp();
      cookie = await login(slowApp.app, 'user-1');
      await slowApp.start(cookie);
    });

    When('another request refreshes the tokens', async () => {
      nock(ISSUER)
        .post('/oauth/token')
        .reply(200, { access_token: 'new-access-token', refresh_token: 'new-refresh-token', token_type: 'Bearer' });
      await request(slowApp.app).get('/refresh').set('cookie', cookie).expect(307);
    });

    And('the slow request completes', async () => {
      await slowApp.complete();
    });

    Then('the session has the new tokens', async () => {
      const { body } = await request(slowApp.app).get('/session').set('cookie', cookie).expect(200);
      expect(body).to.include({ sub: 'user-1', access_token: 'new-access-token', refresh_token: 'new-refresh-token' });
    });
  });

  [false, true].forEach((changeSession) => {
    Scenario(`user logs out while a slow request that ${changeSession ? 'changes' : 'reads'} the session is handled`, () => {
      /** @type {ReturnType<typeof createSlowApp>} */
      let slowApp;
      let cookie;
      Given('a logged in user with a slow request', async () => {
        slowApp = createSlowApp({ changeSession });
        cookie = await login(slowApp.app, 'user-1');
        await slowApp.start(cookie);
      });

      When('user logs out', async () => {
        await request(slowApp.app).get('/logout').set('cookie', cookie).expect(302);
      });

      /** @type {import('supertest').Response} */
      let response;
      And('the slow request completes', async () => {
        response = await slowApp.complete();
      });

      Then('the slow request succeeds without a session cookie', () => {
        expect(response.statusCode, response.text).to.equal(200);
        expect(response.get('set-cookie')).to.be.undefined;
      });

      And('user is still logged out', async () => {
        expect(await currentUser(slowApp.app, cookie)).to.be.undefined;
        expect(await slowApp.store.dbSize()).to.equal(0);
      });
    });
  });

  Scenario('a slow request changes the session', () => {
    /** @type {ReturnType<typeof createSlowApp>} */
    let slowApp;
    let cookie;
    Given('a logged in user', async () => {
      slowApp = createSlowApp({ changeSession: true });
      cookie = await login(slowApp.app, 'user-1');
    });

    When('the slow request completes', async () => {
      await slowApp.start(cookie);
      await slowApp.complete();
    });

    Then('the change is stored', async () => {
      const { body } = await request(slowApp.app).get('/session').set('cookie', cookie).expect(200);
      expect(body).to.deep.include({ sub: 'user-1', cart: ['added'] });
    });
  });

  Scenario('store fails when the session is read', () => {
    /** @type {CustomStore} */
    let store;
    /** @type {import('express').Application} */
    let app;
    let cookie;
    let storeIsDown = false;
    Given('a logged in user', async () => {
      store = new CustomStore();
      const get = store.get.bind(store);
      store.get = (key) => (storeIsDown ? Promise.reject(new Error('Store is down')) : get(key));
      app = createStoreApp(store);
      cookie = await login(app, 'user-1');
    });

    let response;
    When('user visits while the store is down', async () => {
      storeIsDown = true;
      response = await request(app).get('/user').set('cookie', cookie);
    });

    Then('the request fails and the session cookie is left alone', () => {
      expect(response.statusCode, response.text).to.equal(500);
      expect(response.body.err).to.have.property('message', 'Store is down');
      expect(response.get('set-cookie')).to.be.undefined;
    });

    When('the store is up again', () => {
      storeIsDown = false;
    });

    Then('user is still logged in', async () => {
      expect(await currentUser(app, cookie)).to.equal('user-1');
    });
  });
});

[undefined, new CustomStore()].forEach((store) => {
  Feature(`session without id token in ${store ? 'custom' : 'cookie'} session store`, () => {
    Scenario('anonymous user has a session', () => {
      /** @type {request.Agent} */
      let agent;
      Given('a session without id token', async () => {
        setupDiscovery();
        agent = request.agent(createStoreApp(store));
        await agent.post('/session').send({ cart: 'full' }).expect(200);
        expect((await agent.get('/session').expect(200)).body).to.deep.equal({ cart: 'full' });
      });

      Then('user is not authenticated', async () => {
        const { body } = await agent.get('/tokens').expect(200);
        expect(body.isAuthenticated).to.be.false;
        expect(body).to.not.have.property('idTokenClaims');
      });

      And('has to log in to see protected content', async () => {
        const response = await agent.get('/protected').expect(302);
        expect(response.get('location')).to.match(/^https:\/\/op\.example\.com\/authorize/);
      });
    });
  });
});

/**
 * @param {CustomStore} [store]
 * @param {Partial<import('types').ConfigParams['session']>} [session]
 */
function createStoreApp(store, session) {
  return createApp(
    auth({
      secret: '__test_session_secret_of_32_characters__',
      clientID: '__test_client_id__',
      baseURL: 'http://example.local',
      issuerBaseURL: 'https://op.example.com',
      authRequired: false,
      session: { store, ...session },
      backchannelLogout: !!store,
    }),
    requiresAuth()
  );
}

/**
 * App with a custom store and a request that is pending until it is told to complete
 * @param {{ changeSession?: boolean }} [options]
 */
function createSlowApp({ changeSession } = {}) {
  const store = new CustomStore();
  const events = new EventEmitter();

  const router = auth({
    secret: '__test_session_secret_of_32_characters__',
    clientID: '__test_client_id__',
    baseURL: 'http://example.local',
    issuerBaseURL: 'https://op.example.com',
    authRequired: false,
    session: { store },
    afterCallback: (_req, _res, session) => ({ ...session, cart: [] }),
  });
  router.get('/slow', async (req, res) => {
    events.emit('started');
    await once(events, 'complete');
    if (changeSession) req.appSession.cart.push('added');
    res.json({});
  });
  const app = createApp(router);

  /** @type {Promise<import('supertest').Response>} */
  let pending;
  return {
    app,
    store,
    async start(cookie) {
      const started = once(events, 'started');
      pending = request(app)
        .get('/slow')
        .set('cookie', cookie)
        .then((response) => response);
      await started;
    },
    complete() {
      events.emit('complete');
      return pending;
    },
  };
}

/**
 * @param {import('express').Application} app
 * @param {string} sub
 * @param {string} [cookie] session cookie sent by the browser
 * @returns {Promise<string>} session cookie after login
 */
async function login(app, sub, cookie) {
  let response = await request(app).get('/login').expect(302);
  const { searchParams } = new URL(response.get('location'));
  const [transactionCookie] = response.get('set-cookie')[0].split(';');

  nock(ISSUER)
    .post('/oauth/token')
    .reply(200, {
      id_token: await makeIdToken({ sub, nonce: searchParams.get('nonce') }),
      access_token: randomUUID(),
      refresh_token: randomUUID(),
      token_type: 'Bearer',
    });

  response = await request(app)
    .get('/callback')
    .query({ code: randomUUID(), state: searchParams.get('state') })
    .set('cookie', [transactionCookie, cookie].filter(Boolean).join('; '))
    .expect(302);

  /** @type {any} */
  const cookies = response.get('set-cookie');
  return cookies.map((c) => c.split(';')[0]).find((c) => c.startsWith('appSession='));
}

/**
 * @param {import('express').Application} app
 * @param {string} cookie
 * @returns {Promise<string | undefined>} subject of the logged in user
 */
async function currentUser(app, cookie) {
  const response = await request(app).get('/tokens').set('cookie', cookie).expect(200);
  return response.body.idTokenClaims?.sub;
}
