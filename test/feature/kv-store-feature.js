import { randomUUID } from 'node:crypto';
import { mock } from 'node:test';

import { auth } from '@aller/openid-connect/hono';
import { KVStore } from '@aller/openid-connect/kv';
import { Hono } from 'hono';
import nock from 'nock';

import { makeIdToken, makeProperLogoutToken } from '../fixture/cert.js';
import { Browser } from '../helpers/browser.js';
import { setupDiscovery, setupJwks } from '../helpers/openid-helper.js';

Feature('Workers KV session store', () => {
  beforeEachScenario(() => {
    nock.cleanAll();
    setupDiscovery();
  });

  after(() => {
    nock.cleanAll();
  });

  Scenario('user logs in with sessions in KV', () => {
    /** @type {FakeKV} */
    let kv;
    /** @type {Browser} */
    let browser;
    Given('an app with sessions in a KV namespace', () => {
      kv = new FakeKV();
      browser = new Browser(createApp({ session: { store: new KVStore(kv, { prefix: 'session:' }) } }));
    });

    When('user logs in', async () => {
      await login(browser, 'user-1');
    });

    Then('the session is stored under the prefixed session id', () => {
      const sessionId = decodeURIComponent(browser.cookies.get('appSession'));
      const entry = kv.entries.get(`session:${sessionId}`);
      expect(JSON.parse(entry.value).data).to.include({ sub: 'user-1' });
    });

    And('the entry expires with the session', () => {
      const sessionId = decodeURIComponent(browser.cookies.get('appSession'));
      const entry = kv.entries.get(`session:${sessionId}`);
      expect(entry.expiration).to.equal(JSON.parse(entry.value).header.exp);
    });

    When('user logs out', async () => {
      await browser.get('/logout');
    });

    Then('the session is removed from KV', () => {
      expect([...kv.entries.keys()].filter((key) => key.startsWith('session:'))).to.be.empty;
    });

    And('user is logged out', async () => {
      expect(await currentUser(browser)).to.be.undefined;
    });
  });

  Scenario('issuer logs user out through the back channel', () => {
    /** @type {FakeKV} */
    let kv;
    /** @type {Hono} */
    let app;
    /** @type {Browser} */
    let browser;
    Given('a logged in user of an app with sessions and logouts in KV', async () => {
      setupJwks();
      kv = new FakeKV();
      app = createApp({
        session: { store: new KVStore(kv, { prefix: 'session:' }) },
        backchannelLogout: { store: new KVStore(kv, { prefix: 'logout:' }) },
      });
      browser = new Browser(app);
      await login(browser, 'user-1');
    });

    /** @type {Response} */
    let response;
    When('the issuer posts a logout token', async () => {
      const logoutToken = await makeProperLogoutToken({ payload: { sub: 'user-1' } });
      response = await new Browser(app).post('/backchannel-logout', new URLSearchParams({ logout_token: logoutToken }));
    });

    Then('the logout is accepted and stored', () => {
      expect(response.status).to.equal(200);
      expect(kv.entries.has('logout:https://op.example.com/|user-1')).to.be.true;
    });

    And('user is logged out', async () => {
      expect(await currentUser(browser)).to.be.undefined;
    });

    When('user logs in again', async () => {
      await login(browser, 'user-1');
    });

    Then('the new session is valid', async () => {
      expect(await currentUser(browser)).to.equal('user-1');
    });
  });

  Scenario('session expires', () => {
    /** @type {FakeKV} */
    let kv;
    /** @type {Browser} */
    let browser;
    /** @type {import('node:test').MockTimers} */
    let timers;
    Given('a logged in user with a one hour session', async () => {
      timers = mock.timers;
      timers.enable({ apis: ['Date'], now: Date.now() });
      kv = new FakeKV();
      browser = new Browser(createApp({ session: { store: new KVStore(kv), rollingDuration: 3600 } }));
      await login(browser, 'user-1');
    });

    after(() => {
      timers.reset();
    });

    When('an hour passes', () => {
      timers.tick(3600 * 1000);
    });

    Then('KV has dropped the session', async () => {
      expect(await kv.get(decodeURIComponent(browser.cookies.get('appSession')), 'json')).to.be.null;
    });

    And('user is logged out', async () => {
      expect(await currentUser(browser)).to.be.undefined;
    });
  });

  Scenario('entry that expires within a minute', () => {
    /** @type {FakeKV} */
    let kv;
    When('an entry is stored that expires in a second', async () => {
      kv = new FakeKV();
      await new KVStore(kv).set('short', { cookie: { expires: Date.now() + 1000 } });
    });

    Then('it is kept for the minute that KV requires', () => {
      expect(kv.entries.get('short').expiration).to.be.at.least(Math.floor(Date.now() / 1000) + 60);
    });
  });

  Scenario('entry without an expiry', () => {
    /** @type {FakeKV} */
    let kv;
    When('an entry without cookie expiry is stored', async () => {
      kv = new FakeKV();
      await new KVStore(kv).set('forever', { loggedOutAt: 1 });
    });

    Then('it is stored without expiration', async () => {
      expect(kv.entries.get('forever').expiration).to.be.undefined;
      expect(await new KVStore(kv).get('forever')).to.deep.equal({ loggedOutAt: 1 });
    });
  });

  Scenario('store without a namespace', () => {
    Then('it is refused', () => {
      expect(() => new KVStore(/** @type {any} */ (undefined))).to.throw(TypeError, '"namespace" must be a KV namespace binding');
      expect(() => new KVStore(/** @type {any} */ ({ get() {}, put() {} }))).to.throw(TypeError);
    });
  });
});

/**
 * @param {Partial<import('@aller/openid-connect/hono').FetchConfigParams>} options
 */
function createApp(options) {
  /** @type {Hono<import('@aller/openid-connect/hono').OidcEnv>} */
  const app = new Hono();
  app.use(
    auth({
      secret: '__test_session_secret_of_32_characters__',
      clientID: '__test_client_id__',
      clientSecret: '__test_client_secret__',
      baseURL: 'http://example.local',
      issuerBaseURL: 'https://op.example.com',
      authRequired: false,
      ...options,
    })
  );
  app.get('/session', (c) => c.json(c.var.oidc.session?.getSessionData() ?? null));
  return app;
}

/**
 * @param {Browser} browser
 * @param {string} sub
 */
async function login(browser, sub) {
  const { searchParams } = new URL((await browser.get('/login')).headers.get('location'));
  nock('https://op.example.com')
    .post('/oauth/token')
    .reply(200, {
      id_token: await makeIdToken({ sub, nonce: searchParams.get('nonce') }),
      access_token: randomUUID(),
      token_type: 'Bearer',
    });
  const response = await browser.get(`/callback?${new URLSearchParams({ code: randomUUID(), state: searchParams.get('state') })}`);
  expect(response.status, await response.text()).to.equal(302);
}

/**
 * @param {Browser} browser
 * @returns {Promise<string | undefined>} subject of the logged in user
 */
async function currentUser(browser) {
  const response = await browser.get('/session');
  return /** @type {any} */ (await response.json())?.sub;
}

/**
 * In memory KV namespace that enforces the KV rules the store relies on: JSON values, and an expiration in epoch
 * seconds at least 60 seconds from now, after which the entry is gone
 */
class FakeKV {
  /** @type {Map<string, {value: string, expiration?: number}>} */
  entries = new Map();

  /**
   * @param {string} key
   * @param {'json'} type
   */
  get(key, type) {
    expect(type).to.equal('json');
    const entry = this.entries.get(key);
    if (!entry || (entry.expiration && entry.expiration * 1000 <= Date.now())) return Promise.resolve(null);
    return Promise.resolve(JSON.parse(entry.value));
  }

  /**
   * @param {string} key
   * @param {string} value
   * @param {{expiration?: number}} [options]
   */
  put(key, value, options) {
    expect(value).to.be.a('string');
    if (options?.expiration !== undefined && options.expiration < Math.floor(Date.now() / 1000) + 60) {
      return Promise.reject(
        new Error(`Invalid expiration of ${options.expiration}. Expiration times must be at least 60 seconds in the future.`)
      );
    }
    this.entries.set(key, { value, expiration: options?.expiration });
    return Promise.resolve();
  }

  /**
   * @param {string} key
   */
  delete(key) {
    this.entries.delete(key);
    return Promise.resolve();
  }
}
