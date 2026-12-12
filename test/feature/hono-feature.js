import { randomUUID } from 'node:crypto';

import {
  attemptSilentLogin,
  auth,
  claimCheck,
  claimEquals,
  claimIncludes,
  claimIncludesAny,
  ForbiddenError,
  requiresAuth,
  UnauthorizedError,
} from '@aller/openid-connect/hono';
import { parseSetCookie } from 'cookie';
import { Hono } from 'hono';
import nock from 'nock';

import { makeIdToken, makeProperLogoutToken } from '../fixture/cert.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery, setupJwks } from '../helpers/openid-helper.js';

const baseConfig = {
  secret: '__test_session_secret__',
  clientID: '__test_client_id__',
  clientSecret: '__test_client_secret__',
  baseURL: 'http://example.local',
  issuerBaseURL: 'https://op.example.com',
};

[undefined, new CustomStore()].forEach((store) => {
  Feature(`Hono with ${store ? 'custom' : 'cookie'} session store`, () => {
    beforeEachScenario(() => {
      nock.cleanAll();
      setupDiscovery();
    });

    after(() => {
      nock.cleanAll();
    });

    Scenario('user logs in to a protected app', () => {
      /** @type {Browser} */
      let browser;
      Given('an app that requires authentication', () => {
        browser = new Browser(createApp({ session: { store } }));
      });

      /** @type {Response} */
      let response;
      When('user opens a page', async () => {
        response = await browser.get('/profile');
      });

      Then('user is sent to the issuer', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.match(/^https:\/\/op\.example\.com\/authorize\?/);
        expect(response.headers.get('cache-control')).to.equal('no-store');
      });

      When('the issuer calls back', async () => {
        response = await completeLogin(browser, response, 'user-1');
      });

      Then('user returns to the page', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.equal('/profile');
      });

      When('user opens the page again', async () => {
        response = await browser.get('/profile');
      });

      Then('the page shows the user', async () => {
        expect(response.status).to.equal(200);
        expect(await json(response)).to.include({ sub: 'user-1' });
      });
    });

    Scenario('user logs out', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in user', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
        await login(browser, 'user-1');
      });

      /** @type {Response} */
      let response;
      When('user logs out', async () => {
        response = await browser.get('/logout');
      });

      Then('user is redirected to the base url', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.equal('http://example.local/');
      });

      And('user is logged out', async () => {
        expect(await currentUser(browser)).to.be.undefined;
      });
    });

    Scenario('issuer posts the login response', () => {
      /** @type {Browser} */
      let browser;
      Given('an app with form post response mode', () => {
        browser = new Browser(createApp({ session: { store }, authorizationParams: { response_mode: 'form_post' } }));
      });

      /** @type {Response} */
      let response;
      When('user logs in', async () => {
        const { state, nonce } = loginParams(await browser.get('/login'));
        await setupToken({ sub: 'user-1', nonce });
        response = await browser.post('/callback', new URLSearchParams({ code: randomUUID(), state }));
      });

      Then('user is redirected to the base path', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.equal('/');
      });

      And('user is logged in', async () => {
        expect(await currentUser(browser)).to.equal('user-1');
      });
    });

    Scenario('hooks receive the request', () => {
      /** @type {Browser} */
      let browser;
      /** @type {any} */
      let hookRequest;
      Given('an app that decorates the session after callback', () => {
        browser = new Browser(
          createApp({
            session: { store },
            authRequired: false,
            afterCallback(req, res, session) {
              hookRequest = req;
              res.cookie('greeting', 'hello');
              return { ...session, team: 'blue' };
            },
          })
        );
      });

      /** @type {Response} */
      let response;
      When('user logs in', async () => {
        response = await completeLogin(browser, await browser.get('/login'), 'user-1');
      });

      Then('the hook got the Fetch request with the auth context', () => {
        expect(hookRequest).to.be.instanceOf(Request);
        expect(hookRequest.oidc.user).to.include({ sub: 'user-1' });
      });

      And('cookies set by the hook are sent', () => {
        expect(browser.cookies.get('greeting')).to.equal('hello');
        expect(response.status).to.equal(302);
      });

      And('the decoration is kept in the session', async () => {
        const session = await json(await browser.get('/session'));
        expect(session).to.include({ team: 'blue' });
      });
    });

    Scenario('access token is refreshed', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in user with a refresh token', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
        await login(browser, 'user-1', { refresh_token: 'refresh-1' });
      });

      When('the app refreshes the access token', async () => {
        nock('https://op.example.com')
          .post('/oauth/token')
          .reply(200, { access_token: 'access-2', token_type: 'Bearer', expires_in: 3600 });
        const response = await browser.get('/refresh');
        expect(response.status).to.equal(200);
      });

      Then('the new access token is kept in the session', async () => {
        const session = await json(await browser.get('/session'));
        expect(session).to.include({ access_token: 'access-2', refresh_token: 'refresh-1' });
      });
    });

    Scenario('issuer logs user out through the back channel', () => {
      /** @type {Browser} */
      let browser;
      /** @type {Hono} */
      let app;
      Given('a logged in user of an app with back-channel logout', async () => {
        setupJwks();
        app = createApp({ session: { store }, authRequired: false, backchannelLogout: { store: store ?? new CustomStore() } });
        browser = new Browser(app);
        await login(browser, 'user-1');
      });

      /** @type {Response} */
      let response;
      When('the issuer posts a logout token', async () => {
        const logoutToken = await makeProperLogoutToken({ payload: { sub: 'user-1' } });
        response = await new Browser(app).post('/backchannel-logout', new URLSearchParams({ logout_token: logoutToken }));
      });

      Then('the logout is accepted', () => {
        expect(response.status).to.equal(200);
        expect(response.headers.get('cache-control')).to.equal('no-store');
      });

      And('user is logged out', async () => {
        expect(await currentUser(browser)).to.be.undefined;
      });
    });

    Scenario('silent login is attempted once', () => {
      /** @type {Browser} */
      let browser;
      Given('an app that attempts silent login', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false, attemptSilentLogin: true }));
      });

      /** @type {Response} */
      let response;
      When('an anonymous user opens a page', async () => {
        response = await browser.get('/');
      });

      Then('user is sent to the issuer without a prompt', () => {
        expect(response.status).to.equal(302);
        expect(new URL(response.headers.get('location')).searchParams.get('prompt')).to.equal('none');
      });

      When('user opens the page again', async () => {
        response = await browser.get('/');
      });

      Then('the page is shown', () => {
        expect(response.status).to.equal(200);
      });
    });

    Scenario('silent login middleware on chosen routes', () => {
      /** @type {Browser} */
      let browser;
      Given('an app with a silent login route', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
      });

      /** @type {Response} */
      let response;
      When('an anonymous user opens the route', async () => {
        response = await browser.get('/silent');
      });

      Then('user is sent to the issuer without a prompt', () => {
        expect(response.status).to.equal(302);
        expect(new URL(response.headers.get('location')).searchParams.get('prompt')).to.equal('none');
      });

      When('user opens the route again', async () => {
        response = await browser.get('/silent');
      });

      Then('the route answers', async () => {
        expect(response.status).to.equal(200);
        expect(await response.text()).to.equal('silent');
      });
    });

    Scenario('logged in user meets the claim checks', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in user with roles', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
        await login(browser, 'user-1', undefined, { role: 'admin', groups: ['a', 'b'] });
      });

      Then('the claim protected routes answer', async () => {
        for (const path of ['/admin', '/groups', '/any-group', '/check']) {
          const response = await browser.get(path);
          expect(response.status, path).to.equal(200);
        }
      });
    });

    Scenario('logged in user fails a claim check', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in user without the admin role', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
        await login(browser, 'user-1', undefined, { role: 'reader', groups: ['c'] });
      });

      Then('the claim protected routes are forbidden', async () => {
        for (const path of ['/admin', '/groups', '/any-group', '/check']) {
          const response = await browser.get(path);
          expect(response.status, path).to.equal(403);
          expect(await json(response), path).to.have.property('name', 'ForbiddenError');
        }
      });
    });

    Scenario('anonymous user opens a claim protected route', () => {
      /** @type {Browser} */
      let browser;
      Given('an app that protects some routes', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
      });

      /** @type {Response} */
      let response;
      When('an anonymous user opens an admin page', async () => {
        response = await browser.get('/admin');
      });

      Then('user is sent to the issuer', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.match(/^https:\/\/op\.example\.com\/authorize\?/);
      });

      When('the issuer calls back', async () => {
        response = await completeLogin(browser, response, 'user-1', undefined, { role: 'admin' });
      });

      Then('user returns to the admin page', () => {
        expect(response.headers.get('location')).to.equal('/admin');
      });
    });

    Scenario('API client requests a protected route', () => {
      /** @type {Browser} */
      let browser;
      Given('an app that requires authentication', () => {
        browser = new Browser(createApp({ session: { store } }));
      });

      /** @type {Response} */
      let response;
      When('a client that does not accept HTML requests a page', async () => {
        response = await browser.get('/profile', { accept: 'application/json' });
      });

      Then('the request is unauthorized', async () => {
        expect(response.status).to.equal(401);
        expect(await json(response)).to.have.property('name', 'UnauthorizedError');
      });
    });

    Scenario('user returns to a callback without a login', () => {
      /** @type {Browser} */
      let browser;
      Given('an anonymous user', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
      });

      /** @type {Response} */
      let response;
      When('user opens the callback', async () => {
        response = await browser.get(`/callback?code=${randomUUID()}`);
      });

      Then('the error handler answers', async () => {
        expect(response.status).to.equal(400);
        expect((await json(response)).message).to.match(/"auth_verification" cookie not found/);
      });

      And('the transaction cookie is cleared', () => {
        expect(response.headers.getSetCookie().some((cookie) => cookie.startsWith('auth_verification=;'))).to.be.true;
      });
    });
  });
});

Feature('Hono setup', () => {
  beforeEachScenario(() => {
    nock.cleanAll();
    setupDiscovery();
  });

  Scenario('auth middleware is used twice', () => {
    /** @type {Response} */
    let response;
    When('a request passes both', async () => {
      const app = createApp({ authRequired: false });
      const twice = new Hono();
      twice.use(auth({ ...baseConfig, authRequired: false }));
      twice.route('/', app);
      twice.onError(errorHandler);
      response = await twice.request('http://example.local/');
    });

    Then('the request fails', async () => {
      expect(response.status).to.equal(500);
      expect((await json(response)).message).to.match(/already set/);
    });
  });

  Scenario('guards without the auth middleware', () => {
    /** @type {Hono} */
    let app;
    Given('an app without the auth middleware', () => {
      app = new Hono();
      app.onError(errorHandler);
      app.get('/protected', requiresAuth(), (c) => c.text('ok'));
      app.get('/silent', attemptSilentLogin(), (c) => c.text('ok'));
    });

    Then('the guarded routes fail', async () => {
      for (const path of ['/protected', '/silent']) {
        const response = await app.request(`http://example.local${path}`);
        expect(response.status, path).to.equal(500);
        expect((await json(response)).message, path).to.match(/oidc is not found/);
      }
    });
  });

  Scenario('custom session store fails', () => {
    /** @type {Response} */
    let response;
    When('a request with a session cookie comes in', async () => {
      const store = new CustomStore();
      store.get = () => Promise.reject(new Error('store is down'));
      const app = createApp({ session: { store }, authRequired: false });
      response = await app.request('http://example.local/', { headers: { cookie: 'appSession=some-id' } });
    });

    Then('the request fails with the store error', async () => {
      expect(response.status).to.equal(500);
      expect((await json(response)).message).to.equal('store is down');
    });
  });

  Scenario('custom session store fails to save an auth route response', () => {
    /** @type {Response} */
    let response;
    When('a logged in user returns to the callback while the store is down', async () => {
      const store = new CustomStore();
      const browser = new Browser(createApp({ session: { store }, authRequired: false }));
      await login(browser, 'user-1');
      store.set = () => Promise.reject(new Error('store is down'));
      response = await browser.get(`/callback?code=${randomUUID()}`);
    });

    Then('the store error is answered', async () => {
      expect(response.status).to.equal(500);
      expect((await json(response)).message).to.equal('store is down');
    });
  });

  Scenario('custom session store fails to save after a failed callback', () => {
    /** @type {Response} */
    let response;
    When('a logged in user fails a new login while the store is down', async () => {
      const store = new CustomStore();
      const browser = new Browser(createApp({ session: { store }, authRequired: false }));
      await login(browser, 'user-1');
      await browser.get('/login');
      store.set = () => Promise.reject(new Error('store is down'));
      response = await browser.get(`/callback?${new URLSearchParams({ code: randomUUID(), state: 'forged' })}`);
    });

    Then('the store error is answered', async () => {
      expect(response.status).to.equal(500);
      expect((await json(response)).message).to.equal('store is down');
    });
  });

  Scenario('API client with a quality value', () => {
    Then('the accept header decides whether a login is started', async () => {
      const app = createApp();
      const cases = [
        ['text/html', 302],
        ['text/*', 302],
        ['*/*;q=0.5', 302],
        ['text/html;q=0, application/json', 401],
        ['application/json', 401],
      ];
      for (const [accept, status] of cases) {
        const response = await app.request('http://example.local/profile', { headers: { accept: String(accept) } });
        expect(response.status, String(accept)).to.equal(status);
      }
      expect((await app.request('http://example.local/profile')).status, 'no accept header').to.equal(302);
    });
  });

  Scenario('back-channel logout without a logout token', () => {
    /** @type {Response} */
    let response;
    When('the back-channel logout route is posted without a body', async () => {
      const app = createApp({ authRequired: false, backchannelLogout: { store: new CustomStore() } });
      response = await app.request('http://example.local/backchannel-logout', { method: 'POST' });
    });

    Then('the request is rejected', async () => {
      expect(response.status).to.equal(400);
      expect(await json(response)).to.deep.equal({ error: 'invalid_request', error_description: 'Missing logout_token' });
    });
  });

  Scenario('callback posted without a form body', () => {
    /** @type {Response} */
    let response;
    When('the callback is posted as JSON', async () => {
      const browser = new Browser(createApp({ authRequired: false }));
      const { state } = loginParams(await browser.get('/login'));
      response = await browser.post('/callback', JSON.stringify({ code: randomUUID(), state }), 'application/json');
    });

    Then('the callback fails', () => {
      expect(response.status).to.equal(400);
    });
  });

  Scenario('routes match with a trailing slash and any case', () => {
    Then('the login route answers', async () => {
      const app = createApp({ authRequired: false });
      for (const path of ['/login/', '/LOGIN']) {
        const response = await app.request(`http://example.local${path}`);
        expect(response.status, path).to.equal(302);
      }
    });
  });

  Scenario('autodetected base url', () => {
    Then('the redirect uri follows the request host', async () => {
      const app = createApp({ baseURL: 'autodetect', authRequired: false });
      const response = await app.request('http://app.local:8080/login');
      expect(new URL(response.headers.get('location')).searchParams.get('redirect_uri')).to.equal('http://app.local:8080/callback');
    });
  });
});

/**
 * @param {Partial<import('@aller/openid-connect/hono').FetchConfigParams>} [options]
 */
function createApp(options) {
  /** @type {Hono<import('@aller/openid-connect/hono').OidcEnv>} */
  const app = new Hono();
  app.use(auth({ ...baseConfig, ...options }));

  app.get('/', (c) => c.text('home'));
  app.get('/profile', (c) => c.json(c.var.oidc.user ?? null));
  app.get('/session', (c) => c.json(c.var.oidc.session?.getSessionData() ?? null));
  app.get('/refresh', async (c) => {
    await c.var.oidc.accessToken.refresh();
    return c.json(c.var.oidc.accessToken);
  });
  app.get('/silent', attemptSilentLogin(), (c) => c.text('silent'));
  app.get('/admin', claimEquals('role', 'admin'), (c) => c.text('admin'));
  app.get('/groups', claimIncludes('groups', 'a', 'b'), (c) => c.text('groups'));
  app.get('/any-group', claimIncludesAny('groups', 'b', 'z'), (c) => c.text('any group'));
  app.get(
    '/check',
    claimCheck((_req, claims) => claims.role === 'admin'),
    (c) => c.text('check')
  );
  app.get('/protected', requiresAuth({ errorOnRequiredAuth: true }), (c) => c.text('protected'));

  app.onError(errorHandler);
  return app;
}

/**
 * @param {Error & {statusCode?: number}} err
 * @param {import('hono').Context} c
 */
function errorHandler(err, c) {
  const status = /** @type {import('hono/utils/http-status').ContentfulStatusCode} */ (err.statusCode || 500);
  const name = err instanceof UnauthorizedError ? 'UnauthorizedError' : err instanceof ForbiddenError ? 'ForbiddenError' : err.name;
  return c.json({ name, message: err.message }, status);
}

/**
 * @param {Response} response login redirect to the issuer
 */
function loginParams(response) {
  const { searchParams } = new URL(response.headers.get('location'));
  return { state: searchParams.get('state'), nonce: searchParams.get('nonce') };
}

/**
 * @param {Browser} browser
 * @param {Response} loginResponse login redirect to the issuer
 * @param {string} sub
 * @param {Record<string, any>} [tokens] additional token response parameters
 * @param {Record<string, any>} [claims] additional id token claims
 */
async function completeLogin(browser, loginResponse, sub, tokens, claims) {
  const { state, nonce } = loginParams(loginResponse);
  await setupToken({ sub, nonce, ...claims }, tokens);
  return browser.get(`/callback?${new URLSearchParams({ code: randomUUID(), state })}`);
}

/**
 * @param {Browser} browser
 * @param {string} sub
 * @param {Record<string, any>} [tokens] additional token response parameters
 * @param {Record<string, any>} [claims] additional id token claims
 */
async function login(browser, sub, tokens, claims) {
  const response = await completeLogin(browser, await browser.get('/login'), sub, tokens, claims);
  expect(response.status, await response.text()).to.equal(302);
  expect(await currentUser(browser)).to.equal(sub);
}

/**
 * @param {Browser} browser
 * @returns {Promise<string | undefined>} subject of the logged in user
 */
async function currentUser(browser) {
  const response = await browser.get('/session');
  return (await json(response))?.sub;
}

/**
 * @param {Record<string, any>} claims id token claims
 * @param {Record<string, any>} [tokens] additional token response parameters
 */
async function setupToken(claims, tokens) {
  return nock('https://op.example.com')
    .post('/oauth/token')
    .reply(200, { id_token: await makeIdToken(claims), access_token: randomUUID(), token_type: 'Bearer', ...tokens });
}

/**
 * @param {Response} response
 * @returns {Promise<any>} parsed JSON body
 */
function json(response) {
  return response.json();
}

/**
 * Sends requests to a Hono app and keeps the cookies it sets, like a browser
 */
class Browser {
  /** @type {Map<string, string>} */
  cookies = new Map();

  /**
   * @param {Hono<any>} app
   */
  constructor(app) {
    this.app = app;
  }

  /**
   * @param {string} path
   * @param {Record<string, string>} [headers]
   */
  get(path, headers) {
    return this.#request(path, { headers: { accept: 'text/html', ...headers } });
  }

  /**
   * @param {string} path
   * @param {URLSearchParams | string} body
   * @param {string} [contentType]
   */
  post(path, body, contentType = 'application/x-www-form-urlencoded') {
    return this.#request(path, { method: 'POST', body: String(body), headers: { 'content-type': contentType } });
  }

  /**
   * @param {string} path
   * @param {RequestInit & {headers: Record<string, string>}} init
   */
  async #request(path, init) {
    const cookie = [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    const response = await this.app.request(`http://example.local${path}`, {
      ...init,
      headers: { ...init.headers, ...(cookie && { cookie }) },
    });
    for (const setCookie of response.headers.getSetCookie()) {
      const { name, value, expires } = parseSetCookie(setCookie);
      if (expires && expires.getTime() <= Date.now()) this.cookies.delete(name);
      else this.cookies.set(name, encodeURIComponent(value));
    }
    return response;
  }
}
