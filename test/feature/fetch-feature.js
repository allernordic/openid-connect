import { randomUUID } from 'node:crypto';

import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/fetch';
import nock from 'nock';

import { makeIdToken, makeProperLogoutToken } from '../fixture/cert.js';
import { Browser } from '../helpers/browser.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery, setupJwks } from '../helpers/openid-helper.js';

const baseConfig = {
  secret: '__test_session_secret_of_32_characters__',
  clientID: '__test_client_id__',
  clientSecret: '__test_client_secret__',
  baseURL: 'http://example.local',
  issuerBaseURL: 'https://op.example.com',
};

const admin = claimEquals('role', 'admin');

/** @type {import('@aller/openid-connect/fetch').FetchHandlerOptions} */
const pathGuards = { guard: (request) => (new URL(request.url).pathname === '/admin' ? admin : undefined) };

[undefined, new CustomStore()].forEach((store) => {
  Feature(`Fetch API handler with ${store ? 'custom' : 'cookie'} session store`, () => {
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
        response = await browser.get('/');
      });

      Then('user is sent to the issuer', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.match(/^https:\/\/op\.example\.com\/authorize\?/);
      });

      When('the issuer calls back', async () => {
        response = await completeLogin(browser, response, 'user-1');
      });

      Then('user returns to the page', () => {
        expect(response.headers.get('location')).to.equal('http://example.local/');
      });

      When('user opens the page again', async () => {
        response = await browser.get('/');
      });

      Then('the app gets the user', async () => {
        expect(await json(response)).to.include({ sub: 'user-1' });
      });

      When('user logs out', async () => {
        response = await browser.get('/logout');
      });

      Then('user is redirected to the base url', () => {
        expect(response.headers.get('location')).to.equal('http://example.local/');
      });

      And('the next page sends user to the issuer again', async () => {
        expect((await browser.get('/')).status).to.equal(302);
      });
    });

    Scenario('a worker in front of the app reads the session', () => {
      /** @type {Browser} */
      let browser;
      /** @type {ReturnType<typeof createApp>} */
      let app;
      Given('a logged in user of an app', async () => {
        app = createApp({ session: { store }, authRequired: false });
        browser = new Browser(app);
        await login(browser, 'user-1');
      });

      /** @type {import('@aller/openid-connect/fetch').FetchOidc} */
      let worker;
      And('a worker with the session configuration of the app', () => {
        worker = auth({ ...baseConfig, session: { store } });
      });

      /** @type {Request} */
      let request;
      /** @type {import('@aller/openid-connect/fetch').FetchContext} */
      let context;
      When('the worker reads the context of a request from the user', async () => {
        request = browserRequest(browser, '/');
        context = await worker.getContext(request);
      });

      Then('the worker sees the user', () => {
        expect(context.isAuthenticated()).to.be.true;
        expect(context.user).to.include({ sub: 'user-1' });
      });

      And('the request can still be passed on to the app', async () => {
        expect(await json(await app.fetch(request))).to.include({ sub: 'user-1' });
      });

      When('the worker reads the context of an anonymous request', async () => {
        context = await worker.getContext(new Request('http://example.local/'));
      });

      Then('the worker sees no user', () => {
        expect(context.isAuthenticated()).to.be.false;
      });
    });

    Scenario('a worker in front of the app reads a session logged out through the back channel', () => {
      /** @type {ReturnType<typeof createApp>} */
      let app;
      /** @type {Browser} */
      let browser;
      const backchannelLogout = { store: store ?? new CustomStore() };
      Given('a logged in user of an app with back-channel logout', async () => {
        setupJwks();
        app = createApp({ session: { store }, authRequired: false, backchannelLogout });
        browser = new Browser(app);
        await login(browser, 'user-1');
      });

      When('the issuer logs user out through the back channel', async () => {
        const logoutToken = await makeProperLogoutToken({ payload: { sub: 'user-1' } });
        const response = await new Browser(app).post('/backchannel-logout', new URLSearchParams({ logout_token: logoutToken }));
        expect(response.status).to.equal(200);
      });

      /** @type {import('@aller/openid-connect/fetch').FetchContext} */
      let context;
      And('a worker with the configuration of the app reads the context of a request from the user', async () => {
        setupDiscovery();
        context = await auth({ ...baseConfig, session: { store }, backchannelLogout }).getContext(browserRequest(browser, '/'));
      });

      Then('the worker sees no user', () => {
        expect(context.isAuthenticated()).to.be.false;
      });
    });

    Scenario('routes are guarded by path', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in reader of an app with an admin page', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }, pathGuards));
        await login(browser, 'user-1', { role: 'reader' });
      });

      Then('the open page answers', async () => {
        expect((await browser.get('/')).status).to.equal(200);
      });

      And('the admin page is forbidden', async () => {
        const response = await browser.get('/admin');
        expect(response.status).to.equal(403);
        expect(await json(response)).to.deep.equal({ message: 'Insufficient claim "role"' });
      });
    });

    Scenario('API client requests a guarded route', () => {
      /** @type {Response} */
      let response;
      When('an anonymous client that does not accept HTML requests the profile', async () => {
        const browser = new Browser(createApp({ session: { store }, authRequired: false }, { guard: requiresAuth() }));
        response = await browser.get('/profile', { accept: 'application/json' });
      });

      Then('the request is unauthorized', async () => {
        expect(response.status).to.equal(401);
        expect(await json(response)).to.deep.equal({ message: 'Authentication is required for this route.' });
      });
    });

    Scenario('silent login is attempted once', () => {
      /** @type {Browser} */
      let browser;
      Given('an app that attempts silent login', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false, attemptSilentLogin: true }));
      });

      Then('the first page is a login without a prompt', async () => {
        const response = await browser.get('/');
        expect(new URL(response.headers.get('location')).searchParams.get('prompt')).to.equal('none');
      });

      And('the next page is answered by the app', async () => {
        expect((await browser.get('/')).status).to.equal(200);
      });
    });

    Scenario('redirect targets stay on the origin of an app with an autodetected base url', () => {
      /** @type {Browser} */
      let browser;
      Given('an app with an autodetected base url that passes returnTo from the query', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false, baseURL: 'autodetect' }), 'https://app.example.com');
      });

      /** @type {Response} */
      let response;
      When('user logs in to return to a page of the app', async () => {
        const loginResponse = await browser.get(`/goto?${new URLSearchParams({ to: 'https://app.example.com/account' })}`);
        response = await completeLogin(browser, loginResponse, 'user-1');
      });

      Then('user returns to the page', () => {
        expect(response.headers.get('location')).to.equal('https://app.example.com/account');
      });

      When('user logs out to return to a page of the app', async () => {
        response = await browser.get(`/leave?${new URLSearchParams({ to: '/goodbye' })}`);
      });

      Then('user is redirected to the page', () => {
        expect(response.headers.get('location')).to.equal('https://app.example.com/goodbye');
      });

      When('user logs in to return to another site', async () => {
        const loginResponse = await browser.get(`/goto?${new URLSearchParams({ to: 'https://evil.example.com/' })}`);
        response = await completeLogin(browser, loginResponse, 'user-1');
      });

      Then('user is redirected to the base url of the request instead', () => {
        expect(response.headers.get('location')).to.equal('https://app.example.com/');
      });

      When('user logs out to return to another site', async () => {
        response = await browser.get(`/leave?${new URLSearchParams({ to: '//evil.example.com/' })}`);
      });

      Then('user is redirected to the base url of the request as well', () => {
        expect(response.headers.get('location')).to.equal('https://app.example.com/');
      });
    });
  });
});

Feature('Fetch API handler errors', () => {
  beforeEachScenario(() => {
    nock.cleanAll();
    setupDiscovery();
  });

  Scenario('custom error answer', () => {
    /** @type {Response} */
    let response;
    When('a callback fails in an app with an error handler', async () => {
      const onError = (/** @type {Error} */ err) => new Response(`sorry: ${err.message}`, { status: 418 });
      const browser = new Browser(createApp({ authRequired: false }, { onError }));
      response = await browser.get(`/callback?code=${randomUUID()}`);
    });

    Then('the error handler answers', async () => {
      expect(response.status).to.equal(418);
      expect(await response.text()).to.match(/^sorry: "auth_verification" cookie not found/);
    });
  });

  Scenario('session store fails', () => {
    Then('the error handler answers, or the handler rejects without one', async () => {
      const store = new CustomStore();
      store.get = () => Promise.reject(new Error('store is down'));
      const request = () => new Request('http://example.local/', { headers: { cookie: 'appSession=some-id' } });

      const answered = await createApp({ session: { store } }, { onError: (err) => new Response(err.message, { status: 503 }) }).fetch(
        request()
      );
      expect(answered.status).to.equal(503);
      expect(await answered.text()).to.equal('store is down');

      const error = await createApp({ session: { store } })
        .fetch(request())
        .catch((err) => err);
      expect(error).to.have.property('message', 'store is down');
    });
  });

  Scenario('app fails', () => {
    Then('the handler rejects with the error', async () => {
      const handler = auth({ ...baseConfig, authRequired: false }).handler(() => {
        throw new Error('boom');
      });
      const error = await handler(new Request('http://example.local/')).catch((err) => err);
      expect(error).to.have.property('message', 'boom');
    });
  });
});

/**
 * @param {Partial<import('@aller/openid-connect/fetch').FetchConfigParams>} config
 * @param {import('@aller/openid-connect/fetch').FetchHandlerOptions} [options]
 */
function createApp(config, options) {
  const handler = auth({ ...baseConfig, ...config }).handler((request, { oidc }) => {
    const { pathname, searchParams } = new URL(request.url);
    if (pathname === '/goto') return oidc.login({ returnTo: searchParams.get('to') });
    if (pathname === '/leave') return oidc.logout({ returnTo: searchParams.get('to') });
    if (pathname === '/session') return Response.json(oidc.session?.getSessionData() ?? null);
    if (pathname === '/admin') return new Response('admin');
    return Response.json(oidc.user ?? null);
  }, options);
  return { fetch: handler };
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
 * @param {Record<string, any>} [claims] additional id token claims
 */
async function completeLogin(browser, loginResponse, sub, claims) {
  const { state, nonce } = loginParams(loginResponse);
  nock('https://op.example.com')
    .post('/oauth/token')
    .reply(200, { id_token: await makeIdToken({ sub, nonce, ...claims }), access_token: randomUUID(), token_type: 'Bearer' });
  return browser.get(`/callback?${new URLSearchParams({ code: randomUUID(), state })}`);
}

/**
 * @param {Browser} browser
 * @param {string} sub
 * @param {Record<string, any>} [claims] additional id token claims
 */
async function login(browser, sub, claims) {
  const response = await completeLogin(browser, await browser.get('/login'), sub, claims);
  expect(response.status, await response.text()).to.equal(302);
  expect((await json(await browser.get('/session')))?.sub).to.equal(sub);
}

/**
 * A request from the browser with its cookies, as it reaches a worker in front of the app
 * @param {Browser} browser
 * @param {string} path
 */
function browserRequest(browser, path) {
  const cookie = [...browser.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
  return new Request(`${browser.origin}${path}`, { headers: { accept: 'text/html', cookie } });
}

/**
 * @param {Response} response
 * @returns {Promise<any>} parsed JSON body
 */
function json(response) {
  return response.json();
}
