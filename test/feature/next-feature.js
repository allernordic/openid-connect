import { randomUUID } from 'node:crypto';

import { auth, claimCheck, claimEquals, claimIncludes, claimIncludesAny, requiresAuth } from '@aller/openid-connect/next';
import { parseSetCookie } from 'cookie';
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
  Feature(`Next.js with ${store ? 'custom' : 'cookie'} session store`, () => {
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
      });

      When('the issuer calls back', async () => {
        response = await completeLogin(browser, response, 'user-1');
      });

      Then('user returns to the page', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.equal('http://example.local/profile');
      });

      When('user opens the page again', async () => {
        response = await browser.get('/profile');
      });

      Then('the server component shows the user', async () => {
        expect(response.status).to.equal(200);
        expect(await json(response)).to.include({ sub: 'user-1' });
      });

      And('the session cookie is renewed', () => {
        expect(response.headers.getSetCookie().some((cookie) => cookie.startsWith('appSession='))).to.be.true;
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

    Scenario('route handler refreshes the access token', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in user with a refresh token', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
        await login(browser, 'user-1', { refresh_token: 'refresh-1' });
      });

      When('a route handler refreshes the access token', async () => {
        nock('https://op.example.com')
          .post('/oauth/token')
          .reply(200, { access_token: 'access-2', token_type: 'Bearer', expires_in: 3600 });
        const response = await browser.get('/api/refresh');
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
      /** @type {ReturnType<typeof createApp>} */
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
      });

      When('user opens a page', async () => {
        response = await browser.get('/session');
      });

      Then('the page no longer sees the user', async () => {
        expect(await json(response)).to.be.null;
      });

      And('the session cookie is cleared', () => {
        expect(browser.cookies.has('appSession')).to.be.false;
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
        response = await browser.get('/session');
      });

      Then('user is sent to the issuer without a prompt', () => {
        expect(response.status).to.equal(302);
        expect(new URL(response.headers.get('location')).searchParams.get('prompt')).to.equal('none');
      });

      When('user opens the page again', async () => {
        response = await browser.get('/session');
      });

      Then('the page is shown', () => {
        expect(response.status).to.equal(200);
      });
    });

    Scenario('logged in user meets the claim checks', () => {
      /** @type {Browser} */
      let browser;
      Given('a logged in user with roles', async () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
        await login(browser, 'user-1', undefined, { role: 'admin', groups: ['a', 'b'] });
      });

      Then('the claim protected pages and route handlers answer', async () => {
        for (const path of ['/admin', '/api/groups', '/api/any-group', '/api/check']) {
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

      Then('the claim protected pages and route handlers are forbidden', async () => {
        for (const path of ['/admin', '/api/groups', '/api/any-group', '/api/check']) {
          const response = await browser.get(path);
          expect(response.status, path).to.equal(403);
          expect(await json(response), path)
            .to.have.property('message')
            .that.matches(/claim/);
        }
      });
    });

    Scenario('anonymous user opens a claim protected page', () => {
      /** @type {Browser} */
      let browser;
      Given('an app that protects some pages', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
      });

      /** @type {Response} */
      let response;
      When('an anonymous user opens the admin page', async () => {
        response = await browser.get('/admin');
      });

      Then('user is sent to the issuer', () => {
        expect(response.status).to.equal(302);
        expect(response.headers.get('location')).to.match(/^https:\/\/op\.example\.com\/authorize\?/);
      });
    });

    Scenario('API client calls a protected route handler', () => {
      /** @type {Browser} */
      let browser;
      Given('an anonymous client', () => {
        browser = new Browser(createApp({ session: { store }, authRequired: false }));
      });

      /** @type {Response} */
      let response;
      When('the client calls the route handler', async () => {
        response = await browser.get('/api/me', { accept: 'application/json' });
      });

      Then('the request is unauthorized', async () => {
        expect(response.status).to.equal(401);
        expect(await json(response)).to.deep.equal({ message: 'Authentication is required for this route.' });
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

      Then('the error is answered with its status', async () => {
        expect(response.status).to.equal(400);
        expect((await json(response)).message).to.match(/"auth_verification" cookie not found/);
      });

      And('the transaction cookie is cleared', () => {
        expect(response.headers.getSetCookie().some((cookie) => cookie.startsWith('auth_verification=;'))).to.be.true;
      });
    });
  });
});

Feature('Next.js setup', () => {
  beforeEachScenario(() => {
    nock.cleanAll();
    setupDiscovery();
  });

  Scenario('custom error answer', () => {
    /** @type {Response} */
    let response;
    When('a request fails in the proxy and in a route handler', async () => {
      const oidc = auth({ ...baseConfig });
      const onError = (/** @type {Error} */ err) => new Response(`sorry: ${err.message}`, { status: 418 });
      response = await oidc.proxy(new Request('http://example.local/profile', { headers: { accept: 'application/json' } }), { onError });
      const handled = await oidc.withAuth(() => Response.json({}), { guard: requiresAuth(), onError })(
        new Request('http://example.local/api', { headers: { accept: 'application/json' } })
      );
      expect(handled.status).to.equal(418);
    });

    Then('the error is answered by the custom handler', async () => {
      expect(response.status).to.equal(418);
      expect(await response.text()).to.equal('sorry: Authentication is required for this route.');
    });
  });

  Scenario('error without a status', () => {
    Then('the proxy and route handlers reject with it', async () => {
      const oidc = auth({ ...baseConfig, authRequired: false });
      const failing = oidc.withAuth(() => {
        throw new Error('boom');
      });
      const error = await failing(new Request('http://example.local/api')).catch((err) => err);
      expect(error).to.have.property('message', 'boom');

      const failingState = auth({ ...baseConfig, authRequired: false, getLoginState: () => /** @type {any} */ ('not an object') });
      const proxyError = await failingState.proxy(new Request('http://example.local/login')).catch((err) => err);
      expect(proxyError).to.have.property('message', 'Custom state value must be an object.');
    });
  });

  Scenario('route handler context', () => {
    Then('the route params are passed on with the auth context', async () => {
      const oidc = auth({ ...baseConfig, authRequired: false });
      const handler = oidc.withAuth((_request, { params, oidc: context }) =>
        Response.json({ params, authenticated: context.isAuthenticated() })
      );
      const response = await handler(new Request('http://example.local/api/1'), { params: { id: '1' } });
      expect(await json(response)).to.deep.equal({ params: { id: '1' }, authenticated: false });
    });
  });

  Scenario('server component with autodetected base url', () => {
    Then('the context follows the request host', async () => {
      const oidc = auth({ ...baseConfig, baseURL: 'autodetect', authRequired: false });
      const context = await oidc.getContext(new Headers({ host: 'app.local:8080' }));
      expect(context.isAuthenticated()).to.be.false;
      const response = await context.login({ returnTo: '/' });
      expect(new URL(response.headers.get('location')).searchParams.get('redirect_uri')).to.equal('http://app.local:8080/callback');
    });
  });
});

/**
 * A Next.js app as seen from the browser: `proxy.js` runs first, then the page or route handler, which gets the
 * request headers that the proxy overrides
 * @param {Partial<import('@aller/openid-connect/next').FetchConfigParams>} [options]
 */
function createApp(options) {
  const oidc = auth({ ...baseConfig, ...options });
  const admin = claimEquals('role', 'admin');

  /** @type {Record<string, (request: Request) => Response | Promise<Response>>} */
  const routes = {
    '/profile': async (request) => Response.json((await oidc.getContext(request.headers)).user ?? null),
    '/session': async (request) => Response.json((await oidc.getContext(request.headers)).session?.getSessionData() ?? null),
    '/admin': () => new Response('admin'),
    '/api/me': oidc.withAuth((_request, { oidc: context }) => Response.json(context.user), {
      guard: requiresAuth({ errorOnRequiredAuth: true }),
    }),
    '/api/refresh': oidc.withAuth(async (_request, { oidc: context }) => Response.json(await context.accessToken.refresh())),
    '/api/groups': oidc.withAuth(() => new Response('groups'), { guard: claimIncludes('groups', 'a', 'b') }),
    '/api/any-group': oidc.withAuth(() => new Response('any group'), { guard: claimIncludesAny('groups', 'b', 'z') }),
    '/api/check': oidc.withAuth(() => new Response('check'), { guard: claimCheck((_req, claims) => claims.role === 'admin') }),
  };

  return {
    /**
     * @param {Request} request
     */
    async fetch(request) {
      const { pathname } = new URL(request.url);
      const proxied = await oidc.proxy(request.clone(), { guard: pathname === '/admin' ? admin : undefined });
      if (proxied.headers.get('x-middleware-next') !== '1') return proxied;

      const headers = new Headers();
      for (const name of proxied.headers.get('x-middleware-override-headers').split(',')) {
        headers.set(name, proxied.headers.get(`x-middleware-request-${name}`));
      }
      const page = await routes[pathname](new Request(request.url, { method: request.method, headers }));

      const response = new Response(page.body, page);
      response.headers.delete('set-cookie');
      for (const cookie of [...proxied.headers.getSetCookie(), ...page.headers.getSetCookie()]) {
        response.headers.append('set-cookie', cookie);
      }
      return response;
    },
  };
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
  return (await json(await browser.get('/session')))?.sub;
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
 * Sends requests to an app and keeps the cookies it sets, like a browser
 */
class Browser {
  /** @type {Map<string, string>} */
  cookies = new Map();

  /**
   * @param {{fetch: (request: Request) => Promise<Response>}} app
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
   * @param {URLSearchParams} body
   */
  post(path, body) {
    return this.#request(path, { method: 'POST', body: String(body), headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  }

  /**
   * @param {string} path
   * @param {RequestInit & {headers: Record<string, string>}} init
   */
  async #request(path, init) {
    const cookie = [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    const response = await this.app.fetch(
      new Request(`http://example.local${path}`, { ...init, headers: { ...init.headers, ...(cookie && { cookie }) } })
    );
    for (const setCookie of response.headers.getSetCookie()) {
      const { name, value, expires } = parseSetCookie(setCookie);
      if (expires && expires.getTime() <= Date.now()) this.cookies.delete(name);
      else this.cookies.set(name, encodeURIComponent(value));
    }
    return response;
  }
}
