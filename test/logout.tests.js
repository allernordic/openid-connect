import { join } from 'node:path/posix';

import { auth } from '@aller/openid-connect';
import express from 'express';
import nock from 'nock';
import request from 'supertest';

import { makeIdToken } from './fixture/cert.js';
import { createApp } from './fixture/server.js';
import { setupDiscovery } from './helpers/openid-helper.js';

const defaultConfig = {
  clientID: '__test_client_id__',
  baseURL: 'http://example.org',
  issuerBaseURL: 'https://op.example.com',
  secret: '__test_session_secret_of_32_characters__',
  authRequired: false,
};

describe('logout route', () => {
  before(() => {
    setupDiscovery().persist();
  });
  after(nock.cleanAll);

  it('should perform a local logout', async () => {
    const server = createApp(
      auth({
        ...defaultConfig,
        idpLogout: false,
      })
    );

    const agent = request.agent(server);
    const { session: loggedInSession } = await login(agent);
    expect(loggedInSession.id_token).to.be.ok;
    const { response, session: loggedOutSession } = await logout(agent);
    expect(loggedOutSession.id_token).to.not.be.ok;
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers, 'should redirect to the base url').to.deep.include({
      location: 'http://example.org/',
    });
  });

  it('should perform a distributed logout', async () => {
    const server = createApp(
      auth({
        ...defaultConfig,
        idpLogout: true,
      })
    );

    const idToken = await makeIdToken();
    const agent = request.agent(server);
    await login(agent, idToken);
    const { response, session: loggedOutSession } = await logout(agent);
    expect(loggedOutSession.id_token).to.not.be.ok;
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers, 'should redirect to the identity provider').to.deep.include({
      location: `https://op.example.com/session/end?id_token_hint=${idToken}&post_logout_redirect_uri=http%3A%2F%2Fexample.org%2F`,
    });
  });

  it('should redirect to postLogoutRedirect', async () => {
    const server = createApp(
      auth({
        ...defaultConfig,
        routes: {
          postLogoutRedirect: '/after-logout-in-auth-config',
        },
      })
    );

    const agent = request.agent(server);
    await login(agent);
    const { response, session: loggedOutSession } = await logout(agent);
    expect(loggedOutSession.id_token).to.not.be.ok;
    expect(response.statusCode, response.text).to.equal(302);

    expect(response.headers, 'should redirect to postLogoutRedirect').to.deep.include({
      location: 'http://example.org/after-logout-in-auth-config',
    });
  });

  it('should redirect to the specified returnTo', async () => {
    const router = auth({
      ...defaultConfig,
      routes: {
        logout: false,
        postLogoutRedirect: '/after-logout-in-auth-config',
      },
    });
    const server = createApp(router);
    router.get('/logout', (_req, res) => res.oidc.logout({ returnTo: 'http://example.org/logged-out' }));

    const agent = request.agent(server);
    await login(agent);
    const { response, session: loggedOutSession } = await logout(agent);
    expect(loggedOutSession.id_token).to.not.be.ok;
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers, 'should redirect to params.returnTo').to.deep.include({
      location: 'http://example.org/logged-out',
    });
  });

  it('should redirect to postLogoutRedirect when the specified returnTo is on another origin', async () => {
    const router = auth({
      ...defaultConfig,
      routes: {
        logout: false,
        postLogoutRedirect: '/after-logout-in-auth-config',
      },
    });
    const server = createApp(router);
    router.get('/logout', (_req, res) => res.oidc.logout({ returnTo: 'http://www.another-example.org/logout' }));

    const agent = request.agent(server);
    await login(agent);
    const { response, session: loggedOutSession } = await logout(agent);
    expect(loggedOutSession.id_token).to.not.be.ok;
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers, 'should not redirect to params.returnTo').to.deep.include({
      location: 'http://example.org/after-logout-in-auth-config',
    });
  });

  it('should redirect to postLogoutRedirect when the specified returnTo is an auth route', async () => {
    const router = auth({
      ...defaultConfig,
      routes: {
        logout: '/sign-out',
        postLogoutRedirect: '/after-logout-in-auth-config',
      },
    });
    const server = createApp(router);
    router.get('/logout', (req, res) => res.oidc.logout({ returnTo: /** @type {string} */ (req.query.to) }));

    for (const returnTo of ['/sign-out', '/Sign-Out/', 'http://example.org/callback?code=x']) {
      const response = await request(server).get('/logout').query({ to: returnTo });
      expect(response.statusCode, response.text).to.equal(302);
      expect(response.headers.location, returnTo).to.equal('http://example.org/after-logout-in-auth-config');
    }
  });

  it('should redirect to the login route when it is the specified returnTo', async () => {
    const router = auth({ ...defaultConfig, routes: { logout: false } });
    const server = createApp(router);
    router.get('/logout', (_req, res) => res.oidc.logout({ returnTo: '/login' }));

    const response = await request(server).get('/logout');
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers.location).to.equal('http://example.org/login');
  });

  it('should redirect to the base url when postLogoutRedirect is the logout route', async () => {
    const server = createApp(auth({ ...defaultConfig, routes: { postLogoutRedirect: 'http://example.org/logout/' } }));

    const agent = request.agent(server);
    await login(agent);
    const { response } = await logout(agent);
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers.location).to.equal('http://example.org/');
  });

  it('should redirect to a relative returnTo on the request origin with an autodetected baseURL', async () => {
    const router = auth({
      ...defaultConfig,
      baseURL: 'autodetect',
      session: { cookie: { secure: false } },
      routes: { logout: false },
    });
    const server = createApp(router);
    router.get('/logout', (req, res) => res.oidc.logout({ returnTo: /** @type {string} */ (req.query.to) }));

    const response = await request(server).get('/logout').query({ to: '/logged-out' });
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers.location).to.match(/^http:\/\/127\.0\.0\.1:\d+\/logged-out$/);

    const refused = await request(server).get('/logout').query({ to: 'https://www.another-example.org/' });
    expect(refused.statusCode, refused.text).to.equal(302);
    expect(refused.headers.location).to.match(/^http:\/\/127\.0\.0\.1:\d+\/$/);
  });

  it('should logout when scoped to a sub path', async () => {
    const server = createApp(
      auth({
        ...defaultConfig,
        session: {
          cookie: {
            path: '/foo',
          },
        },
      }),
      null,
      '/foo'
    );

    const agent = request.agent(server);
    const { session: loggedInSession } = await login(agent, undefined, '/foo');
    expect(loggedInSession.id_token).to.be.ok;
    const sessionCookie = agent.jar
      .getCookies(/** @type {any} */ ({ domain: '127.0.0.1', path: '/foo' }))
      .find(({ name }) => name === 'appSession');
    expect(sessionCookie.path).to.equal('/foo');
    const { session: loggedOutSession } = await logout(agent, '/foo');
    expect(loggedOutSession.id_token).to.not.be.ok;
  });

  it('should cancel silent logins when user logs out', async () => {
    const server = createApp(auth(defaultConfig));

    const agent = request.agent(server);
    await login(agent);

    expect(agent.jar.getCookies(/** @type {any} */ ({ domain: '127.0.0.1', path: '/' })).find(({ name }) => name === 'skipSilentLogin')).to
      .not.be.ok;
    await logout(agent);
    expect(agent.jar.getCookies(/** @type {any} */ ({ domain: '127.0.0.1', path: '/' })).find(({ name }) => name === 'skipSilentLogin')).to
      .be.ok;
  });

  it('should pass logout params to end session url', async () => {
    const server = createApp(auth({ ...defaultConfig, idpLogout: true, logoutParams: { foo: 'bar' } }));

    const agent = request.agent(server);
    await login(agent);
    const {
      response: {
        headers: { location },
      },
    } = await logout(agent);

    expect(new URL(location).searchParams.get('foo')).to.equal('bar');
  });

  it('should override logout params per request', async () => {
    const router = auth({
      ...defaultConfig,
      idpLogout: true,
      logoutParams: { foo: 'bar' },
      routes: { logout: false },
    });
    const server = createApp(router);
    router.get('/logout', (_req, res) => res.oidc.logout({ logoutParams: { foo: 'baz' } }));

    const agent = request.agent(server);
    await login(agent);
    const {
      response: {
        headers: { location },
      },
    } = await logout(agent);

    expect(new URL(location).searchParams.get('foo')).to.equal('baz');
  });

  it('should honor logout url config over logout params', async () => {
    const server = createApp(
      auth({
        ...defaultConfig,
        routes: { postLogoutRedirect: 'http://foo.com' },
        idpLogout: true,
        logoutParams: {
          foo: 'bar',
          post_logout_redirect_uri: 'http://bar.com',
        },
      })
    );

    const agent = request.agent(server);
    await login(agent);
    const {
      response: {
        headers: { location },
      },
    } = await logout(agent);
    const url = new URL(new URL(location).searchParams.get('post_logout_redirect_uri'));
    expect(url.hostname).to.equal('foo.com');
  });

  it('should honor logout url arguments over logout params', async () => {
    const router = auth({
      ...defaultConfig,
      idpLogout: true,
      routes: { logout: false },
    });
    const server = createApp(router);
    router.get('/logout', (_req, res) =>
      res.oidc.logout({
        logoutParams: { post_logout_redirect_uri: 'http://bar.com' },
      })
    );

    const agent = request.agent(server);
    await login(agent);
    const {
      response: {
        headers: { location },
      },
    } = await logout(agent);
    const url = new URL(new URL(location).searchParams.get('post_logout_redirect_uri'));
    expect(url.hostname).to.equal('bar.com');
  });

  it('should honor logout id_token_hint arguments over default', async () => {
    const router = auth({
      ...defaultConfig,
      idpLogout: true,
      routes: { logout: false },
    });
    const server = createApp(router);
    router.get('/logout', (_req, res) =>
      res.oidc.logout({
        logoutParams: { id_token_hint: null },
      })
    );

    const agent = request.agent(server);
    await login(agent);
    const {
      response: {
        headers: { location },
      },
    } = await logout(agent);
    expect(new URL(location).searchParams.get('id_token_hint')).to.not.be.ok;
  });

  it('should redirect to the identity provider without id_token_hint when not authenticated', async () => {
    const server = createApp(
      auth({
        ...defaultConfig,
        idpLogout: true,
      })
    );

    const response = await request(server).get('/logout');
    expect(response.statusCode, response.text).to.equal(302);
    expect(response.headers.location).to.equal(
      'https://op.example.com/session/end?post_logout_redirect_uri=http%3A%2F%2Fexample.org%2F&client_id=__test_client_id__'
    );
  });

  it('should pass per request logout params when not authenticated', async () => {
    const router = auth({
      ...defaultConfig,
      idpLogout: true,
      routes: { logout: false },
    });
    const server = createApp(router);
    router.get('/logout', (_req, res) => res.oidc.logout({ logoutParams: { foo: 'baz' } }));

    const response = await request(server).get('/logout');

    expect(response.statusCode, response.text).to.equal(302);
    const url = new URL(response.headers.location);
    expect(url.searchParams.get('foo')).to.equal('baz');
    expect(url.searchParams.has('id_token_hint')).to.be.false;
  });

  it('should pass discovery errors to the express mw', async () => {
    nock('https://example.com').get('/.well-known/openid-configuration').reply(500, 'Internal Server Error');

    const server = createApp(
      auth({
        ...defaultConfig,
        issuerBaseURL: 'https://example.com',
        idpLogout: true,
      })
    );

    const res = await request(server).get('/logout');
    expect(res.statusCode, res.text).to.equal(500);
    expect(res.body.err.message, 'Should get error json from server error middleware').to.match(
      /^(Issuer\.discover\(\) failed|fetch failed|Discovery failed|"response" is not conforming|unexpected HTTP response status code)/
    );
  });

  it('should pass discovery errors to the express mw when the logout is not awaited', async () => {
    nock('https://example.com').get('/.well-known/openid-configuration').reply(500, 'Internal Server Error');

    const router = express.Router();
    router.use(auth({ ...defaultConfig, issuerBaseURL: 'https://example.com', idpLogout: true }));
    router.get('/custom-logout', (_req, res) => {
      res.oidc.logout();
    });

    const res = await request(createApp(router)).get('/custom-logout');
    expect(res.statusCode, res.text).to.equal(500);
  });
});

async function login(agent, idToken, prefixPath = '') {
  const endpoint = join(prefixPath, '/session');
  await agent.post(endpoint).send({
    id_token: idToken || (await makeIdToken()),
  });

  const session = (await agent.get(endpoint)).body;
  return { session };
}

async function logout(agent, prefixPath = '') {
  const response = await agent.get(join(prefixPath, '/logout'));
  const session = (await agent.get(join(prefixPath, '/session'))).body;
  return { response, session };
}
