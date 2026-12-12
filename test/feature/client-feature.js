import { randomUUID, subtle, KeyObject, createHash, generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs/promises';
import { mock } from 'node:test';
import { setImmediate } from 'node:timers/promises';

import { auth } from '@aller/openid-connect';
import { jwtVerify } from 'jose';
import nock from 'nock';
import request from 'supertest';

import pkg from '../../package.json' with { type: 'json' };
import { jwks, makeIdToken, makeProperLogoutToken } from '../fixture/cert.js';
import { createApp } from '../fixture/server.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery } from '../helpers/openid-helper.js';
import { createStalledFetch, mockAbortTimeout } from '../helpers/stalled-fetch.js';

Feature('OpenID client', () => {
  Scenario('default configuration with insecure issuer', () => {
    const issuer = 'http://insecure.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    Given('an app is setup with minimal configuration', () => {
      app = createApp(
        auth({
          secret: 'supers3cret-of-at-least-32-characters',
          baseURL: 'http://example.local',
          clientID: 'insecure-client-id',
          issuerBaseURL: issuer,
          allowInsecureRequests: true,
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in', async () => {
      response = await agent.get('/login');
    });

    Then('user is redirected to issuer with default configuration', () => {
      expect(response.statusCode, response.text).to.equal(302);
      const authUrl = new URL(response.get('location'));

      expect(authUrl.pathname).to.equal('/authorize');

      const qs = Object.fromEntries(authUrl.searchParams);
      expect(qs, 'authentication parameters').to.deep.include({
        response_type: 'code',
        scope: 'openid profile email',
        code_challenge_method: 'S256',
        client_id: 'insecure-client-id',
      });
    });
  });

  Scenario('No client authentication', () => {
    const issuer = 'https://auth.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    Given('an app is setup with minimal configuration', () => {
      app = createApp(
        auth({
          secret: 'supers3cret-of-at-least-32-characters',
          baseURL: 'http://example.local',
          clientID: 'none-client-id',
          clientSecret: 'supers3cret',
          issuerBaseURL: issuer,
          clientAuthMethod: 'none',
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in', async () => {
      response = await agent.get('/login');
    });

    let authCallUrl;
    Then('user is redirected to issuer with code challenge PKCE', () => {
      expect(response.statusCode, response.text).to.equal(302);
      authCallUrl = new URL(response.get('location'));

      expect(authCallUrl.pathname).to.equal('/authorize');

      const qs = Object.fromEntries(authCallUrl.searchParams);

      expect(qs, 'authentication parameters').to.deep.include({
        response_type: 'code',
        scope: 'openid profile email',
        code_challenge_method: 'S256',
        client_id: 'none-client-id',
      });

      expect(qs).to.have.property('code_challenge').to.be.ok;
      expect(qs).to.not.have.property('client_secret');
    });

    When('code is exchanged against tokens with NO auth and code verfier', async () => {
      const nonce = authCallUrl.searchParams.get('nonce');
      nock(issuer)
        .post('/oauth/token', (body) => {
          return authCallUrl.searchParams.get('code_challenge') === createHash('sha256').update(body.code_verifier).digest('base64url');
        })
        .reply(async function reply() {
          expect(this.req.headers.authorization).to.be.undefined;
          return [
            200,
            {
              id_token: await makeIdToken({ nonce, sub: randomUUID(), iss: issuer, aud: 'none-client-id' }),
              refresh_token: randomUUID(),
              access_token: randomUUID(),
              token_type: 'Bearer',
              scope: 'openid profile email',
              expires_in: 15 * 60 * 60,
            },
          ];
        });

      response = await agent.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });

      expect(response.statusCode, response.text).to.equal(302);
    });
  });

  Scenario('client is setup with custom headers', () => {
    const issuer = 'https://op.example.com/';
    before(() => {
      nock(issuer)
        .get('/.well-known/openid-configuration')
        .matchHeader('traceparent', '00-traceid-spanid-00')
        .matchHeader('user-agent', `${pkg.name}/v${pkg.version}`)
        .reply(200, {
          issuer,
          authorization_endpoint: new URL('/authorize', issuer),
          token_endpoint: new URL('/oauth/token', issuer),
          userinfo_endpoint: new URL('/userinfo', issuer),
          jwks_uri: new URL('/.well-known/jwks.json', issuer),
          end_session_endpoint: new URL('/session/end', issuer),
          introspection_endpoint: new URL('/introspection', issuer),
          id_token_signing_alg_values_supported: ['RS256', 'HS256'],
          response_types_supported: ['code', 'id_token', 'code id_token'],
          response_modes_supported: ['query', 'fragment', 'form_post'],
          subject_types_supported: ['public'],
          scopes_supported: ['openid', 'profile', 'email'],
        });
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    Given('an app is setup with custom client fetch method that adds header', () => {
      app = createApp(
        auth({
          secret: ['newsupers3cret-of-at-least-32-characters', 'supers3cret-of-at-least-32-characters'],
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://op.example.com',
          authRequired: false,
          customFetch(uri, options) {
            options.headers = {
              ...options.headers,
              'user-agent': `${pkg.name}/v${pkg.version}`,
              traceparent: '00-traceid-spanid-00',
            };

            return fetch(uri, options);
          },
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in and callback is called', async () => {
      response = await agent.get('/login');

      expect(response.statusCode, response.text).to.equal(302);
      const authCallUrl = new URL(response.get('location'));

      nock(issuer)
        .post('/oauth/token')
        .matchHeader('traceparent', '00-traceid-spanid-00')
        .matchHeader('user-agent', `${pkg.name}/v${pkg.version}`)
        .reply(200, {
          id_token: await makeIdToken({ iss: issuer, nonce: authCallUrl.searchParams.get('nonce') }),
          access_token: randomUUID(),
          refresh_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(302);
    });

    When('user refresh tokens', async () => {
      nock(issuer)
        .post('/oauth/token')
        .matchHeader('traceparent', '00-traceid-spanid-00')
        .reply(200, {
          id_token: await makeIdToken({}),
          access_token: randomUUID(),
          refresh_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.get('/refresh');
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(307);
    });

    When('user makes POST AJAX call to refresh tokens', async () => {
      nock('https://op.example.com')
        .post('/oauth/token')
        .matchHeader('traceparent', '00-traceid-spanid-00')
        .reply(200, {
          id_token: await makeIdToken({}),
          access_token: randomUUID(),
          refresh_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.post('/refresh');
    });

    Then('user is redirected with preserved verb', () => {
      expect(response.statusCode, response.text).to.equal(307);
    });
  });

  Scenario('Client JWT authentication with RSA', () => {
    const issuer = 'https://jwtrsaop.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    Given('an app is setup with client authentication matching scenario', async () => {
      app = createApp(
        auth({
          secret: ['supers3cret-of-at-least-32-characters'],
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: issuer,
          authRequired: false,
          clientAuthMethod: 'private_key_jwt',
          clientAssertionSigningKey: await fs.readFile('./test/fixture/private-key.pem'),
          clientAssertionSigningAlg: 'RS256',
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in and callback is called', async () => {
      response = await agent.get('/login');

      expect(response.statusCode, response.text).to.equal(302);
      const authCallUrl = new URL(response.get('location'));

      nock(issuer)
        .post('/oauth/token')
        .reply(200, {
          id_token: await makeIdToken({ iss: issuer, nonce: authCallUrl.searchParams.get('nonce') }),
          access_token: randomUUID(),
          refresh_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(302);
    });

    When('user refresh tokens', async () => {
      nock(issuer)
        .post('/oauth/token')
        .reply(200, {
          id_token: await makeIdToken({ iss: issuer }),
          access_token: randomUUID(),
          refresh_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.get('/refresh');
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(307);
    });
  });

  Scenario('Client JWT authentication with elliptic curve client auth method', () => {
    const issuer = 'https://jwtop.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {import('node:crypto').webcrypto.CryptoKeyPair} */
    let keyPair;
    Given('EdDSA key pair exist', async () => {
      keyPair = /** @type {import('node:crypto').webcrypto.CryptoKeyPair} */ (
        await subtle.generateKey('Ed25519', true, ['sign', 'verify'])
      );
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    And('an app is setup with client authentication matching scenario', () => {
      app = createApp(
        auth({
          secret: ['supers3cret-of-at-least-32-characters'],
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: issuer,
          authRequired: false,
          clientAuthMethod: 'private_key_jwt',
          clientAssertionSigningKey: keyPair.privateKey,
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in and callback is called', async () => {
      response = await agent.get('/login');

      expect(response.statusCode, response.text).to.equal(302);
      const authCallUrl = new URL(response.get('location'));

      nock(issuer)
        .post('/oauth/token')
        .reply(200, async (_uri, body) => {
          await jwtVerify(new URLSearchParams(body).get('client_assertion'), keyPair.publicKey);

          return {
            id_token: await makeIdToken({ iss: issuer, nonce: authCallUrl.searchParams.get('nonce') }),
            access_token: randomUUID(),
            refresh_token: randomUUID(),
            token_type: 'Bearer',
          };
        });

      response = await agent.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(302);
    });

    When('user refresh tokens', async () => {
      nock(issuer)
        .post('/oauth/token')
        .reply(200, async (_uri, body) => {
          await jwtVerify(new URLSearchParams(body).get('client_assertion'), keyPair.publicKey);

          return {
            id_token: await makeIdToken({ iss: issuer }),
            access_token: randomUUID(),
            refresh_token: randomUUID(),
            token_type: 'Bearer',
          };
        });

      response = await agent.get('/refresh');
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(307);
    });
  });

  Scenario('Client JWT authentication with imported elliptic curve', () => {
    const issuer = 'https://jwtop.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {import('node:crypto').webcrypto.CryptoKeyPair} */
    let keyPair;
    Given('EdDSA key pair exist', async () => {
      keyPair = /** @type {import('node:crypto').webcrypto.CryptoKeyPair} */ (
        await subtle.generateKey('Ed25519', true, ['sign', 'verify'])
      );
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    And('an app is setup with client authentication matching scenario', () => {
      app = createApp(
        auth({
          secret: ['supers3cret-of-at-least-32-characters'],
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://jwtop.example.local',
          authRequired: false,
          clientAssertionSigningAlg: 'EdDSA',
          clientAuthMethod: 'private_key_jwt',
          clientAssertionSigningKey: KeyObject.from(keyPair.privateKey).export({ format: 'pem', type: 'pkcs8' }).toString(),
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in and callback is called', async () => {
      response = await agent.get('/login');

      expect(response.statusCode, response.text).to.equal(302);
      const authCallUrl = new URL(response.get('location'));

      nock(issuer)
        .post('/oauth/token')
        .reply(200, async (_uri, body) => {
          await jwtVerify(new URLSearchParams(body).get('client_assertion'), keyPair.publicKey);

          return {
            id_token: await makeIdToken({ iss: issuer, nonce: authCallUrl.searchParams.get('nonce') }),
            access_token: randomUUID(),
            refresh_token: randomUUID(),
            token_type: 'Bearer',
          };
        });

      response = await agent.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(302);
    });

    When('user refresh tokens', async () => {
      nock(issuer)
        .post('/oauth/token')
        .reply(200, async (_uri, body) => {
          await jwtVerify(new URLSearchParams(body).get('client_assertion'), keyPair.publicKey);

          return {
            id_token: await makeIdToken({ iss: issuer }),
            access_token: randomUUID(),
            refresh_token: randomUUID(),
            token_type: 'Bearer',
          };
        });

      response = await agent.get('/refresh');
    });

    Then('user is redirected back to content', () => {
      expect(response.statusCode, response.text).to.equal(307);
    });
  });

  [undefined, (url, options) => fetch(url, options)].forEach((customFetch) => {
    Scenario(`custom user agent with ${customFetch ? 'custom' : 'default'} fetch`, () => {
      const issuer = `https://useragent-${customFetch ? 'custom' : 'default'}.example.local`;
      const reqheaders = { 'user-agent': 'my-app/1.0' };
      before(() => {
        const metadata = {
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/oauth/token`,
          jwks_uri: `${issuer}/jwks`,
        };
        nock(issuer, { reqheaders }).get('/.well-known/openid-configuration').reply(200, metadata);
        nock(issuer, { reqheaders }).get('/jwks').reply(200, jwks);
      });

      /** @type {request.Agent} */
      let agent;
      Given('an app with a custom user agent', () => {
        agent = createAgent({
          issuerBaseURL: issuer,
          httpUserAgent: 'my-app/1.0',
          customFetch,
          backchannelLogout: { store: new CustomStore() },
        });
      });

      /** @type {import('supertest').Response} */
      let response;
      When('user logs in', async () => {
        const { searchParams } = new URL((await agent.get('/login').expect(302)).get('location'));
        nock(issuer, { reqheaders })
          .post('/oauth/token')
          .reply(200, {
            id_token: await makeIdToken({ iss: issuer, nonce: searchParams.get('nonce') }),
            access_token: randomUUID(),
            token_type: 'Bearer',
          });
        response = await agent.get('/callback').query({ code: randomUUID(), state: searchParams.get('state') });
      });

      Then('the issuer accepted the user agent for discovery and token requests', () => {
        expect(response.statusCode, response.text).to.equal(302);
      });

      When('the issuer logs out the user', async () => {
        const logoutToken = await makeProperLogoutToken({ payload: { iss: issuer, sub: '__test_sub__' } });
        response = await agent.post('/backchannel-logout').type('form').send({ logout_token: logoutToken });
      });

      Then('the issuer accepted the user agent when its keys were fetched', () => {
        expect(response.statusCode, response.text).to.equal(200);
      });
    });
  });

  Scenario('issuer is only reachable with a custom fetch', () => {
    const issuer = 'https://proxied.example.local';
    const requested = [];
    /** @type {request.Agent} */
    let agent;
    Given('an app with a custom fetch', () => {
      const metadata = {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/oauth/token`,
        jwks_uri: `${issuer}/jwks`,
      };
      agent = createAgent({
        issuerBaseURL: issuer,
        backchannelLogout: { store: new CustomStore() },
        customFetch(url) {
          const { pathname } = new URL(String(url));
          requested.push(pathname);
          return Promise.resolve(Response.json(pathname === '/jwks' ? jwks : metadata));
        },
      });
    });

    /** @type {import('supertest').Response} */
    let response;
    When('the issuer logs out a user', async () => {
      const logoutToken = await makeProperLogoutToken({ payload: { iss: issuer, sub: '__test_sub__' } });
      response = await agent.post('/backchannel-logout').type('form').send({ logout_token: logoutToken });
    });

    Then('both the discovery document and the keys are requested with the custom fetch', () => {
      expect(response.statusCode, response.text).to.equal(200);
      expect(requested).to.deep.equal(['/.well-known/openid-configuration', '/jwks']);
    });
  });

  Scenario('issuer clock is behind within the configured clock tolerance', () => {
    const issuer = 'https://clockskew.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {request.Agent} */
    let agent;
    Given('an app with the default clock tolerance of 60 seconds', () => {
      agent = createAgent({ issuerBaseURL: issuer });
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in with an id token that expired 45 seconds ago', async () => {
      response = await completeLogin(agent, issuer, { exp: Math.floor(Date.now() / 1000) - 45 });
    });

    Then('login is accepted', () => {
      expect(response.statusCode, response.text).to.equal(302);
    });
  });

  Scenario('pushed authorization request', () => {
    const issuer = 'https://par.example.local';
    before(() => {
      setupDiscovery(issuer, { pushed_authorization_request_endpoint: new URL('/par', issuer) });
    });

    /** @type {request.Agent} */
    let agent;
    Given('an app that pushes authorization requests', () => {
      agent = createAgent({ issuerBaseURL: issuer, clientSecret: 'supers3cret', pushedAuthorizationRequests: true });
    });

    /** @type {Record<string, any>} */
    let pushed;
    let authorization;
    /** @type {import('supertest').Response} */
    let response;
    When('user logs in', async () => {
      nock(issuer)
        .post('/par')
        .reply(function reply(_uri, body) {
          pushed = Object.fromEntries(new URLSearchParams(/** @type {string} */ (body)));
          authorization = this.req.headers.authorization;
          return [201, { request_uri: 'urn:example:request', expires_in: 60 }];
        });
      response = await agent.get('/login');
    });

    Then('the authorization parameters are pushed to the issuer by the authenticated client', () => {
      expect(response.statusCode, response.text).to.equal(302);
      expect(pushed).to.include({
        client_id: '__test_client_id__',
        redirect_uri: 'http://example.local/callback',
        response_type: 'code',
        scope: 'openid profile email',
        code_challenge_method: 'S256',
      });
      expect(pushed).to.include.keys('state', 'nonce', 'code_challenge');
      expect(pushed).to.not.have.property('code_verifier');
      expect([authorization].flat()[0]).to.match(/^Basic /);
    });

    And('user is redirected with a reference to the pushed request only', () => {
      const location = new URL(response.get('location'));
      expect(location.origin + location.pathname).to.equal(`${issuer}/authorize`);
      expect(Object.fromEntries(location.searchParams)).to.deep.equal({
        client_id: '__test_client_id__',
        request_uri: 'urn:example:request',
      });
    });

    When('issuer calls back', async () => {
      nock(issuer)
        .post('/oauth/token', (body) => createHash('sha256').update(body.code_verifier).digest('base64url') === pushed.code_challenge)
        .reply(200, {
          id_token: await makeIdToken({ iss: issuer, nonce: pushed.nonce }),
          access_token: randomUUID(),
          token_type: 'Bearer',
        });
      response = await agent.get('/callback').query({ code: randomUUID(), state: pushed.state });
    });

    Then('user is logged in', async () => {
      expect(response.statusCode, response.text).to.equal(302);
      expect((await agent.get('/tokens').expect(200)).body.isAuthenticated).to.be.true;
    });
  });

  Scenario('issuer rejects the pushed authorization request of a silent login', () => {
    const issuer = 'https://parsilent.example.local';
    before(() => {
      setupDiscovery(issuer, { pushed_authorization_request_endpoint: new URL('/par', issuer) });
    });

    /** @type {request.Agent} */
    let agent;
    Given('an app that attempts silent login and pushes authorization requests', () => {
      agent = createAgent({
        issuerBaseURL: issuer,
        clientSecret: 'supers3cret',
        pushedAuthorizationRequests: true,
        attemptSilentLogin: true,
      });
    });

    /** @type {nock.Scope} */
    let pushRequest;
    /** @type {import('supertest').Response} */
    let response;
    When('an anonymous user visits a public page', async () => {
      pushRequest = nock(issuer).post('/par').reply(401, { error: 'invalid_client' });
      response = await agent.get('/tokens');
    });

    Then('the page is shown to an anonymous user', () => {
      expect(pushRequest.isDone()).to.be.true;
      expect(response.statusCode, response.text).to.equal(200);
      expect(response.body.isAuthenticated).to.be.false;
    });
  });

  Scenario('issuer rejects a pushed authorization request', () => {
    const issuer = 'https://parrejected.example.local';
    before(() => {
      setupDiscovery(issuer, { pushed_authorization_request_endpoint: new URL('/par', issuer) });
    });

    /** @type {request.Agent} */
    let agent;
    Given('an app that pushes authorization requests', () => {
      agent = createAgent({ issuerBaseURL: issuer, clientSecret: 'supers3cret', pushedAuthorizationRequests: true });
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in', async () => {
      nock(issuer).post('/par').reply(400, { error: 'invalid_request', error_description: 'Unknown redirect uri' });
      response = await agent.get('/login');
    });

    Then('the issuer error is passed to the error handler', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body.err).to.include({ error: 'invalid_request', error_description: 'Unknown redirect uri' });
    });
  });

  /** @type {[string, string, (key: KeyObject) => any][]} */
  const signingKeys = [
    ['RSA JWK', 'RS256', (key) => key.export({ format: 'jwk' })],
    ['RSA JWK with key id and algorithm', 'PS256', (key) => ({ ...key.export({ format: 'jwk' }), kid: 'my-key', alg: 'PS256' })],
    ['RSA KeyObject', 'RS256', (key) => key],
    ['P-256 JWK', 'ES256', (key) => key.export({ format: 'jwk' })],
    ['P-384 KeyObject', 'ES384', (key) => key],
    ['Ed25519 KeyObject', 'Ed25519', (key) => key],
  ];
  signingKeys.forEach(([description, alg, toSigningKey]) => {
    Scenario(`Client JWT authentication with ${description}`, () => {
      const issuer = 'https://jwtkeys.example.local';
      before(() => {
        setupDiscovery(issuer);
      });

      let keyPair;
      let signingKey;
      /** @type {request.Agent} */
      let agent;
      Given('an app is setup with the key', () => {
        keyPair = generateTestKeyPair(alg);
        signingKey = toSigningKey(keyPair.privateKey);
        agent = createAgent({ issuerBaseURL: issuer, clientAssertionSigningKey: signingKey });
      });

      let assertion;
      When('user logs in', async () => {
        const { searchParams } = new URL((await agent.get('/login').expect(302)).get('location'));
        nock(issuer)
          .post('/oauth/token', (body) => {
            assertion = body.client_assertion;
            return true;
          })
          .reply(200, {
            id_token: await makeIdToken({ iss: issuer, nonce: searchParams.get('nonce') }),
            access_token: randomUUID(),
            token_type: 'Bearer',
          });
        await agent
          .get('/callback')
          .query({ code: randomUUID(), state: searchParams.get('state') })
          .expect(302);
      });

      Then('the client assertion is signed with the key', async () => {
        const { protectedHeader } = await jwtVerify(assertion, keyPair.publicKey);
        expect(protectedHeader.alg).to.equal(alg);
        expect(protectedHeader.kid).to.equal(signingKey.kid);
      });
    });
  });

  Scenario('Client JWT authentication with unsupported algorithm', () => {
    const issuer = 'https://jwtunsupported.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    And('an app is setup with client authentication matching scenario', async () => {
      app = createApp(
        auth({
          secret: ['supers3cret-of-at-least-32-characters'],
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: issuer,
          authRequired: false,
          clientAssertionSigningAlg: /** @type {any} */ ('UnSUP'),
          clientAuthMethod: 'private_key_jwt',
          clientAssertionSigningKey: await fs.readFile('./test/fixture/private-key.pem'),
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user attempts to log in', async () => {
      response = await agent.get('/login');
    });

    Then('an error is thrown', () => {
      expect(response.statusCode, response.text).to.equal(500);
      expect(response.body?.err).to.have.property('code', 'ERR_JOSE_NOT_SUPPORTED');
    });
  });

  Scenario('OpenID server lacks end session endpoint but client expects to logout from IdP', () => {
    const issuer = 'https://nosessionend.example.local';
    before(() => {
      setupDiscovery(issuer, { end_session_endpoint: undefined });
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    Given('an app is setup with enabled IdP logout', () => {
      app = createApp(
        auth({
          secret: ['supers3cret-of-at-least-32-characters'],
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: issuer,
          authRequired: false,
          idpLogout: true,
        })
      );
      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    And('user is logged in', async () => {
      response = await agent.get('/login');

      expect(response.statusCode, response.text).to.equal(302);
      const authCallUrl = new URL(response.get('location'));

      nock(issuer)
        .post('/oauth/token')
        .reply(200, {
          id_token: await makeIdToken({ iss: issuer, nonce: authCallUrl.searchParams.get('nonce'), sub: randomUUID() }),
          access_token: randomUUID(),
          refresh_token: randomUUID(),
          token_type: 'Bearer',
        });

      return agent
        .get('/callback')
        .query({
          code: randomUUID(),
          state: authCallUrl.searchParams.get('state'),
        })
        .expect(302);
    });

    When('user attempts to log out from IdP', async () => {
      response = await agent.get('/logout');
    });

    Then('internal server error is returned', () => {
      expect(response.statusCode, response.text).to.equal(500);
    });
  });

  Scenario('expired id token without clock tolerance', () => {
    const issuer = 'https://noclockskew.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {request.Agent} */
    let agent;
    Given('an app with clock tolerance 0', () => {
      agent = createAgent({ issuerBaseURL: issuer, clockTolerance: 0 });
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in with an id token that expired 15 seconds ago', async () => {
      response = await completeLogin(agent, issuer, { exp: Math.floor(Date.now() / 1000) - 15 });
    });

    Then('login is rejected', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body.err).to.have.property('code', 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED');
    });
  });

  Scenario('login that requires the user to authenticate again', () => {
    const issuer = 'https://maxage.example.local';
    before(() => {
      setupDiscovery(issuer);
    });

    /** @type {request.Agent} */
    let agent;
    Given('an app with max age 0', () => {
      agent = createAgent({ issuerBaseURL: issuer, authorizationParams: { max_age: 0 } });
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user logs in and just authenticated at the issuer', async () => {
      response = await completeLogin(agent, issuer, { auth_time: Math.floor(Date.now() / 1000) });
    });

    Then('login is accepted', () => {
      expect(response.statusCode, response.text).to.equal(302);
    });

    When('user logs in with an hour old authentication', async () => {
      response = await completeLogin(agent, issuer, { auth_time: Math.floor(Date.now() / 1000) - 3600 });
    });

    Then('login is rejected', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body.err).to.have.property('code', 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED');
    });

    When('user logs in and the issuer does not tell when the user authenticated', async () => {
      response = await completeLogin(agent, issuer, {});
    });

    Then('that login is rejected as well', () => {
      expect(response.statusCode, response.text).to.equal(400);
    });
  });

  Scenario('issuer discovery stalls', () => {
    const issuer = 'https://stalleddiscovery.example.local';
    const stalled = createStalledFetch();

    /** @type {() => void} */
    let restoreTimers;
    before(() => {
      restoreTimers = mockAbortTimeout();
    });
    after(() => restoreTimers());

    let recovered = false;
    /** @type {request.Agent} */
    let agent;
    Given('an app with a http timeout of 500 milliseconds', () => {
      agent = createAgent({
        issuerBaseURL: issuer,
        httpTimeout: 500,
        customFetch: (url, options) => (recovered ? fetch(url, options) : stalled.fetch(url, options)),
      });
    });

    /** @type {Promise<import('supertest').Response>} */
    let pending;
    let settled = false;
    When('user attempts to log in', async () => {
      pending = agent.get('/login').then((res) => {
        settled = true;
        return res;
      });
      await stalled.called;
    });

    Then('the attempt is pending until the timeout', async () => {
      mock.timers.tick(499);
      await setImmediate();
      expect(settled).to.be.false;
    });

    /** @type {import('supertest').Response} */
    let response;
    And('times out after 500 milliseconds', async () => {
      mock.timers.tick(1);
      response = await pending;
      expect(response.body.err).to.have.property('code', 'OAUTH_TIMEOUT');
    });

    Given('issuer has recovered', () => {
      recovered = true;
      setupDiscovery(issuer);
    });

    When('user attempts to log in again', async () => {
      response = await agent.get('/login');
    });

    Then('user is redirected to issuer', () => {
      expect(response.statusCode, response.text).to.equal(302);
      expect(response.get('location')).to.match(/^https:\/\/stalleddiscovery\.example\.local\/authorize/);
    });
  });

  Scenario('issuer token endpoint stalls', () => {
    const issuer = 'https://stalledtoken.example.local';
    const stalled = createStalledFetch();

    /** @type {() => void} */
    let restoreTimers;
    before(() => {
      setupDiscovery(issuer);
      restoreTimers = mockAbortTimeout();
    });
    after(() => restoreTimers());

    /** @type {request.Agent} */
    let agent;
    Given('an app with a http timeout of 500 milliseconds', () => {
      agent = createAgent({
        issuerBaseURL: issuer,
        httpTimeout: 500,
        customFetch: (url, options) => (options.method === 'POST' ? stalled.fetch(url, options) : fetch(url, options)),
      });
    });

    /** @type {Promise<import('supertest').Response>} */
    let pending;
    When('user returns from the issuer', async () => {
      const { searchParams } = new URL((await agent.get('/login').expect(302)).get('location'));
      pending = agent
        .get('/callback')
        .query({ code: randomUUID(), state: searchParams.get('state') })
        .then((res) => res);
      await stalled.called;
    });

    Then('the login times out after 500 milliseconds', async () => {
      mock.timers.tick(500);
      const response = await pending;
      expect(response.body.err).to.have.property('code', 'OAUTH_TIMEOUT');
    });
  });
});

/**
 * @param {Partial<import('types').ConfigParams>} options
 */
function createAgent(options) {
  return request.agent(
    createApp(
      auth({
        secret: 'supers3cret-of-at-least-32-characters',
        clientID: '__test_client_id__',
        baseURL: 'http://example.local',
        authRequired: false,
        ...options,
      })
    )
  );
}

/**
 * @param {request.Agent} agent
 * @param {string} issuer
 * @param {Record<string, any>} claims id token claims
 */
async function completeLogin(agent, issuer, claims) {
  const { searchParams } = new URL((await agent.get('/login').expect(302)).get('location'));

  nock(issuer)
    .post('/oauth/token')
    .reply(200, {
      id_token: await makeIdToken({ iss: issuer, nonce: searchParams.get('nonce'), ...claims }),
      access_token: randomUUID(),
      token_type: 'Bearer',
    });

  return agent.get('/callback').query({ code: randomUUID(), state: searchParams.get('state') });
}

/**
 * @param {string} alg
 */
function generateTestKeyPair(alg) {
  switch (alg) {
    case 'ES256':
      return generateKeyPairSync('ec', { namedCurve: 'P-256' });
    case 'ES384':
      return generateKeyPairSync('ec', { namedCurve: 'P-384' });
    case 'Ed25519':
      return generateKeyPairSync('ed25519');
    default:
      return generateKeyPairSync('rsa', { modulusLength: 2048 });
  }
}
