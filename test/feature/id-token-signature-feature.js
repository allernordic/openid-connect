import { generateKeyPairSync, randomUUID } from 'node:crypto';

import { auth } from '@aller/openid-connect';
import { SignJWT, decodeJwt, decodeProtectedHeader } from 'jose';
import nock from 'nock';
import request from 'supertest';

import { jwks, makeIdToken } from '../fixture/cert.js';
import { createApp } from '../fixture/server.js';
import { setupDiscovery } from '../helpers/openid-helper.js';

const ISSUER = 'https://op.example.com';
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;

Feature('ID token signature', () => {
  beforeEachScenario(() => {
    nock.cleanAll();
    setupDiscovery();
  });

  after(() => {
    nock.cleanAll();
  });

  Scenario('users log in to an app that verifies the signature', () => {
    let app;
    let requestedUrls;
    Given('an app with a custom fetch', () => {
      requestedUrls = [];
      app = createAuthApp({
        verifyIdTokenSignature: true,
        customFetch(url, options) {
          requestedUrls.push(url.toString());
          return fetch(url, options);
        },
      });
    });

    And('the issuer publishes its keys', () => {
      nock(ISSUER).get('/.well-known/jwks.json').reply(200, jwks);
    });

    /** @type {request.Agent} */
    let agent;
    /** @type {import('supertest').Response} */
    let response;
    When('a user logs in', async () => {
      agent = request.agent(app);
      response = await login(agent, makeIdToken);
    });

    Then('the user is logged in', async () => {
      expect(response.statusCode, response.text).to.equal(302);
      expect(await currentUser(agent)).to.equal('user-1');
    });

    When('a user logs in from another browser', async () => {
      agent = request.agent(app);
      response = await login(agent, makeIdToken);
    });

    Then('that user is logged in too', async () => {
      expect(response.statusCode, response.text).to.equal(302);
      expect(await currentUser(agent)).to.equal('user-1');
    });

    And('the keys were fetched once with the custom fetch', () => {
      expect(requestedUrls.filter((url) => url === JWKS_URI)).to.have.length(1);
    });
  });

  Scenario('signature is not verified by default', () => {
    /** @type {request.Agent} */
    let agent;
    /** @type {nock.Scope} */
    let keyRequest;
    Given('an app with default configuration', () => {
      keyRequest = nock(ISSUER).get('/.well-known/jwks.json').reply(200, jwks);
      agent = request.agent(createAuthApp());
    });

    When('a user logs in with an id token signed with an unknown key', async () => {
      const response = await login(agent, makeForgedIdToken);
      expect(response.statusCode, response.text).to.equal(302);
    });

    Then('the user is logged in', async () => {
      expect(await currentUser(agent)).to.equal('user-1');
    });

    And('the keys were not fetched', () => {
      expect(keyRequest.isDone()).to.be.false;
    });
  });

  Scenario('tokens are refreshed in an app that verifies the signature', () => {
    /** @type {request.Agent} */
    let agent;
    Given('a logged in user', async () => {
      nock(ISSUER).get('/.well-known/jwks.json').reply(200, jwks);
      agent = request.agent(createAuthApp({ verifyIdTokenSignature: true }));
      await login(agent, makeIdToken);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('the issuer returns a new id token', async () => {
      setupToken(await makeIdToken({ sub: 'user-1', nonce: undefined }), 'access-token-2');
      response = await agent.get('/refresh');
    });

    Then('the session has the new tokens', async () => {
      expect(response.statusCode, response.text).to.equal(307);
      expect((await agent.get('/session').expect(200)).body).to.have.property('access_token', 'access-token-2');
    });

    When('the next id token is signed with an unknown key', async () => {
      setupToken(await makeForgedIdToken({ sub: 'user-1', nonce: undefined }), 'access-token-3');
      response = await agent.get('/refresh');
    });

    Then('the refresh fails', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body.err).to.have.property('code', 'OAUTH_INVALID_RESPONSE');
    });

    And('the session keeps the previous tokens', async () => {
      expect((await agent.get('/session').expect(200)).body).to.have.property('access_token', 'access-token-2');
    });
  });

  Scenario('id token is signed with an unknown key', () => {
    /** @type {request.Agent} */
    let agent;
    Given('an app that verifies the signature', () => {
      nock(ISSUER).get('/.well-known/jwks.json').reply(200, jwks);
      agent = request.agent(createAuthApp({ verifyIdTokenSignature: true }));
    });

    /** @type {import('supertest').Response} */
    let response;
    When('a user logs in', async () => {
      response = await login(agent, makeForgedIdToken);
    });

    Then('the login fails', () => {
      expect(response.statusCode, response.text).to.equal(400);
      expect(response.body.err).to.have.property('code', 'OAUTH_INVALID_RESPONSE');
    });

    And('the user is not logged in', async () => {
      expect(await currentUser(agent)).to.be.undefined;
    });
  });

  Scenario('the keys of the issuer are unavailable', () => {
    /** @type {request.Agent} */
    let agent;
    Given('an app that verifies the signature', () => {
      nock(ISSUER).get('/.well-known/jwks.json').reply(503);
      agent = request.agent(createAuthApp({ verifyIdTokenSignature: true }));
    });

    /** @type {import('supertest').Response} */
    let response;
    When('a user logs in', async () => {
      response = await login(agent, makeIdToken);
    });

    Then('the login fails', () => {
      expect(response.statusCode, response.text).to.equal(503);
    });

    And('the user is not logged in', async () => {
      expect(await currentUser(agent)).to.be.undefined;
    });
  });
});

/**
 * @param {Partial<import('types').ConfigParams>} [options]
 */
function createAuthApp(options) {
  return createApp(
    auth({
      secret: '__test_session_secret_of_32_characters__',
      clientID: '__test_client_id__',
      baseURL: 'http://example.local',
      issuerBaseURL: ISSUER,
      authRequired: false,
      ...options,
    })
  );
}

/**
 * @param {request.Agent} agent
 * @param {(payload: Record<string, any>) => Promise<string>} makeToken
 */
async function login(agent, makeToken) {
  const { searchParams } = new URL((await agent.get('/login').expect(302)).get('location'));
  setupToken(await makeToken({ sub: 'user-1', nonce: searchParams.get('nonce') }), 'access-token-1');
  return agent.get('/callback').query({ code: randomUUID(), state: searchParams.get('state') });
}

/**
 * @param {string} idToken
 * @param {string} accessToken
 */
function setupToken(idToken, accessToken) {
  nock(ISSUER)
    .post('/oauth/token')
    .reply(200, { id_token: idToken, access_token: accessToken, refresh_token: randomUUID(), token_type: 'Bearer', expires_in: 3600 });
}

/**
 * Make an id token that claims to be signed with the key of the issuer, but is signed with another
 * @param {Record<string, any>} payload
 */
async function makeForgedIdToken(payload) {
  const idToken = await makeIdToken(payload);
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return new SignJWT(decodeJwt(idToken))
    .setProtectedHeader(/** @type {import('jose').JWTHeaderParameters} */ (decodeProtectedHeader(idToken)))
    .sign(privateKey);
}

/**
 * @param {request.Agent} agent
 */
async function currentUser(agent) {
  return (await agent.get('/tokens').expect(200)).body.idTokenClaims?.sub;
}
