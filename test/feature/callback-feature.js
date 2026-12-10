import { randomUUID } from 'node:crypto';

import { auth } from '@aller/openid-connect';
import nock from 'nock';
import request from 'supertest';

import { makeIdToken } from '../fixture/cert.js';
import { createApp } from '../fixture/server.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery } from '../helpers/openid-helper.js';

[undefined, new CustomStore()].forEach((store) => {
  Feature(`callback with ${store ? 'custom' : 'cookie'} session store`, () => {
    beforeEachScenario(() => {
      nock.cleanAll();
      setupDiscovery();
    });

    after(() => {
      nock.cleanAll();
    });

    Scenario('user cancels login at the issuer', () => {
      /** @type {request.Agent} */
      let agent;
      Given('an app with custom login state', () => {
        agent = createAgent({
          getLoginState: (_req, options) => ({ returnTo: options.returnTo, custom: 'foo' }),
        });
      });

      let state;
      When('user starts login', async () => {
        ({ state } = await startLogin(agent));
      });

      /** @type {import('supertest').Response} */
      let response;
      And('issuer calls back with access denied', async () => {
        response = await agent.get('/callback').query({ error: 'access_denied', error_description: 'User said no', state });
      });

      Then('the error handler receives the issuer error', () => {
        expect(response.statusCode, response.text).to.equal(400);
        expect(response.body.err).to.include({ error: 'access_denied', error_description: 'User said no' });
      });

      And('the verified login state', () => {
        expect(response.body.err.state).to.deep.equal({ returnTo: '/', custom: 'foo' });
      });
    });

    Scenario('logged in user cancels a new login', () => {
      /** @type {request.Agent} */
      let agent;
      Given('a logged in user', async () => {
        agent = createAgent();
        await login(agent, 'user-1');
      });

      /** @type {import('supertest').Response} */
      let response;
      When('user starts a new login and cancels', async () => {
        const { state } = await startLogin(agent);
        response = await agent.get('/callback').query({ error: 'access_denied', state });
      });

      Then('the issuer error is returned', () => {
        expect(response.statusCode, response.text).to.equal(400);
        expect(response.body.err).to.have.property('error', 'access_denied');
      });

      And('user is still logged in', async () => {
        expect(await currentUser(agent)).to.equal('user-1');
      });
    });

    Scenario('logged in user returns to a used callback url', () => {
      /** @type {request.Agent} */
      let agent;
      Given('a logged in user', async () => {
        agent = createAgent();
        await login(agent, 'user-1');
      });

      /** @type {nock.Scope} */
      let tokenRequest;
      /** @type {import('supertest').Response} */
      let response;
      When('user navigates back to the callback', async () => {
        tokenRequest = await setupToken({ sub: 'user-2', nonce: undefined });
        response = await agent.get('/callback').query({ code: randomUUID() });
      });

      Then('user is redirected to base url', () => {
        expect(response.statusCode, response.text).to.equal(302);
        expect(response.get('location')).to.equal('http://example.local');
      });

      And('the code was not exchanged', () => {
        expect(tokenRequest.isDone()).to.be.false;
      });

      And('user is still logged in', async () => {
        expect(await currentUser(agent)).to.equal('user-1');
      });
    });

    Scenario("anonymous user follows a link with someone else's code", () => {
      /** @type {request.Agent} */
      let agent;
      Given('an anonymous user', () => {
        agent = createAgent();
      });

      /** @type {nock.Scope} */
      let tokenRequest;
      /** @type {import('supertest').Response} */
      let response;
      When('user calls the callback without having started a login', async () => {
        tokenRequest = await setupToken({ sub: 'attacker', nonce: undefined });
        response = await agent.get('/callback').query({ code: randomUUID() });
      });

      Then('bad request is returned', () => {
        expect(response.statusCode, response.text).to.equal(400);
        expect(response.body.err.message).to.match(/"auth_verification" cookie not found/);
      });

      And('the code was not exchanged', () => {
        expect(tokenRequest.isDone()).to.be.false;
      });

      And('user is not logged in', async () => {
        expect(await currentUser(agent)).to.be.undefined;
      });
    });

    Scenario('transaction cookie is tampered with', () => {
      /** @type {import('supertest').Response} */
      let response;
      When('callback is called with a transaction cookie that has an invalid signature', async () => {
        const transaction = encodeURIComponent(JSON.stringify({ state: 'foo', nonce: 'bar' }));
        response = await createAgent()
          .get('/callback')
          .query({ code: randomUUID(), state: 'foo' })
          .set('Cookie', `auth_verification=${transaction}.invalid`);
      });

      Then('bad request is returned', () => {
        expect(response.statusCode, response.text).to.equal(400);
        expect(response.body.err.message).to.match(/"auth_verification" cookie not found or invalid/);
      });
    });

    ['forged', undefined].forEach((state) => {
      Scenario(`error response with ${state ?? 'missing'} state during login`, () => {
        /** @type {request.Agent} */
        let agent;
        Given('a logged in user that has started a new login', async () => {
          agent = createAgent();
          await login(agent, 'user-1');
          await startLogin(agent);
        });

        /** @type {import('supertest').Response} */
        let response;
        When('callback is called with an error that does not belong to the login', async () => {
          response = await agent.get('/callback').query({ error: 'access_denied', error_description: 'Forged', ...(state && { state }) });
        });

        Then('a generic bad request is returned', () => {
          expect(response.statusCode, response.text).to.equal(400);
          expect(response.body.err.message).to.match(/state in the error response does not match/);
          expect(response.body.err).to.not.have.any.keys('error', 'error_description', 'state');
        });

        And('user is still logged in', async () => {
          expect(await currentUser(agent)).to.equal('user-1');
        });
      });
    });

    Scenario('token request fails when a logged in user logs in again', () => {
      /** @type {request.Agent} */
      let agent;
      Given('a logged in user', async () => {
        agent = createAgent();
        await login(agent, 'user-1');
      });

      /** @type {import('supertest').Response} */
      let response;
      When('user logs in again but the issuer rejects the code', async () => {
        const { state } = await startLogin(agent);
        nock('https://op.example.com').post('/oauth/token').reply(400, { error: 'invalid_grant' });
        response = await agent.get('/callback').query({ code: randomUUID(), state });
      });

      Then('bad request is returned', () => {
        expect(response.statusCode, response.text).to.equal(400);
      });

      And('user is still logged in', async () => {
        expect(await currentUser(agent)).to.equal('user-1');
      });
    });

    Scenario('after callback hook rejects the login of another user', () => {
      /** @type {request.Agent} */
      let agent;
      Given('a logged in user in an app that only accepts that user', async () => {
        agent = createAgent({
          afterCallback(_req, _res, session) {
            if (session.sub !== 'user-1') throw new Error('Not welcome');
            return session;
          },
        });
        await login(agent, 'user-1');
      });

      /** @type {import('supertest').Response} */
      let response;
      When('another user logs in', async () => {
        response = await completeLogin(agent, 'user-2');
      });

      Then('the hook error is returned', () => {
        expect(response.statusCode, response.text).to.equal(500);
        expect(response.body.err.message).to.equal('Not welcome');
      });

      And('no user is logged in', async () => {
        expect(await currentUser(agent)).to.be.undefined;
      });
    });
  });

  /**
   * @param {Partial<import('types').ConfigParams>} [options]
   */
  function createAgent(options) {
    return request.agent(
      createApp(
        auth({
          secret: '__test_session_secret__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://op.example.com',
          authRequired: false,
          session: { store },
          ...options,
        })
      )
    );
  }
});

/**
 * @param {request.Agent} agent
 */
async function startLogin(agent) {
  const response = await agent.get('/login').expect(302);
  const { searchParams } = new URL(response.get('location'));
  return { state: searchParams.get('state'), nonce: searchParams.get('nonce') };
}

/**
 * @param {request.Agent} agent
 * @param {string} sub
 */
async function completeLogin(agent, sub) {
  const { state, nonce } = await startLogin(agent);
  await setupToken({ sub, nonce });
  return agent.get('/callback').query({ code: randomUUID(), state });
}

/**
 * @param {request.Agent} agent
 * @param {string} sub
 */
async function login(agent, sub) {
  const response = await completeLogin(agent, sub);
  expect(response.statusCode, response.text).to.equal(302);
  expect(await currentUser(agent)).to.equal(sub);
}

/**
 * @param {request.Agent} agent
 * @returns {Promise<string | undefined>} subject of the logged in user
 */
async function currentUser(agent) {
  const response = await agent.get('/tokens').expect(200);
  return response.body.idTokenClaims?.sub;
}

/**
 * @param {Record<string, any>} claims id token claims
 */
async function setupToken(claims) {
  return nock('https://op.example.com')
    .post('/oauth/token')
    .reply(200, { id_token: await makeIdToken(claims), access_token: randomUUID(), token_type: 'Bearer' });
}
