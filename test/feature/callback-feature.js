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

    Scenario('user starts to log in in two tabs', () => {
      /** @type {request.Agent} */
      let agent;
      let tab1;
      let tab2;
      Given('a user that has started to log in in two tabs', async () => {
        agent = createAgent();
        tab1 = await startLogin(agent);
        tab2 = await startLogin(agent);
      });

      /** @type {import('supertest').Response} */
      let response;
      When('user completes the login that was started first', async () => {
        response = await agent.get('/callback').query({ code: randomUUID(), state: tab1.state });
      });

      Then('bad request is returned', () => {
        expect(response.statusCode, response.text).to.equal(400);
        expect(response.body.err.message).to.match(/state in the response does not match/);
      });

      When('user completes the other login', async () => {
        await setupToken({ sub: 'user-1', nonce: tab2.nonce });
        response = await agent.get('/callback').query({ code: randomUUID(), state: tab2.state });
      });

      Then('user is logged in', async () => {
        expect(response.statusCode, response.text).to.equal(302);
        expect(await currentUser(agent)).to.equal('user-1');
      });
    });

    Scenario('responses that set login cookies', () => {
      /** @type {request.Agent} */
      let agent;
      /** @type {import('supertest').Response} */
      let response;
      When('user is redirected to the issuer', async () => {
        agent = createAgent();
        response = await agent.get('/login').expect(302);
      });

      Then('the response must not be cached', () => {
        expect(response.get('cache-control')).to.equal('no-store');
      });

      When('user is redirected back', async () => {
        response = await completeLogin(agent, 'user-1');
      });

      Then('the response must not be cached either', () => {
        expect(response.statusCode, response.text).to.equal(302);
        expect(response.get('cache-control')).to.equal('no-store');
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

    ['user-1', 'user-2'].forEach((sub) => {
      Scenario(`after callback hook rejects a silent login of ${sub} when user-1 is logged in`, () => {
        let reject = false;
        /** @type {request.Agent} */
        let agent;
        let session;
        Given('a logged in user', async () => {
          agent = createAgent({
            afterCallback(_req, _res, newSession) {
              if (reject) throw new Error('Not welcome');
              return newSession;
            },
          });
          await login(agent, 'user-1');
          session = (await agent.get('/session').expect(200)).body;
        });

        /** @type {import('supertest').Response} */
        let response;
        let storeSize;
        When('a silent login is rejected', async () => {
          reject = true;
          storeSize = await store?.dbSize();
          response = await completeLogin(agent, sub, '/protected');
        });

        Then('user is redirected back', () => {
          expect(response.statusCode, response.text).to.equal(302);
          expect(response.get('location')).to.equal('/protected');
        });

        And('the session is the same as before', async () => {
          expect((await agent.get('/session').expect(200)).body).to.deep.equal(session);
          expect(await currentUser(agent)).to.equal('user-1');
        });

        And('nothing is left in the store', async () => {
          expect(await store?.dbSize()).to.equal(storeSize);
        });
      });
    });

    Scenario('after callback hook rejects a silent login when an anonymous session exists', () => {
      /** @type {request.Agent} */
      let agent;
      let session;
      Given('a session without a user', async () => {
        agent = createAgent({
          afterCallback(_req, _res, newSession) {
            newSession.cart.push('rejected');
            throw new Error('Not welcome');
          },
        });
        await agent
          .post('/session')
          .send({ cart: ['full'] })
          .expect(200);
        session = (await agent.get('/session').expect(200)).body;
        expect(session).to.deep.equal({ cart: ['full'] });
      });

      When('a silent login is rejected', async () => {
        const response = await completeLogin(agent, 'user-1', '/protected');
        expect(response.statusCode, response.text).to.equal(302);
      });

      Then('the session is the same as before', async () => {
        expect((await agent.get('/session').expect(200)).body).to.deep.equal(session);
      });
    });

    Scenario('after callback hook refreshes the token before it rejects a silent login', () => {
      let reject = false;
      let refreshing = false;
      /** @type {request.Agent} */
      let agent;
      let session;
      Given('a logged in user', async () => {
        agent = createAgent({
          async afterCallback(req, _res, newSession) {
            if (!reject || refreshing) return newSession;
            refreshing = true;
            await req.oidc.accessToken.refresh();
            throw new Error('Not welcome');
          },
        });
        await login(agent, 'user-1');
        session = (await agent.get('/session').expect(200)).body;
      });

      When('a silent login is rejected', async () => {
        reject = true;
        const { state, nonce } = await startLogin(agent, '/protected');
        await setupToken({ sub: 'user-1', nonce }, { refresh_token: randomUUID() });
        await setupToken({ sub: 'user-1', nonce: undefined });
        const response = await agent.get('/callback').query({ code: randomUUID(), state });
        expect(response.statusCode, response.text).to.equal(302);
        expect(refreshing).to.be.true;
      });

      Then('the session is the same as before', async () => {
        expect((await agent.get('/session').expect(200)).body).to.deep.equal(session);
      });
    });

    Scenario('after callback hook rejects the silent login of an anonymous user', () => {
      /** @type {request.Agent} */
      let agent;
      let storeSize;
      Given('an anonymous user', async () => {
        storeSize = await store?.dbSize();
        agent = createAgent({
          afterCallback() {
            throw new Error('Not welcome');
          },
        });
      });

      When('a silent login is rejected', async () => {
        const response = await completeLogin(agent, 'user-1', '/protected');
        expect(response.statusCode, response.text).to.equal(302);
      });

      Then('no user is logged in', async () => {
        expect(await currentUser(agent)).to.be.undefined;
      });

      And('nothing is left in the store', async () => {
        expect(await store?.dbSize()).to.equal(storeSize);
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
          secret: '__test_session_secret_of_32_characters__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://op.example.com',
          authRequired: false,
          session: { store },
          ...options,
        }),
        (_req, res) => res.oidc.login({ silent: true })
      )
    );
  }
});

/**
 * @param {request.Agent} agent
 * @param {string} [path] `/login`, or `/protected` for a silent login
 */
async function startLogin(agent, path = '/login') {
  const response = await agent.get(path).expect(302);
  const { searchParams } = new URL(response.get('location'));
  return { state: searchParams.get('state'), nonce: searchParams.get('nonce') };
}

/**
 * @param {request.Agent} agent
 * @param {string} sub
 * @param {string} [path] `/login`, or `/protected` for a silent login
 */
async function completeLogin(agent, sub, path) {
  const { state, nonce } = await startLogin(agent, path);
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
 * @param {Record<string, any>} [tokens] additional token response parameters
 */
async function setupToken(claims, tokens) {
  return nock('https://op.example.com')
    .post('/oauth/token')
    .reply(200, { id_token: await makeIdToken(claims), access_token: randomUUID(), token_type: 'Bearer', ...tokens });
}
