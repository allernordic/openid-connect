import { randomUUID } from 'node:crypto';

import { auth, attemptSilentLogin } from '@aller/openid-connect';
import nock from 'nock';
import request from 'supertest';

import { makeIdToken } from '../fixture/cert.js';
import { createApp } from '../fixture/server.js';
import { CustomStore } from '../helpers/custom-store.js';
import { setupDiscovery } from '../helpers/openid-helper.js';

Feature('silent login', () => {
  Scenario('user logs in after silent login fails', () => {
    before(() => {
      setupDiscovery();
    });

    /** @type {import('express').Application} */
    let app;
    /** @type {request.Agent} */
    let agent;
    Given('a client server is setup', () => {
      app = createApp(
        auth({
          secret: '__test_session_secret_of_32_characters__',
          clientID: '__test_client_id__',
          baseURL: 'http://example.local',
          issuerBaseURL: 'https://op.example.com',
          authRequired: false,
        }),
        attemptSilentLogin()
      );

      agent = request.agent(app);
    });

    /** @type {import('supertest').Response} */
    let response;
    When('user client attempts to fetch images on protected route', async () => {
      response = await agent.get('/protected').set('accept', 'image/png');
    });

    Then('no attempt was made to login', () => {
      expect(response.statusCode, response.text).to.equal(200);
    });

    And('NO cookie is set to indicate silent login', () => {
      expect(agent.jar.getCookies(/** @type {any} */ ({ domain: '127.0.0.1', path: '/' })).length).to.equal(0);
    });

    When('user client makes fetch request accepting JSON', async () => {
      response = await agent.get('/protected').set('accept', 'application/json');
    });

    Then('no attempt was made to login', () => {
      expect(response.statusCode, response.text).to.equal(200);
    });

    When('user navigates to protected content', async () => {
      response = await agent.get('/protected');
    });

    Then('user is redirected to Open ID server with prompt none', () => {
      expect(response.statusCode, response.text).to.equal(302);

      const location = new URL(response.get('location'));
      expect(location.searchParams.get('prompt'), 'prompt').to.equal('none');
    });

    And('cookie is set to indicate silent login', () => {
      expect(agent.jar.getCookies(/** @type {any} */ ({ domain: '127.0.0.1', path: '/' }))[0]).to.deep.include({
        name: 'skipSilentLogin',
        value: 'true',
        noscript: true,
      });
    });

    When('user navigates to protected content again', async () => {
      response = await agent.get('/protected');
    });

    Then('no attempt to silent login was made', () => {
      expect(response.statusCode, response.text).to.equal(200);
    });

    /** @type {URL} */
    let authCallUrl;
    When('user authenticates', async () => {
      response = await agent.get('/login').expect(302);

      authCallUrl = new URL(response.get('location'));
    });

    And('callback is called with code', async () => {
      const nonce = authCallUrl.searchParams.get('nonce');
      nock('https://op.example.com')
        .post('/oauth/token')
        .query(true)
        .reply(200, {
          id_token: await makeIdToken({ nonce }),
          access_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.get('/callback').query({
        code: randomUUID(),
        state: authCallUrl.searchParams.get('state'),
      });
    });

    Then('user is redirected to root', () => {
      expect(response.statusCode, response.text).to.equal(302);

      expect(response.get('location')).to.equal('/');
    });

    let cookies;
    And('authentication session cookie is set', () => {
      cookies = agent.jar.getCookies(/** @type {any} */ ({ domain: '127.0.0.1', path: '/' }));
      expect(cookies.find((c) => c.name === 'appSession')).to.be.ok;
    });

    And('indicate silent login cookie is removed', () => {
      expect(cookies.find((c) => c.name === 'skipSilentLogin')).to.not.be.ok;
    });
  });

  Scenario('login hook fails during silent login', () => {
    before(() => {
      setupDiscovery();
    });

    let hookCalls = 0;
    /** @type {request.Agent} */
    let agent;
    Given('an app that attempts silent login with a failing backchannel login hook', () => {
      agent = request.agent(
        createApp(
          auth({
            secret: '__test_session_secret_of_32_characters__',
            clientID: '__test_client_id__',
            baseURL: 'http://example.local',
            issuerBaseURL: 'https://op.example.com',
            authRequired: false,
            attemptSilentLogin: true,
            backchannelLogout: {
              store: new CustomStore(),
              onLogin() {
                hookCalls++;
                throw new Error('Store is down');
              },
            },
          })
        )
      );
    });

    /** @type {import('supertest').Response} */
    let response;
    /** @type {URL} */
    let authCallUrl;
    When('user navigates to a page', async () => {
      response = await agent.get('/tokens');
    });

    Then('a silent login is attempted', () => {
      expect(response.statusCode, response.text).to.equal(302);
      authCallUrl = new URL(response.get('location'));
      expect(authCallUrl.searchParams.get('prompt'), 'prompt').to.equal('none');
    });

    When('issuer calls back with code', async () => {
      nock('https://op.example.com')
        .post('/oauth/token')
        .reply(200, {
          id_token: await makeIdToken({ nonce: authCallUrl.searchParams.get('nonce') }),
          access_token: randomUUID(),
          token_type: 'Bearer',
        });

      response = await agent.get('/callback').query({ code: randomUUID(), state: authCallUrl.searchParams.get('state') });
    });

    Then('the hook failed and user is redirected back to the page', () => {
      expect(hookCalls).to.equal(1);
      expect(response.statusCode, response.text).to.equal(302);
      expect(response.get('location')).to.equal('/tokens');
    });

    When('user follows the redirect', async () => {
      response = await agent.get('/tokens');
    });

    Then('the page is shown to an anonymous user without another silent login', () => {
      expect(response.statusCode, response.text).to.equal(200);
      expect(response.body.isAuthenticated).to.be.false;
    });
  });
});
