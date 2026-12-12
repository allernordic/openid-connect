import fs from 'node:fs';
import { mock } from 'node:test';

import nock from 'nock';

import { getClient } from '../src/client.js';
import { getConfig } from '../src/config.js';

import wellKnown from './fixture/well-known.json' with { type: 'json' };

describe('client initialization', () => {
  describe('default case', () => {
    const config = getConfig({
      secret: '__test_session_secret_of_32_characters__',
      clientID: '__test_client_id__',
      clientSecret: '__test_client_secret__',
      issuerBaseURL: 'https://op.example.com',
      baseURL: 'https://example.org',
    });

    before(() => {
      return nock('https://op.example.com/').get('/.well-known/openid-configuration').reply(200, wellKnown);
    });
    after(nock.cleanAll);

    let client;
    beforeEach(async () => {
      ({ client } = await getClient(config));
    });

    it('should save the passed values', () => {
      expect(client.client_id).to.equal('__test_client_id__');
      expect(client.client_secret).to.be.undefined;
    });
  });

  describe('idTokenSigningAlg configuration is not overridden by discovery server', () => {
    const config = getConfig({
      secret: '__test_session_secret_of_32_characters__',
      clientID: '__test_client_id__',
      clientSecret: '__test_client_secret__',
      issuerBaseURL: 'https://op.aller.local',
      baseURL: 'https://example.org',
      idTokenSigningAlg: 'RS256',
    });

    it('should prefer user configuration regardless of idP discovery', async () => {
      nock('https://op.aller.local')
        .get('/.well-known/openid-configuration')
        .reply(200, { ...wellKnown, issuer: 'https://op.aller.local', id_token_signing_alg_values_supported: ['none'] });

      const { client } = await getClient(config);
      expect(client.configuration.clientMetadata().id_token_signed_response_alg).to.equal('RS256');
    });
  });

  describe('client respects httpUserAgent configuration', () => {
    before(() => {
      return nock('https://op.example.com/').get('/.well-known/openid-configuration').reply(200, wellKnown).persist();
    });
    after(nock.cleanAll);

    it('should accept httpUserAgent configuration', async () => {
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.example.com',
        baseURL: 'https://example.org',
        httpUserAgent: 'custom-user-agent',
      });

      const { client } = await getClient(config);
      expect(client).to.be.ok; // Configuration is accepted
    });
  });

  describe('client respects pushedAuthorizationRequests configuration', () => {
    afterEach(() => {
      nock.cleanAll();
    });

    it('should fail if configured with PAR and issuer has no PAR endpoint', async () => {
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.aller.local',
        baseURL: 'https://example.org',
        pushedAuthorizationRequests: true,
      });

      const { pushed_authorization_request_endpoint, ...rest } = wellKnown;
      nock('https://op.aller.local')
        .persist()
        .get('/.well-known/openid-configuration')
        .reply(200, { ...rest, issuer: config.issuerBaseURL });

      try {
        await getClient(config);
      } catch (err) {
        // eslint-disable-next-line no-var
        var error = err;
      }
      expect(error.message).to.equal(
        `pushed_authorization_request_endpoint must be configured on the issuer to use pushedAuthorizationRequests`
      );
    });

    it('should succeed if configured with PAR and issuer has PAR endpoint', async () => {
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.aller.local',
        baseURL: 'https://example.org',
        pushedAuthorizationRequests: true,
      });

      nock('https://op.aller.local')
        .persist()
        .get('/.well-known/openid-configuration')
        .reply(200, { ...wellKnown, issuer: config.issuerBaseURL });

      const { client } = await getClient(config);
      expect(client).to.be.ok;
    });
  });

  describe('client respects clientAssertionSigningAlg configuration', () => {
    before(() => {
      return nock('https://op.example.com/').get('/.well-known/openid-configuration').reply(200, wellKnown).persist();
    });
    after(nock.cleanAll);

    it('should accept clientAssertionSigningKey configuration', async () => {
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        issuerBaseURL: 'https://op.example.com',
        baseURL: 'https://example.org',
        authorizationParams: {
          response_type: 'code',
        },
        clientAssertionSigningKey: fs.readFileSync('./test/fixture/private-key.pem'),
        clientAssertionSigningAlg: 'RS256',
      });

      const { client } = await getClient(config);
      expect(client).to.be.ok;
    });
  });

  describe('client cache behavior', () => {
    before(() => {
      return nock('https://op.example.com/').get('/.well-known/openid-configuration').reply(200, wellKnown).persist();
    });
    after(nock.cleanAll);

    it('should create client successfully', async () => {
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_cache_client_id__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.example.com',
        baseURL: 'https://example.org',
      });

      const { client } = await getClient(config);
      expect(client).to.be.ok;
      expect(client.client_id).to.equal('__test_cache_client_id__');
    });

    it('should handle different configurations', async () => {
      const config1 = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_1__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.example.com',
        baseURL: 'https://example.org',
      });

      const config2 = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_2__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.example.com',
        baseURL: 'https://example.org',
      });

      const { client: client1 } = await getClient(config1);
      const { client: client2 } = await getClient(config2);

      expect(client1.client_id).to.equal('__test_client_1__');
      expect(client2.client_id).to.equal('__test_client_2__');
    });

    it('should use the previous client when discovery fails', async () => {
      mock.timers.enable({ apis: ['Date'], now: Date.now() });
      const issuerBaseURL = 'https://flaky.example.com';
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        issuerBaseURL,
        baseURL: 'https://example.org',
        discoveryCacheMaxAge: 10 * 60 * 1000,
      });
      const discovery = () => nock(issuerBaseURL).get('/.well-known/openid-configuration');

      try {
        discovery().reply(200, { ...wellKnown, issuer: issuerBaseURL });
        const { client } = await getClient(config);

        mock.timers.tick(10 * 60 * 1000);
        const failed = discovery().reply(503);
        expect((await getClient(config)).client).to.equal(client);
        expect(failed.isDone()).to.be.true;

        const recovered = discovery().reply(200, { ...wellKnown, issuer: issuerBaseURL });
        mock.timers.tick(30 * 1000 - 1);
        expect((await getClient(config)).client).to.equal(client);
        expect(recovered.isDone(), 'discovery attempted before the retry interval').to.be.false;

        mock.timers.tick(1);
        expect((await getClient(config)).client).to.not.equal(client);
        expect(recovered.isDone()).to.be.true;
      } finally {
        mock.timers.reset();
      }
    });

    it('should recover when concurrent first discoveries fail', async () => {
      const issuerBaseURL = 'https://down.example.com';
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_client_id__',
        issuerBaseURL,
        baseURL: 'https://example.org',
        discoveryCacheMaxAge: 0,
      });
      const discovery = () => nock(issuerBaseURL).get('/.well-known/openid-configuration');

      discovery().times(2).reply(503);
      const attempts = await Promise.allSettled([getClient(config), getClient(config)]);
      expect(attempts.map(({ status }) => status)).to.deep.equal(['rejected', 'rejected']);

      discovery().reply(200, { ...wellKnown, issuer: issuerBaseURL });
      expect((await getClient(config)).client).to.be.ok;
    });

    it('should accept discoveryCacheMaxAge configuration', async () => {
      const config = getConfig({
        secret: '__test_session_secret_of_32_characters__',
        clientID: '__test_cache_client_id__',
        clientSecret: '__test_client_secret__',
        issuerBaseURL: 'https://op.example.com',
        baseURL: 'https://example.org',
        discoveryCacheMaxAge: 20 * 60 * 1000, // 20 minutes
      });

      const { client } = await getClient(config);
      expect(client).to.be.ok;
    });

    it('should expire each configuration on its own', async () => {
      mock.timers.enable({ apis: ['Date'], now: new Date() });
      try {
        const [config1, config2] = ['__test_client_1__', '__test_client_2__'].map((clientID) =>
          getConfig({
            secret: '__test_session_secret_of_32_characters__',
            clientID,
            clientSecret: '__test_client_secret__',
            issuerBaseURL: 'https://op.example.com',
            baseURL: 'https://example.org',
            discoveryCacheMaxAge: 10000,
          })
        );

        const { client: first } = await getClient(config1);

        mock.timers.tick(9000);
        const { client: second } = await getClient(config2);
        expect((await getClient(config1)).client, 'first before max age').to.equal(first);

        mock.timers.tick(2000);
        expect((await getClient(config1)).client, 'first after max age').to.not.equal(first);

        mock.timers.tick(7000);
        expect((await getClient(config2)).client, 'second before max age').to.equal(second);

        mock.timers.tick(2000);
        expect((await getClient(config2)).client, 'second after max age').to.not.equal(second);
      } finally {
        mock.timers.reset();
      }
    });
  });
});
