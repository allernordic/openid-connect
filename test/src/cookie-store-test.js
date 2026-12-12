import { COOKIES, SESSION } from '../../src/constants.js';
import { DefaultCookieStore, CustomCookieStore } from '../../src/cookie-store.js';
import { CustomStore } from '../helpers/custom-store.js';

describe('cookie store', () => {
  describe('default cookie store', () => {
    it('await set(req) returns undefined', async () => {
      const store = new DefaultCookieStore({ session: { name: 'test', cookie: {} } });

      expect(await store.set(/** @type {any} */ ({}))).to.be.undefined;
    });

    it('set(req) updates uat header when request has a session', async () => {
      const store = new DefaultCookieStore({ session: { name: 'test', cookie: {} } });
      const session = { headers: {} };

      await store.set(/** @type {any} */ ({ [SESSION]: session }));

      expect(session.headers.uat).to.be.a('number');
    });

    it('api(req).replaceSession(session) replaces the request session', async () => {
      const store = new DefaultCookieStore({ session: { name: 'test', cookie: {} } });
      const req = /** @type {any} */ ({});
      const session = /** @type {any} */ ({ headers: {} });

      await store.api(req).replaceSession(session);

      expect(req[SESSION]).to.equal(session);
    });
  });

  describe('custom cookie store', () => {
    it('await set(req) returns undefined', async () => {
      const store = new CustomCookieStore({ session: { name: 'test', store: new CustomStore(), cookie: {} } });

      expect(await store.set(/** @type {any} */ ({}))).to.be.undefined;
    });

    it('getSession(req) rejects an expired stored session', async () => {
      const expiredStore = /** @type {any} */ ({
        get() {
          return { header: { iat: 1, uat: 1, exp: 2 }, data: {} };
        },
      });
      const store = new CustomCookieStore({ session: { name: 'test', store: expiredStore, cookie: {}, genid: () => 'new-id' } });
      const req = /** @type {any} */ ({ [COOKIES]: { test: 'some-session-id' } });

      expect(await store.getSession(req)).to.be.undefined;
    });

    it('getSession(req) rejects when the store fails', async () => {
      const brokenStore = /** @type {any} */ ({
        get() {
          throw new Error('store is down');
        },
      });
      const store = new CustomCookieStore({ session: { name: 'test', store: brokenStore, cookie: {}, genid: () => 'new-id' } });
      const req = /** @type {any} */ ({ [COOKIES]: { test: 'some-session-id' } });

      const error = await store.getSession(req).catch((err) => err);
      expect(error).to.be.an('error').with.property('message', 'store is down');
    });

    it('getSession(req) returns undefined when the stored id token is malformed', async () => {
      const malformedStore = /** @type {any} */ ({
        get() {
          return { header: { iat: 1, uat: 1, exp: 2 }, data: { id_token: 'malformed' } };
        },
      });
      const store = new CustomCookieStore({ session: { name: 'test', store: malformedStore, cookie: {}, genid: () => 'new-id' } });
      const req = /** @type {any} */ ({ [COOKIES]: { test: 'some-session-id' } });

      expect(await store.getSession(req)).to.be.undefined;
    });

    it('getSession(req) returns undefined when a file based store fails to find the session', async () => {
      const fileStore = /** @type {any} */ ({
        get() {
          return Promise.reject(Object.assign(new Error('no such file'), { code: 'ENOENT' }));
        },
      });
      const store = new CustomCookieStore({ session: { name: 'test', store: fileStore, cookie: {}, genid: () => 'new-id' } });
      const req = /** @type {any} */ ({ [COOKIES]: { test: 'some-session-id' } });

      expect(await store.getSession(req)).to.be.undefined;
    });
  });
});
