import { getClient } from '../../client.js';

/**
 * Default hook that checks if the user has been logged out via Back-Channel Logout since the login
 * @param {import('express').Request} req
 * @param {import('types').ConfigParams} config
 */
export async function isLoggedOut(req, config) {
  // @ts-ignore
  const store = config.backchannelLogout?.store || config.session.store;
  const {
    issuer: { issuer },
  } = await getClient(config);
  const { sid, sub, iat } = req.oidc.idTokenClaims;

  const normalizedIssuer = issuer.endsWith('/') ? issuer.slice(0, -1) : issuer;

  if (!sid && !sub) {
    throw new Error(`The session must have a 'sid' or a 'sub'`);
  }

  // entries may be keyed by the issuer with or without a trailing slash
  const entries = await Promise.all([
    sid && store.get(`${normalizedIssuer}|${sid}`),
    sid && store.get(`${normalizedIssuer}/|${sid}`),
    sub && store.get(`${normalizedIssuer}|${sub}`),
    sub && store.get(`${normalizedIssuer}/|${sub}`),
  ]);

  // an entry without a time applies to every session
  return entries.some((/** @type {any} */ entry) => entry && !(iat > entry.loggedOutAt));
}
