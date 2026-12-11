import { getClient } from '../../client.js';

/**
 * Default hook that keeps earlier Back-Channel Logouts from ending the new login. Sessions from before the logout stay logged out
 * @param {import('express').Request} req
 * @param {import('types').ConfigParams} config
 */
export async function onLogIn(req, config) {
  const {
    issuer: { issuer },
  } = await getClient(config);
  const { session, backchannelLogout } = config;
  // @ts-ignore
  const store = backchannelLogout?.store || session.store;

  const { sub, sid, iat } = req.oidc.idTokenClaims;

  const normalizedIssuer = issuer.endsWith('/') ? issuer.slice(0, -1) : issuer;

  // entries may be keyed by the issuer with or without a trailing slash
  const keys = [
    `${normalizedIssuer}|${sub}`,
    `${normalizedIssuer}/|${sub}`,
    sid && `${normalizedIssuer}|${sid}`,
    sid && `${normalizedIssuer}/|${sid}`,
  ].filter(Boolean);

  // @ts-ignore
  if (backchannelLogout?.isLoggedOut) {
    // a custom hook may only look for the presence of an entry
    await Promise.all(keys.map((key) => store.destroy(key)));
    return;
  }

  await Promise.all(
    keys.map(async (key) => {
      const entry = await store.get(key);
      if (!entry) return;
      if (entry.loggedOutAt === undefined) return store.destroy(key);
      // token times are in whole seconds, the login came after a logout in the same second
      if (entry.loggedOutAt === iat) return store.set(key, { ...entry, loggedOutAt: iat - 1 });
    })
  );
}
