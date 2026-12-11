/**
 * Default hook that records a Back-Channel Logout for the logout token's `sid` and `sub`
 * @param {any} token
 * @param {import('types').ConfigParams} config
 */
export async function onLogoutToken(token, config) {
  const {
    session: { absoluteDuration, rolling: rollingEnabled, rollingDuration, store },
    backchannelLogout,
  } = config;
  // @ts-ignore
  const backchannelLogoutStore = backchannelLogout?.store || store;
  const duration = Number(absoluteDuration);
  // absoluteDuration is false when sessions only end from inactivity
  const maxAge = (rollingEnabled ? Math.min(duration || Infinity, Number(rollingDuration)) : duration) * 1000;
  const { iss, sid, sub, iat } = token;
  const payload = {
    loggedOutAt: iat,
    // The "cookie" prop makes the payload compatible with
    // `express-session` stores.
    cookie: {
      expires: Date.now() + maxAge,
      maxAge,
    },
  };

  if (!sid && !sub) {
    throw new Error(`The Logout Token must have a 'sid' or a 'sub'`);
  }
  await Promise.all([
    sid && backchannelLogoutStore.set(`${iss}|${sid}`, payload),
    sub && backchannelLogoutStore.set(`${iss}|${sub}`, payload),
  ]);
}
