import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/hono';
import { KVStore } from '@aller/openid-connect/kv';
import { Hono } from 'hono';

/**
 * @typedef {object} Bindings
 * @property {string} ISSUER_BASE_URL
 * @property {string} [BASE_URL]
 * @property {string} CLIENT_ID
 * @property {string} CLIENT_SECRET
 * @property {string} SECRET
 * @property {import('@aller/openid-connect/kv').KVNamespaceLike} [SESSIONS] optional KV namespace for sessions and Back-Channel Logout
 */

/** @type {Hono<import('@aller/openid-connect/hono').OidcEnv & {Bindings: Bindings}>} */
const app = new Hono();

/** @type {ReturnType<typeof auth> | undefined} */
let oidc;

// created once per isolate, since the configuration comes from the bindings of the first request
app.use((c, next) => {
  oidc ??= auth({
    issuerBaseURL: c.env.ISSUER_BASE_URL,
    baseURL: c.env.BASE_URL || 'autodetect',
    clientID: c.env.CLIENT_ID,
    clientSecret: c.env.CLIENT_SECRET,
    secret: c.env.SECRET,
    authRequired: false,
    // without a KV namespace the session is kept in the encrypted cookie
    ...(c.env.SESSIONS && {
      session: { store: new KVStore(c.env.SESSIONS, { prefix: 'session:' }) },
      backchannelLogout: { store: new KVStore(c.env.SESSIONS, { prefix: 'logout:' }) },
    }),
  });
  return oidc(c, next);
});

app.get('/', (c) => {
  const { oidc: context } = c.var;
  return c.html(
    context.isAuthenticated()
      ? `Hello ${context.user.name ?? context.user.sub}, <a href="/logout">log out</a>`
      : '<a href="/login">Log in</a>'
  );
});

app.get('/profile', requiresAuth(), (c) => c.json(c.var.oidc.user));

app.get('/admin', claimEquals('role', 'admin'), (c) => c.text('Admins only'));

app.onError((err, c) => {
  const status = /** @type {any} */ (err).statusCode || 500;
  return c.json({ message: err.message }, status);
});

export default app;
