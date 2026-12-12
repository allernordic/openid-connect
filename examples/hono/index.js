import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/hono';
import { serve } from '@hono/node-server';
import { Hono } from 'hono';

const port = Number(process.env.PORT || 3000);

/** @type {Hono<import('@aller/openid-connect/hono').OidcEnv>} */
const app = new Hono();

app.use(
  auth({
    issuerBaseURL: process.env.ISSUER_BASE_URL,
    baseURL: process.env.BASE_URL || `http://localhost:${port}`,
    clientID: process.env.CLIENT_ID,
    clientSecret: process.env.CLIENT_SECRET,
    secret: process.env.SECRET,
    authRequired: false,
  })
);

app.get('/', (c) => {
  const { oidc } = c.var;
  return c.html(
    oidc.isAuthenticated() ? `Hello ${oidc.user.name ?? oidc.user.sub}, <a href="/logout">log out</a>` : '<a href="/login">Log in</a>'
  );
});

app.get('/profile', requiresAuth(), (c) => c.json(c.var.oidc.user));

app.get('/admin', claimEquals('role', 'admin'), (c) => c.text('Admins only'));

app.onError((err, c) => {
  const status = /** @type {any} */ (err).statusCode || 500;
  return c.json({ message: err.message }, status);
});

serve({ fetch: app.fetch, port }, () => {
  process.stdout.write(`Hono example listening at http://localhost:${port}\n`);
});
