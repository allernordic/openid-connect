import { auth, claimEquals, requiresAuth } from '@aller/openid-connect';
import express from 'express';

const port = Number(process.env.PORT || 3000);

const app = express();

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

app.get('/', (req, res) => {
  res.send(
    req.oidc.isAuthenticated()
      ? `Hello ${req.oidc.user.name ?? req.oidc.user.sub}, <a href="/logout">log out</a>`
      : '<a href="/login">Log in</a>'
  );
});

app.get('/profile', requiresAuth(), (req, res) => {
  res.json(req.oidc.user);
});

app.get('/admin', claimEquals('role', 'admin'), (_req, res) => {
  res.send('Admins only');
});

// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  res.status(err.statusCode || 500).json({ message: err.message });
});

app.listen(port, () => {
  process.stdout.write(`Express example listening at http://localhost:${port}\n`);
});
