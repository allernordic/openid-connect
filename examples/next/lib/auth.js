import { auth } from '@aller/openid-connect/next';

export const oidc = auth({
  issuerBaseURL: process.env.ISSUER_BASE_URL,
  baseURL: process.env.BASE_URL || `http://localhost:${process.env.PORT || 3000}`,
  clientID: process.env.CLIENT_ID,
  clientSecret: process.env.CLIENT_SECRET,
  secret: process.env.SECRET,
  authRequired: false,
});
