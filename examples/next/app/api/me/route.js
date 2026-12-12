import { requiresAuth } from '@aller/openid-connect/next';

import { oidc } from '../../../lib/auth.js';

export const GET = oidc.withAuth((_request, { oidc: context }) => Response.json({ user: context.user, accessToken: context.accessToken }), {
  guard: requiresAuth({ errorOnRequiredAuth: true }),
});
