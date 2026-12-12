import { claimEquals, requiresAuth } from '@aller/openid-connect/next';

import { oidc } from './lib/auth.js';

const guards = {
  '/profile': requiresAuth(),
  '/admin': claimEquals('role', 'admin'),
};

/**
 * Answers /login, /logout and /callback, protects the pages in `guards` and renews the session cookie
 * @param {import('next/server').NextRequest} request
 */
export function proxy(request) {
  return oidc.proxy(request, { guard: guards[request.nextUrl.pathname] });
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
