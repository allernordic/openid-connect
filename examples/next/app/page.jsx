import { headers } from 'next/headers';

import { oidc } from '../lib/auth.js';

export default async function Home() {
  const context = await oidc.getContext(await headers());
  if (!context.isAuthenticated()) {
    return <a href="/login">Log in</a>;
  }
  return (
    <p>
      Hello {context.user.name ?? context.user.sub}, <a href="/profile">profile</a>, <a href="/logout">log out</a>
    </p>
  );
}
