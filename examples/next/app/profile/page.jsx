import { headers } from 'next/headers';

import { oidc } from '../../lib/auth.js';

export default async function Profile() {
  const { user } = await oidc.getContext(await headers());
  return <pre>{JSON.stringify(user, null, 2)}</pre>;
}
