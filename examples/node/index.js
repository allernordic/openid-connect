import { createServer } from 'node:http';
import { Readable } from 'node:stream';

import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/fetch';

const port = Number(process.env.PORT || 3000);

const oidc = auth({
  issuerBaseURL: process.env.ISSUER_BASE_URL,
  baseURL: process.env.BASE_URL || `http://localhost:${port}`,
  clientID: process.env.CLIENT_ID,
  clientSecret: process.env.CLIENT_SECRET,
  secret: process.env.SECRET,
  authRequired: false,
});

/** @type {Record<string, import('@aller/openid-connect/fetch').Guard>} */
const guards = {
  '/profile': requiresAuth(),
  '/admin': claimEquals('role', 'admin'),
};

/**
 * The app, after /login, /logout and /callback and the guards
 * @param {Request} request
 * @param {{oidc: import('@aller/openid-connect/fetch').FetchContext}} context
 */
function app(request, { oidc: context }) {
  switch (new URL(request.url).pathname) {
    case '/':
      return html(
        context.isAuthenticated()
          ? `Hello ${context.user.name ?? context.user.sub}, <a href="/logout">log out</a>`
          : '<a href="/login">Log in</a>'
      );
    case '/profile':
      return Response.json(context.user);
    case '/admin':
      return new Response('Admins only');
    default:
      return new Response('Not found', { status: 404 });
  }
}

const handle = oidc.handler(app, { guard: (request) => guards[new URL(request.url).pathname] });

createServer(async (req, res) => {
  try {
    await send(await handle(toRequest(req)), res);
  } catch (/** @type {any} */ err) {
    res.writeHead(500, { 'content-type': 'text/plain' }).end(err.message);
  }
}).listen(port, () => {
  process.stdout.write(`Node.js example listening at http://localhost:${port}\n`);
});

/**
 * @param {string} body
 */
function html(body) {
  return new Response(body, { headers: { 'content-type': 'text/html; charset=utf-8' } });
}

/**
 * Convert an incoming Node.js request to a Fetch API request
 * @param {import('node:http').IncomingMessage} req
 */
function toRequest(req) {
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    for (const item of [value].flat()) {
      if (item !== undefined) headers.append(name, item);
    }
  }
  const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
  return new Request(new URL(req.url, `http://${req.headers.host}`), {
    method: req.method,
    headers,
    body: hasBody ? /** @type {ReadableStream} */ (Readable.toWeb(req)) : undefined,
    // @ts-ignore a streamed body requires half duplex in Node.js
    duplex: 'half',
  });
}

/**
 * Write a Fetch API response to a Node.js response
 * @param {Response} response
 * @param {import('node:http').ServerResponse} res
 */
async function send(response, res) {
  res.statusCode = response.status;
  for (const [name, value] of response.headers) {
    if (name !== 'set-cookie') res.setHeader(name, value);
  }
  const cookies = response.headers.getSetCookie();
  if (cookies.length) res.setHeader('set-cookie', cookies);
  if (response.body) {
    for await (const chunk of response.body) res.write(chunk);
  }
  res.end();
}
