# @aller/openid-connect

Express, Hono and Next.js middleware, and a Fetch API handler, for apps using OpenID connect.

[![Build](https://github.com/allernordic/openid-connect/actions/workflows/build.yaml/badge.svg)](https://github.com/allernordic/openid-connect/actions/workflows/build.yaml)
[![Build Windows](https://github.com/allernordic/openid-connect/actions/workflows/build-windows.yaml/badge.svg)](https://github.com/allernordic/openid-connect/actions/workflows/build-windows.yaml)

Inspired and borrowed from [express-openid-connect](https://www.npmjs.com/package/express-openid-connect).

<!-- toc -->

- [Usage](#usage)
- [Hono](#hono)
  - [Workers KV session store](#workers-kv-session-store)
- [Next.js](#nextjs)
- [Fetch API handler](#fetch-api-handler)
- [Default routes](#default-routes)
- [API](#api)
  - [`auth(params)`](#authparams)
  - [`requiresAuth([requiresLoginCheck], [options])`](#requiresauthrequireslogincheck-options)
  - [`claimEquals(claim, value, [options])`](#claimequalsclaim-value-options)
  - [`claimIncludes(claim, ...values, [options])`](#claimincludesclaim-values-options)
  - [`claimIncludesAny(claim, ...values, [options])`](#claimincludesanyclaim-values-options)
  - [`claimCheck(fn, [options])`](#claimcheckfn-options)
  - [`requiresBearerAuth(params)`](#requiresbearerauthparams)
  - [`attemptSilentLogin()`](#attemptsilentlogin)
  - [`UnauthorizedError`](#unauthorizederror)
  - [`ServiceUnavailableError`](#serviceunavailableerror)
  - [`ForbiddenError`](#forbiddenerror)
  - [`OpenIDConnectError`](#openidconnecterror)
  - [`OpenIDConnectBadRequest`](#openidconnectbadrequest)
  - [`Store`](#store)
- [Handling a denied login](#handling-a-denied-login)
- [Protecting APIs with bearer tokens](#protecting-apis-with-bearer-tokens)
- [Authorization with claim checks](#authorization-with-claim-checks)
- [Rotating the secret](#rotating-the-secret)
- [Differences from `express-openid-connect`](#differences-from-express-openid-connect)

<!-- /toc -->

## Usage

```javascript
import express from 'express';

import { auth, requiresAuth } from '@aller/openid-connect';

const app = express();

app.use(
  auth({
    baseURL: 'autodetect',
    secret: 'a-random-secret-of-at-least-32-characters',
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
    authorizationParams: {
      scope: 'openid email offline_access profile',
      response_type: 'code',
    },
    discoveryCacheMaxAge: 24 * 3600 * 1000,
    attemptSilentLogin: false,
    authRequired: false,
  })
);

app.get('/protected', requiresAuth(), (req, res) => {
  res.send('plus content');
});
```

## Hono

`@aller/openid-connect/hono` brings the same session, routes and claim checks to [Hono](https://hono.dev) on Node.js and on Cloudflare Workers. The auth context is `c.var.oidc`: it has the session properties of `req.oidc`, e.g. `user` and `accessToken`, and the actions of `res.oidc`, e.g. `login()`, which resolve to the `Response` to answer with. Errors are thrown to `app.onError`; they carry `statusCode` as they do with Express.

```javascript
import { Hono } from 'hono';

import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/hono';

/** @type {Hono<import('@aller/openid-connect/hono').OidcEnv>} */
const app = new Hono();

app.use(
  auth({
    baseURL: 'https://app.example.com',
    secret: 'a-random-secret-of-at-least-32-characters',
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
    authRequired: false,
  })
);

app.get('/profile', requiresAuth(), (c) => c.json(c.var.oidc.user));
app.get('/admin', claimEquals('role', 'admin'), (c) => c.text('admins only'));
app.get('/admin-login', (c) => c.var.oidc.login({ returnTo: '/admin' }));

app.onError((err, c) => c.json({ message: err.message }, /** @type {any} */ (err).statusCode || 500));
```

- Mount `auth()` with `app.use()` at the root of the app, the routes are matched against the full request path.
- Hooks such as `afterCallback` and `getLoginState` receive the Fetch API `Request`, with the auth context as `req.oidc`, in place of the Express request, and in place of the Express response an object whose `cookie()` and `clearCookie()` set cookies on the response.
- `baseURL: 'autodetect'` uses the URL of the request, `X-Forwarded-*` headers are not considered. Behind a proxy, set `baseURL`.
- `requiresBearerAuth` is Express only for now.
- On Cloudflare Workers enable the `nodejs_compat` compatibility flag, the library uses `node:crypto`, `node:assert`, `node:util` and `Buffer`. Create `auth()` once per isolate, e.g. from the bindings of the first request, since the issuer discovery is cached by the configuration. Sessions are kept in the encrypted cookie by default; to keep them, and Back-Channel Logouts, in Workers KV use `KVStore`.

### Workers KV session store

`KVStore` from `@aller/openid-connect/kv` keeps sessions and Back-Channel Logouts in a [Workers KV](https://developers.cloudflare.com/kv/) namespace. Pass the namespace binding, and optionally a key prefix to share it with other data. Entries expire with the session or logout they hold, though no sooner than 60 seconds from now, as KV requires.

```javascript
import { Hono } from 'hono';

import { auth } from '@aller/openid-connect/hono';
import { KVStore } from '@aller/openid-connect/kv';

/** @type {Hono<import('@aller/openid-connect/hono').OidcEnv & {Bindings: {SESSIONS: import('@aller/openid-connect/kv').KVNamespaceLike}}>} */
const app = new Hono();

/** @type {ReturnType<typeof auth> | undefined} */
let oidc;

app.use((c, next) => {
  oidc ??= auth({
    baseURL: 'https://app.example.com',
    secret: 'a-random-secret-of-at-least-32-characters',
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
    session: { store: new KVStore(c.env.SESSIONS, { prefix: 'session:' }) },
    backchannelLogout: { store: new KVStore(c.env.SESSIONS, { prefix: 'logout:' }) },
  });
  return oidc(c, next);
});
```

KV is eventually consistent: a change can take up to 60 seconds to reach other locations. A logout, local or Back-Channel, may therefore not end the session everywhere until then.

## Next.js

`@aller/openid-connect/next` supports the Next.js App Router, from Next.js 16 where `proxy.js` runs on Node.js. Create the auth once and use it in three places:

- `oidc.proxy(request, { guard })` in `proxy.js` answers the login, logout and callback routes, protects pages with a guard from `requiresAuth()` or a claim check, in place of `authRequired`, and renews the session cookie. Pages and Route Handlers of the same request see the renewed cookies.
- `oidc.withAuth(handler, { guard })` wraps a Route Handler: the auth context is `oidc` in its second argument, and changes to the session, e.g. a refreshed access token, are saved.
- `await oidc.getContext(await headers())` gives a Server Component the auth context. Server Components cannot set cookies, so changes to the session there are not saved.

```javascript
import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/next';

// lib/auth.js
const oidc = auth({
  baseURL: 'https://app.example.com',
  secret: 'a-random-secret-of-at-least-32-characters',
  clientID: 'insecure-client-id',
  issuerBaseURL: 'https://op.example.com',
  authRequired: false,
});

// proxy.js
const guards = { '/profile': requiresAuth(), '/admin': claimEquals('role', 'admin') };

export function proxy(request) {
  return oidc.proxy(request, { guard: guards[new URL(request.url).pathname] });
}

// app/api/me/route.js
export const GET = oidc.withAuth((request, { oidc: context }) => Response.json(context.user), {
  guard: requiresAuth({ errorOnRequiredAuth: true }),
});
```

- Errors, e.g. a failed callback or a refused guard, are answered with their `statusCode` and `{ error, message }` as JSON. Pass `onError(err, request)` to `proxy()` or `withAuth()` to answer them yourself; errors without a `statusCode` are thrown.
- Hooks receive the Fetch API `Request`, as with Hono.
- A `proxy.js` that runs for every page is required: it renews the session and ends sessions logged out by Back-Channel Logout.

## Fetch API handler

`@aller/openid-connect/fetch` needs no framework: `oidc.handler(app, options)` returns a function that answers a Fetch API `Request` with a `Response`, for `Bun.serve()`, `Deno.serve()`, or Node.js `http` with a conversion as in [`examples/node`](./examples/node). It answers the login, logout and callback routes, enforces `options.guard`, else `authRequired`, and passes other requests to `app` with the auth context as `oidc`. Changes to the session are saved. `guard` is a guard from `requiresAuth()` or a claim check, or a function choosing one for the request.

```javascript
import { auth, claimEquals, requiresAuth } from '@aller/openid-connect/fetch';

const oidc = auth({
  baseURL: 'https://app.example.com',
  secret: 'a-random-secret-of-at-least-32-characters',
  clientID: 'insecure-client-id',
  issuerBaseURL: 'https://op.example.com',
  authRequired: false,
});

const guards = { '/profile': requiresAuth(), '/admin': claimEquals('role', 'admin') };

export const handle = oidc.handler((request, { oidc: context }) => Response.json(context.user ?? null), {
  guard: (request) => guards[new URL(request.url).pathname],
});
```

Errors are answered as with Next.js: by `onError(err, request)` if given, else as JSON with their `statusCode`; errors without one reject.

`await oidc.getContext(request)` reads the session of a request without owning it, e.g. in a Worker in front of the app that logs users in. Configure it with the `secret` and `session` options of that app. It sets no cookie, so it neither renews the session nor saves changes to it, but it accepts a session cookie split over several cookies, rejects an expired session, decrypts with any of the rotated secrets and ends a session logged out by Back-Channel Logout. The request is left as it is, so it can still be passed to `handler()`.

```javascript
import { auth } from '@aller/openid-connect/fetch';

const reader = auth({
  baseURL: 'autodetect',
  secret: ['a-random-secret-of-at-least-32-characters', 'the-previous-secret-of-at-least-32-characters'],
  clientID: 'insecure-client-id',
  issuerBaseURL: 'https://op.example.com',
});

export async function fetch(request) {
  const context = await reader.getContext(request);
  return new Response(context.isAuthenticated() ? `Hello ${context.user.sub}` : 'Hello stranger');
}
```

Runnable apps for each framework are in [`examples`](./examples), npm workspaces of this package: run `npm install` at the root, copy `examples/.env.example` to `examples/.env`, and `npm start -w examples/hono`, `npm start -w examples/express` or `npm start -w examples/node`. The Next.js app is built first: `npm run build -w examples/next && npm start -w examples/next`. The Cloudflare Workers app runs locally with `npm run dev -w examples/cloudflare`.

## Default routes

`auth()` mounts these routes, relative to wherever the router is applied. Override the paths with `routes`, or set `login`, `logout` or `callback` to `false` to skip mounting that route.

| `routes` option      | Default               | Method    | Behaviour                                                                                                  |
| -------------------- | --------------------- | --------- | ---------------------------------------------------------------------------------------------------------- |
| `login`              | `/login`              | GET       | Redirects to the issuer, returns to `/` after login                                                        |
| `logout`             | `/logout`             | GET       | Clears the session, also at the issuer with `idpLogout`, and redirects                                     |
| `callback`           | `/callback`           | GET, POST | Completes the login. POST serves `response_mode: 'form_post'`                                              |
| `backchannelLogout`  | `/backchannel-logout` | POST      | Receives issuer logout tokens. Only mounted when `backchannelLogout` is configured                         |
| `postLogoutRedirect` | `''`                  |           | Not a route. The `post_logout_redirect_uri` sent on logout unless a `returnTo` on the app origin is passed |

```javascript
import express from 'express';

import { auth } from '@aller/openid-connect';

const app = express();

app.use(
  auth({
    baseURL: 'https://app.example.com',
    secret: 'a-random-secret-of-at-least-32-characters',
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
    routes: {
      login: '/auth/login',
      logout: '/auth/logout',
      callback: '/auth/callback',
      postLogoutRedirect: '/bye',
    },
  })
);
```

## API

All named exports of `@aller/openid-connect`.

### `auth(params)`

Returns an `express.Router` that loads the session, attaches `req.oidc` and `res.oidc`, mounts the [default routes](#default-routes) and, unless `authRequired` is `false`, protects every route mounted after it.

All options are validated with a schema when `auth()` is called; an invalid or missing option throws a `TypeError` at startup. Defaults are the effective values from that schema. The list mirrors the shape of `params`.

- `secret` **required**: string, `Buffer`, or array of either, at least 8 characters or bytes. Use at least 32, e.g. from `openssl rand -hex 32`: a shorter first entry logs a debug warning, and 32 will be required in the next major version. Derives the session cookie encryption key and signs transient cookies. With an array the first entry signs and encrypts, all entries verify and decrypt, see [rotating the secret](#rotating-the-secret)
- `baseURL` **required**: public root URL of the app, e.g. `https://app.example.com/some/path`. When mounted under a path, mount `auth()` under the same path. `'autodetect'` builds it per request from `req.protocol` and `req.host`, so enable `trust proxy` behind a proxy
- `clientID` **required**: the OIDC client id
- `issuerBaseURL` **required**: issuer URL without trailing slash. Discovery is fetched from `<issuerBaseURL>/.well-known/openid-configuration`
- `clientSecret`: required for the `client_secret_*` auth methods and for `HS*` id token algorithms
- `clientAuthMethod`: `private_key_jwt` when `clientAssertionSigningKey` is set, else `client_secret_basic` when `clientSecret` is set, else `none`. Also accepts `client_secret_post` and `client_secret_jwt`. `none` is not allowed with pushed authorization requests
- `clientAssertionSigningKey`: private key for `private_key_jwt`: PEM string or `Buffer`, JWK object, `KeyObject`, or `CryptoKey`. The `kid` of a JWK is sent in the assertion header
- `clientAssertionSigningAlg`: algorithm for the client assertion JWT, sent as `token_endpoint_auth_signing_alg`. Defaults to `RS256` when `clientAssertionSigningKey` is a PEM string or `Buffer`, otherwise to the `alg` of a JWK or what suits the key, and to `HS256` for `client_secret_jwt`
- `idTokenSigningAlg`: expected id token algorithm, default `RS256`. `none` is rejected
- `verifyIdTokenSignature`: verify the signature of id tokens from the token endpoint, at login and refresh, and of signed userinfo responses, with the keys at the issuer's `jwks_uri`, default `false`. OpenID Connect allows skipping it since the tokens come straight from the issuer over TLS, so this is extra protection. Issuer, audience, expiry and nonce are always validated. When the signature is wrong or the keys cannot be fetched the login or refresh fails. Not supported with `HS*` id token algorithms
- `clockTolerance`: clock skew tolerance in seconds for token verification, default `60`
- `pushedAuthorizationRequests`: send a pushed authorization request to the issuer before redirecting the user, default `false`. Requires client authentication, i.e. a `clientSecret` or `clientAssertionSigningKey`
- `authRequired`: apply `requiresAuth()` to every route after `auth()`, default `true`. Set to `false` and protect routes individually
- `errorOnRequiredAuth`: answer an anonymous request with a 401 `UnauthorizedError` instead of redirecting to login, default `false`. Can be overridden per `requiresAuth` middleware
- `attemptSilentLogin`: try a `prompt=none` login on the first unauthenticated HTML request, default `false`
- `authorizationParams`: parameters for the authorization request, default `{ response_type: 'code', scope: 'openid profile email' }`. Extra keys such as `audience` or `acr_values` pass through
  - `response_type`: `code` or `code id_token`
  - `scope`: must contain `openid`
  - `response_mode`: `query` or `form_post`, forced to `form_post` for `code id_token`
- `tokenEndpointParams`: extra body parameters for the token endpoint on code exchange and refresh
- `logoutParams`: extra query parameters for the issuer end-session endpoint
- `idpLogout`: also log the user out at the issuer on `/logout`, default `false`
- `identityClaimFilter`: claims stripped from the id token before it is exposed as `req.oidc.user`, default `['aud', 'iss', 'iat', 'exp', 'nbf', 'nonce', 'azp', 'auth_time', 's_hash', 'at_hash', 'c_hash']`
- `legacySameSiteCookie`: set a fallback transaction cookie without `SameSite` when `response_mode` is `form_post`, for browsers that reject `SameSite=None`, default `true`
- `routes`: paths relative to where the router is mounted, see [Default routes](#default-routes)
  - `login`: default `/login`, `false` skips mounting it
  - `logout`: default `/logout`, `false` skips mounting it
  - `callback`: default `/callback`, `false` skips mounting it
  - `backchannelLogout`: default `/backchannel-logout`, only mounted when `backchannelLogout` is configured
  - `postLogoutRedirect`: the `post_logout_redirect_uri` sent on logout unless a `returnTo` on the origin of `baseURL` is passed, default `''`. A `returnTo` on another origin, or to the `logout` or `callback` route, is ignored, and a `postLogoutRedirect` to one of those routes falls back to `baseURL`, since returning to logout would log out over and over again. With `'autodetect'` the origin is that of the request
- `getLoginState`: `(req, options) => object` hook returning the state object encoded into the `state` parameter. The default returns `{ returnTo }`. After login the user is redirected to `returnTo` if it is on the origin of `baseURL`, or of the request with `'autodetect'`, and is not the `login`, `logout` or `callback` route, else to `baseURL`. So a `returnTo` taken from the request cannot send the user to another site, or back to login while the issuer session logs them straight in again. May be async
- `afterCallback`: `(req, res, session, decodedState) => session` hook run after the id token is validated and before the redirect. Return the session object to store, so token storage, userinfo calls or extra claim validation can happen here. Throw to reject the login: the error is passed to `next()` and the user ends up without a session. A rejected silent login is ignored instead, and an existing session is kept. May be async
- `session`: the session is stored in an encrypted cookie unless `store` is set
  - `name`: cookie name, also the property on `req` that exposes the session data, default `appSession`. Letters, digits, `_`, `.` and `-` only
  - `rolling`: extend the session on every request, default `true`. `false` gives an absolute session that ends a fixed time after login
  - `rollingDuration`: idle time in seconds before the user is logged out, default `86400` (1 day). Must be `false` when `rolling` is `false`
  - `absoluteDuration`: seconds after login when the user is logged out regardless of activity, default `604800` (7 days). `false` disables it, but only when `rolling` is `true`
  - `store`: custom session store with `get`, `set` and `destroy`. Callback based express-session stores and promise based stores both work. The cookie then only holds the session id. An error from the store is passed to `next()`. The entry is read again when the response ends: a session that another request ended stays ended, and a request that did not change the session keeps what other requests stored. If two requests change the session at the same time the last one wins
  - `genid`: `(req) => string` generating the session id for a custom store, default 16 random bytes as hex. Use a cryptographically strong value or enable `signSessionStoreCookie`. A login always gets a new id unless the same user is already logged in
  - `signSessionStoreCookie`: HMAC sign the session id cookie used with a custom store, default `false`
  - `requireSignedSessionStoreCookie`: reject unsigned session id cookies, defaults to `signSessionStoreCookie`. Set to `false` temporarily when turning on signing, so existing sessions can roll over
  - `cookie`: attributes passed to `res.cookie()`
    - `domain`: cookie domain
    - `path`: cookie path, relative
    - `transient`: omit the cookie expiry so the browser drops it when closed, default `false`
    - `httpOnly`: hide the cookie from client side scripts, default `true`
    - `sameSite`: `lax`, `strict` or `none`, default `Lax`. With `none` you need your own CSRF protection
    - `secure`: default `true` for an `https` or `'autodetect'` `baseURL`. Must be `false` for an `http` `baseURL`, since secure cookies are not sent over plain http. Setting it to `false` over https or with `'autodetect'` logs a warning. Autodetect does not derive it from the request, so a misconfigured `trust proxy` cannot strip `Secure`; serving autodetect over plain http (other than `localhost`, which browsers treat as secure) requires `secure: false`
- `transactionCookie`: the short lived cookie that carries `state`, `nonce` and the PKCE verifier between the login redirect and the callback. It is signed with `secret`. A callback without it is rejected with a 400 error, or redirected to `baseURL` when the user is already logged in, so a login has to start in this app and in the same browser. There is one transaction per browser: when a login is started in two tabs only the last one can be completed, the other gets a 400 error
  - `name`: cookie name, default `auth_verification`
  - `sameSite`: `Lax`, `Strict` or `None`, defaults to `session.cookie.sameSite`. `response_mode: 'form_post'` forces `None` on this cookie
- `backchannelLogout`: default `false`. `true` enables the `POST /backchannel-logout` route with the default hooks, an object configures them. Enabling it requires a `backchannelLogout.store`, or a `session.store` to reuse, or custom `isLoggedOut` and `onLogoutToken` hooks
  - `store`: store for logout entries with `get`, `set` and `destroy`. Falls back to `session.store`
  - `onLogoutToken`: `(decodedToken, config) => void`. Default stores an entry per `sid` and per `sub` from the logout token, with the time of the logout as `loggedOutAt`
  - `isLoggedOut`: `(req, config) => boolean`, checked on every authenticated request. Default looks up the session's `sid` and `sub` in the store, and ends sessions from before the logout. `false` disables the check
  - `onLogin`: `(req, config) => void`. Default keeps an earlier logout from ending the new login, sessions from before the logout stay logged out. With a custom `isLoggedOut` it removes the logout entries for the `sid` and `sub`. `false` disables it
  - `isInsecure`: skip logout token signature verification. Tests only
- `discoveryCacheMaxAge`: milliseconds to cache the issuer discovery document, default `600000` (10 min). If the issuer is unavailable when it expires the previous document is used until discovery succeeds
- `httpTimeout`: timeout in milliseconds for requests to the issuer, default `5000`, at least `500`
- `httpUserAgent`: `User-Agent` header for requests to the issuer
- `allowInsecureRequests`: allow an `http` issuer, for local development, default `false`
- `customFetch`: custom `fetch` implementation for requests to the issuer, e.g. for a proxy or for testing, default `globalThis.fetch`

### `requiresAuth([requiresLoginCheck], [options])`

Returns a middleware that triggers a login redirect for anonymous HTML requests, or calls `next()` with a 401 `UnauthorizedError` when the request does not accept HTML or `errorOnRequiredAuth` is set. Mounted automatically by `auth()` when `authRequired` is `true`. The optional `requiresLoginCheck`, `(req) => boolean`, returns `true` when the request must log in; the default is `!req.oidc.isAuthenticated()`, satisfied by a bearer authenticated request as well.

- `errorOnRequiredAuth`: answer anonymous requests with 401 instead of a login redirect, defaults to the `auth()` option

### `claimEquals(claim, value, [options])`

Returns a middleware that requires authentication as `requiresAuth` does, then requires the id token claim to strictly equal `value`, a string, number, boolean or `null`. A failing check calls `next()` with a 403 `ForbiddenError`, see [Authorization with claim checks](#authorization-with-claim-checks).

- `errorOnRequiredAuth`: answer anonymous requests with 401 instead of a login redirect, defaults to the `auth()` option
- `ignoreCase`: compare string claim values case insensitively, default `false`
- `trim`: trim string values and split space separated claims on whitespace, default `false`

### `claimIncludes(claim, ...values, [options])`

As `claimEquals`, but every listed value must be present in the claim, which may be an array or a space separated string. Throws a `TypeError` without values. Takes the same options as `claimEquals`.

### `claimIncludesAny(claim, ...values, [options])`

As `claimIncludes`, but at least one listed value must be present. Takes the same options as `claimEquals`.

### `claimCheck(fn, [options])`

As `claimEquals`, but with a custom predicate `(req, claims) => unknown`, only called for authenticated requests. Return a truthy value to allow the request, a falsy value to reject it with a generic `ForbiddenError`, or an `Error` to reject it with that error. The predicate must be synchronous, a returned promise rejects the request with a `TypeError`. Takes the `errorOnRequiredAuth` option only.

### `requiresBearerAuth(params)`

Returns a middleware that verifies an OAuth2 bearer access token against the issuer JWKS and exposes it as `req.bearerAuth`, see [Protecting APIs with bearer tokens](#protecting-apis-with-bearer-tokens).

- `issuerBaseURL` **required**: issuer that signs the access tokens; JWKS is resolved through discovery
- `audience` **required**: expected `aud` claim, a string or an array where any match is accepted
- `clockTolerance`: clock skew tolerance in seconds, default `60`
- `httpTimeout`: timeout in milliseconds for the issuer discovery request, default `5000`, at least `500`
- `fallthrough`: let requests without a bearer token continue unauthenticated, default `false`. Invalid tokens are still rejected
- `typ`: required `typ` header, e.g. `'at+jwt'` for [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) access tokens, so that an id token for the same audience is rejected. Not checked by default, since not every issuer sets it
- `algorithms`: accepted signing algorithms, e.g. `['RS256']`. By default any algorithm that a key of the issuer JWKS can verify

Tokens without an `exp` claim are rejected. The discovery document must be for `issuerBaseURL`, ignoring a trailing slash, else the request fails with a 503 `ServiceUnavailableError`.

### `attemptSilentLogin()`

Returns a middleware that runs `res.oidc.silentLogin()` for unauthenticated requests, i.e. the same behaviour the `attemptSilentLogin` option of `auth()` mounts at the end of the router, for use on individual routes when the global option is off. Takes no options.

### `UnauthorizedError`

Error with `statusCode: 401` passed to `next()` when authentication is required and missing. `headers` holds response headers the error handler should apply, e.g. the `WWW-Authenticate` challenge set by `requiresBearerAuth`.

### `ServiceUnavailableError`

Error with `statusCode: 503` passed to `next()` by `requiresBearerAuth` when a token cannot be verified because discovery or the keys of the issuer are unavailable. `cause` is the underlying error.

### `ForbiddenError`

Error with `statusCode: 403` passed to `next()` when an authenticated request fails a claim check. `reason` describes what failed, `{ claim, expected, actual }` for the built in checks. Construct it yourself in a `claimCheck` predicate to reject with a custom reason.

### `OpenIDConnectError`

Error with `statusCode: 400` passed to `next()` when the issuer calls back with an OAuth error. `error`, `error_description` and `error_uri` are the values sent by the issuer and `state` is the verified login state, see [Handling a denied login](#handling-a-denied-login).

### `OpenIDConnectBadRequest`

Error with `statusCode: 400` raised when a request cannot be completed: passed to `next()` by a callback without the transaction cookie, without a code, or with a `state` that does not match. Also thrown by `req.oidc.fetchUserInfo()` without an access token and by `req.oidc.accessToken.refresh()` without a refresh token, or when the issuer returns an id token for another user.

### `Store`

Base class for express-session compatible, callback based, session stores. Store factories that expect the express-session module can be instantiated with `auth`, which exposes this class as `auth.Store`, e.g. `memorystore(auth)`. Stores extending `Store` are promisified internally; other stores are assumed to be promise based.

## Handling a denied login

When the user cancels or is denied at the issuer, the callback calls `next()` with an error: `statusCode: 400`, `error: 'access_denied'` and, when the issuer sent them, `error_description` and `error_uri`. An existing session is left as it was. `err.state` holds the object returned by `getLoginState` and has been verified against the transaction cookie, so an error handler can use it to send the user back to where they came from. The `auth_cancelled` query parameter tells the page to show a message.

```javascript
import express from 'express';

import { auth } from '@aller/openid-connect';

const baseURL = 'https://app.example.com/';
const app = express();

app.use(
  auth({
    baseURL,
    secret: 'a-random-secret-of-at-least-32-characters',
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
    authRequired: false,
    getLoginState(req, options) {
      const returnTo = localPath(req.query.return_to);
      return { returnTo: returnTo ?? options.returnTo, return_to: returnTo };
    },
  })
);

app.get(['/', '/articles/:id'], (req, res) => {
  if (req.oidc.isAuthenticated()) return res.send('Welcome');

  const message = req.query.auth_cancelled ? '<p>Login was cancelled.</p>' : '';
  res.send(`${message}<a href="/login?return_to=${encodeURIComponent(req.originalUrl)}">Log in</a>`);
});

app.use((err, req, res, next) => {
  if (err.error !== 'access_denied' || !err.state) return next(err);

  const returnUrl = new URL(err.state.return_to ?? '/', baseURL);
  returnUrl.searchParams.set('auth_cancelled', 'true');
  res.redirect(returnUrl.href);
});

function localPath(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || !URL.canParse(value, baseURL)) return undefined;
  return new URL(value, baseURL).origin === new URL(baseURL).origin ? value : undefined;
}
```

- `return_to` comes from a link that anyone can craft. `localPath` only lets through paths on the same origin, which prevents open redirects such as `//evil.example.com`.
- `returnTo` is where a successful login ends up, `return_to` where a denied one does. A login triggered by a protected page has no `return_to` and falls back to `/`, since returning to the protected page would start the login over again.
- Anyone can add `auth_cancelled` to a link, so use it only to pick a fixed message. Show it to anonymous users only: the parameter stays in the URL if the user logs in from that page afterwards.

## Protecting APIs with bearer tokens

`requiresBearerAuth` guards JSON API routes with an OAuth2 bearer access token (JWT), independent of the cookie session `auth()` maintains — for cross-origin AJAX callers or other services. Tokens are verified against the issuer's JWKS (resolved via OIDC discovery on first use and cached) and must match the configured audience. The verified token is exposed as `req.bearerAuth = { payload, protectedHeader, token }`; failures call `next()` with an `UnauthorizedError` (`statusCode: 401`) whose `headers` carry an RFC 6750 `WWW-Authenticate` challenge, so pair it with a JSON error handler that applies `err.headers`. If the issuer is unavailable the token cannot be verified, and the request fails with a `ServiceUnavailableError` (`statusCode: 503`) instead, since the token may be valid. With `fallthrough: true` a request without a bearer token continues to the next handler unauthenticated (`req.bearerAuth` unset) instead of failing, so other auth methods can be chained after this one — a presented-but-invalid token is still rejected.

The `requiresAuth` family (`requiresAuth`, `claimEquals`, `claimIncludes`, `claimCheck`) recognizes a bearer-authenticated request, so claim checks can be chained after `requiresBearerAuth` — they then operate on the verified token claims, which take precedence over a session identity when both are present.

```javascript
import express from 'express';

import { claimEquals, requiresBearerAuth } from '@aller/openid-connect';

const api = express();

api.get('/api/things', requiresBearerAuth({ issuerBaseURL: 'https://op.example.com', audience: 'api://my-api' }), (req, res) => {
  res.json({ sub: req.bearerAuth.payload.sub });
});

api.get(
  '/api/admin/things',
  requiresBearerAuth({ issuerBaseURL: 'https://op.example.com', audience: 'api://my-api' }),
  claimEquals('role', 'admin'),
  (req, res) => {
    res.json({ role: req.bearerAuth.payload.role });
  }
);

api.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  res
    .set(err.headers)
    .status(err.statusCode || 500)
    .json({ message: err.message });
});
```

## Authorization with claim checks

`claimEquals`, `claimIncludes` and `claimCheck` separate authentication from authorization. An anonymous request is handled as by `requiresAuth` — a login redirect, or a 401 `UnauthorizedError` with `errorOnRequiredAuth`. An authenticated request that fails the claim check calls `next()` with a `ForbiddenError` (`statusCode: 403`) — never a login redirect, since the identity provider would just send the user straight back with the same claims. `err.reason` carries what failed as `{ claim, expected, actual }`, where `actual` is `undefined` when the claim is missing altogether, so a "no role assigned" page can be told apart from a "wrong role" one.

`claimIncludes(claim, ...values)` has AND semantics: every listed value must be present in the claim, which may be an array or a space separated string. `claimIncludesAny(claim, ...values)` is the OR variant: at least one listed value must be present. Anything more involved goes in a `claimCheck` predicate.

Claim values are matched exactly, including case, since scopes and roles are opaque strings to the identity provider. For claims where case does not matter, e.g. email addresses, pass `{ ignoreCase: true }` to `claimEquals`, `claimIncludes` or `claimIncludesAny` — string values are then compared case insensitively. `{ trim: true }` strips surrounding whitespace from string values and splits a space separated claim on runs of whitespace. Both flags leave numbers, booleans and null strict, and `err.reason` still reports the original values.

A `claimCheck` predicate is only called for authenticated requests. It returns a truthy value to allow the request, a falsy value to reject it with a generic `ForbiddenError`, or an `Error` — e.g. a `ForbiddenError` with a custom `reason` — to reject it with that error.

`errorOnRequiredAuth` can also be set per middleware, so a single route can answer 401 instead of redirecting without flipping the global option for `requiresAuth`.

```javascript
import express from 'express';

import { auth, requiresAuth, claimIncludes, claimIncludesAny, claimCheck, ForbiddenError } from '@aller/openid-connect';

const app = express();

app.use(
  auth({
    baseURL: 'autodetect',
    secret: 'a-random-secret-of-at-least-32-characters',
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
    authRequired: false,
  })
);

app.use(requiresAuth()); // anonymous → login redirect

app.get('/admin', claimIncludes('roles', 'Admin'), (req, res) => {
  res.send('admin content'); // signed in without the role → 403
});

app.get('/audit', claimIncludes('roles', 'Admin', 'Auditor'), (req, res) => {
  res.send('audit content'); // AND: both roles are required
});

app.get('/billing', claimIncludesAny('roles', 'Admin', 'Finance'), (req, res) => {
  res.send('billing content'); // OR: either role is enough
});

app.get(
  '/support',
  claimCheck((req, claims) => {
    if (Array.isArray(claims.roles) && claims.roles.includes('Support')) return true;
    return new ForbiddenError('Support role required', { claim: 'roles', expected: ['Support'], actual: claims.roles });
  }),
  (req, res) => {
    res.send('support content');
  }
);

app.get('/staff', claimIncludes('email', 'jane@example.org', { ignoreCase: true, trim: true }), (req, res) => {
  res.send('staff content'); // " Jane@Example.org " is fine too
});

app.get('/api/me', requiresAuth({ errorOnRequiredAuth: true }), (req, res) => {
  res.json(req.oidc.user); // anonymous → 401 instead of a redirect
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err.statusCode === 403) return res.status(403).send(`Forbidden: ${err.message} ${JSON.stringify(err.reason)}`);
  res.status(err.statusCode || 500).send(err.message);
});
```

## Rotating the secret

`secret` accepts an array, so a new secret can be introduced without logging everyone out. The first entry encrypts session cookies and signs transient and session id cookies; every entry is tried when decrypting and verifying.

1. Deploy with the new secret first and the old one after it. This is also how to move from a secret shorter than 32 characters or bytes to a longer one.
2. Keep the old secret until every cookie it protects has expired. Each request re-encrypts the session cookie with the new secret, so only idle sessions still depend on the old one. Wait `session.rollingDuration` (default 1 day) with rolling sessions, or `session.absoluteDuration` (default 7 days) when `session.rolling` is `false`.
3. Deploy with only the new secret.

```javascript
import express from 'express';

import { auth } from '@aller/openid-connect';

const app = express();

app.use(
  auth({
    baseURL: 'https://app.example.com',
    secret: ['a-new-random-secret-of-at-least-32-characters', 'supers3cret'],
    clientID: 'insecure-client-id',
    issuerBaseURL: 'https://op.example.com',
  })
);
```

Sessions whose cookie no secret in the list can decrypt are silently dropped, and the user has to log in again. With a custom `session.store` the secret only signs the session id cookie (`signSessionStoreCookie`); the stored session data is unaffected. `secret` is unrelated to `clientSecret` and `clientAssertionSigningKey`, which are rotated with the identity provider.

## Differences from `express-openid-connect`

Compared against `express-openid-connect` v3.4, which is built on the same `openid-client` v6 / `jose` v6 stack:

- ESM only, Node ≥ 22. Upstream is CommonJS and also supports Node 20.
- The default login flow is `response_type: 'code'`, and `id_token` alone is rejected. Upstream defaults to `id_token` with `response_mode: 'form_post'`.
- `baseURL: 'autodetect'` resolves from the request at runtime — no need to hard-code the public URL or set a `BASE_URL` env var.
- A failed claim check answers an authenticated user with a 403 `ForbiddenError` that says what failed. Upstream sends the user to log in again.
- `claimIncludesAny`, the `ignoreCase` and `trim` claim options, and `errorOnRequiredAuth` per middleware.
- A denied login is passed to the error handler as an `OpenIDConnectError` with the verified login state as `err.state`.
- A login rejected by `afterCallback` ends without a session. Upstream restores the previous session.
- `session.store` accepts any promise based store. Callback based stores must extend `auth.Store`, as express-session compatible stores instantiated with `auth` do, e.g. `memorystore(auth)`. Upstream inspects the store methods to tell the two apart, which fails for methods that only pass on the promise of another client.
- `requiresBearerAuth` protects JSON APIs with issuer/JWKS-verified bearer access tokens (the [express-oauth2-jwt-bearer](https://www.npmjs.com/package/express-oauth2-jwt-bearer) use case) without a second package — and the `requiresAuth` family recognizes bearer-authenticated requests, so cookie and bearer auth compose on the same routes.
- No Auth0-specific defaults, env vars, or helpers — generic OIDC only.

Upstream features that are not available here: mTLS client authentication, signed request objects (JAR), token exchange, and session expiry set by the issuer with the `session_expiry` claim.
