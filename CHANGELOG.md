# Change Log

## v3.1.1

### Fixes

- the Fetch API, Hono and Next.js adapters delete the session and transaction cookies with `Path=/` when `session.cookie.path` is not set. Without a `Path` the browser kept the session cookie when the logout route was below the root, e.g. `/user/logout`, so the user stayed logged in. A transaction cookie set on such a login route had no `Path` either

## v3.1.0

### Additions

- option `verifyIdTokenSignature` verifies the signature of id tokens from the token endpoint, at login and refresh, and of signed userinfo responses, with the issuer's published keys. Default `false`. An invalid signature fails with the code `OAUTH_INVALID_RESPONSE`

## v3.0.1

### Additions

- `auth().getContext(request)` in `@aller/openid-connect/fetch` reads the session of a request without saving it, e.g. in a Worker in front of the app that logs users in

## v3.0.0

### Breaking

- `secret` is validated without Joi's `binary` type: any `Uint8Array` is accepted, not only a `Buffer`, and errors name the entry and its limit, e.g. `"secret[0]" length must be at least 8 characters long` instead of `"secret" does not match any of the allowed types`. An empty array is rejected
- after login the user is redirected to `returnTo` only when it is on the origin of `baseURL`, or of the request with `baseURL: 'autodetect'`, else to `baseURL`. Logout ignores a `returnTo` on another origin and redirects to `routes.postLogoutRedirect`. A `returnTo` taken from the request, e.g. `res.oidc.login({ returnTo: req.query.returnTo })`, could send the user to any site
- after login the user is not redirected to a `returnTo` that is the `login`, `logout` or `callback` route, but to `baseURL`. Logout ignores a `returnTo` to the `logout` or `callback` route, and a `routes.postLogoutRedirect` to one of them falls back to `baseURL`. A `returnTo` of `/login` logged in over and over again while the user had a session at the issuer, and one of `/logout` logged out over and over again

### Security

- a `secret` shorter than 32 characters or bytes logs a debug warning, 32 will be required in the next major version. A secret can be guessed offline against any session cookie, the attacker's own included, and with it session cookies can be made for any user. Generate one with `openssl rand -hex 32`, and move to it as described in "Rotating the secret" in the README
- `requiresBearerAuth` rejects tokens without an `exp` claim, which were valid forever
- `requiresBearerAuth` fails with a `ServiceUnavailableError` (503) when the discovery document is for another issuer than `issuerBaseURL`, as required by RFC 8414

### Additions

- Hono support as `@aller/openid-connect/hono`: `auth()`, the `requiresAuth` family and `attemptSilentLogin()` as Hono middleware, with the auth context as `c.var.oidc`. Hooks receive the Fetch API `Request`
- Next.js App Router support as `@aller/openid-connect/next`: `proxy()` for `proxy.js`, `withAuth()` for Route Handlers and `getContext()` for Server Components, with guards from `requiresAuth()` and the claim checks
- Cloudflare Workers support for the Hono adapter, with the `nodejs_compat` compatibility flag
- a framework free Fetch API handler as `@aller/openid-connect/fetch`: `auth().handler(app, { guard, onError })` answers a `Request` with a `Response`, for `Bun.serve()`, `Deno.serve()` or Node.js `http`
- `KVStore` as `@aller/openid-connect/kv`, a session and Back-Channel Logout store on Cloudflare Workers KV
- `express` is an optional peer dependency, as are `hono` and `next`
- `requiresBearerAuth` options `typ`, e.g. `'at+jwt'` to accept only RFC 9068 access tokens and not id tokens for the same audience, and `algorithms` to restrict the signing algorithms

### Fixes

- the configuration validates when bundled for Cloudflare Workers. The browser build of Joi that Workers bundlers pick has no `binary` type, so every configuration failed with `Joi.binary is not a function`

## v2.2.0

### Security

- back-channel logout works with `session.absoluteDuration: false`. The logout entry expired at once, so the issuer got a successful response but the user stayed logged in
- sessions from before a back-channel logout stay logged out when the user logs in again. The login removed the logout entry, so an older session that had not been used since the logout was valid again. Logout entries now hold the time of the logout as `loggedOutAt`
- `claimCheck` rejects the request with a `TypeError` when the function returns a promise. The promise counted as a truthy value, so every logged in user was allowed
- `claimIncludes` without values throws a `TypeError` at startup. It allowed every logged in user that had the claim
- `req.oidc.accessToken.refresh()` throws an `OpenIDConnectBadRequest` if the issuer returns an id token for another user. The session was switched to that user
- the `state` parameter is unique for every login. It only held the result of `getLoginState`, so it could be guessed and a crafted callback link could abort a login in progress
- logout tokens with a `nonce` or without `iat` are rejected, as required by the back-channel logout specification
- debug logs no longer contain `secret`, `clientSecret`, `clientAssertionSigningKey`, the session stores, or the id token at logout

### Fixes

- `clientAssertionSigningKey` accepts a JWK or a `KeyObject`, as documented. Login failed with `"clientPrivateKey.key" must be a CryptoKey`. The `kid` of a JWK is sent in the client assertion
- a failing `session.store` is passed to `next()`. It was treated as a missing session and the session cookie was cleared, so a short outage logged out every active user
- if the issuer is unavailable when the discovery document expires the previous document is used, and discovery is attempted again after at most 30 seconds. With back-channel logout enabled every request from a logged in user failed
- `session.rolling` works with a custom `session.store`. The time of the last activity was never updated, so users were logged out after `session.rollingDuration`, one day by default, even if they were active
- with a custom `session.store` a slow request no longer overwrites changes made by other requests in the meantime, such as refreshed tokens, unless it changes the session as well. Nor does it bring back a session that has been logged out. The entry is read once more at the end of a request with a session
- a session cookie that shrinks to fewer chunks no longer logs the user out
- `res.oidc.logout()` passes errors to `next()`, as `res.oidc.login()` does. With Express 4 a failed discovery at `/logout` ended the process
- errors from reading the session and from `backchannelLogout.isLoggedOut` are passed to `next()` with Express 4
- `baseURL: 'autodetect'` keeps the port with Express 4
- a callback with a `state` that does not match is answered with a 400 `OpenIDConnectBadRequest` instead of an error without status code. The login that was started last can still be completed, e.g. when the user has started to log in in two tabs
- `customFetch` and `httpTimeout` apply to the key requests that verify logout tokens
- logout at the issuer without an id token sends `client_id`, which issuers may require to accept the `post_logout_redirect_uri`
- the access token returned by `refresh()` can be refreshed again with the response passed to `afterCallback`, it was `undefined`
- login and callback responses are sent with `Cache-Control: no-store`
- a successful back-channel logout is answered with 200 instead of 204, as required by the specification

## v2.1.0

### Security

Upgrading is recommended for all apps, and in particular for those with a custom `session.store`. Affects v0.0.4 through v2.0.0.

- harden PKCE handling in the login redirect
- harden session id handling with a custom `session.store`
- harden back-channel logout when logout entries share the `session.store`

### Additions

- export the `OpenIDConnectError` and `OpenIDConnectBadRequest` classes, so error handlers can use `instanceof`
- `ServiceUnavailableError` with `statusCode: 503`, see `requiresBearerAuth` under fixes
- `requiresBearerAuth` takes a `httpTimeout` option, the discovery timeout in milliseconds, default `5000`

### Fixes

- `pushedAuthorizationRequests` pushes the authorization request to the issuer and redirects with the returned `request_uri`. The option only checked that the issuer supports it, the parameters were still sent in the redirect
- `pushedAuthorizationRequests` without `clientSecret` or `clientAssertionSigningKey` throws at startup. It was only rejected for an explicit `clientAuthMethod: 'none'`
- `req.oidc.isAuthenticated()` is `false` for a session without an id token
- `httpUserAgent` is sent in requests to the issuer, it was ignored
- `httpTimeout` is honoured. Discovery read the milliseconds as seconds, so the default `5000` waited 83 minutes on a stalled issuer, and token, refresh, and userinfo requests ignored it and timed out after 30 seconds. All of them now time out after 5 seconds by default
- `clockTolerance` is honoured when verifying the id token at login and refresh. It was always 30 seconds; the default is now the documented 60 seconds
- `requiresBearerAuth` discovery times out after `httpTimeout`. It had no timeout, so one stalled request held up every bearer request. The next request after a timeout retries discovery
- `requiresBearerAuth` answers 503 instead of 401 `invalid_token` when discovery or the keys of the issuer are unavailable, so that clients do not discard a valid token. A token that fails verification is still answered with 401
- `max_age: 0` is verified when the user returns from the issuer, as other values are
- the access token expiry is right after a refresh without a new id token. From the next request on the expiry was calculated from the original login, so `isExpired()` was `true` for a fresh token, and an app that refreshes expired tokens did so on every request
- `discoveryCacheMaxAge` is tracked per `auth()` configuration. The age was shared, so with several configurations one could keep another's discovery document from expiring
- a silent login rejected by `afterCallback` keeps the session the user already had, if any. With a custom session store the rejected session replaced it, or the user was logged out, and a rejected login of an anonymous user left an unused session in the store
- fix redirect loop: a silent login that failed in the `backchannelLogout.onLogin` hook was attempted again on every page view. Silent login is now resumed only after a login has succeeded

## v2.0.0

### Breaking

- the callback requires the transaction cookie set by `/login` or `res.oidc.login()`. Logins that are not started by the app in the same browser, such as issuer initiated ones, are answered with a 400 error
- a failed callback no longer clears an existing session
- an OAuth error response without the matching `state` is answered with a generic 400 error, without the `error` properties

### Security

- fix login CSRF: the callback exchanged the authorization code even when the transaction cookie was missing, so a crafted `/callback?code=` link could log a user in to someone else's account at issuers that do not enforce PKCE. Without the transaction cookie the callback now answers 400 and never calls the token endpoint. If the user is already logged in, e.g. when navigating back to the callback, they are redirected to `baseURL`
- fix forced logout: a failed callback no longer clears an existing session, so a crafted callback link cannot log a user out. A login rejected by `afterCallback` still ends without a session
- `state` in an OAuth error response is verified against the transaction cookie before the error is trusted

### Additions

- errors from OAuth error responses, e.g. `access_denied`, expose the verified login state as `err.state`

## v1.0.1

- bump `openid-client` to `^6.9.0`

## v1.0.0

### Breaking

- `baseURL: 'autodetect'` defaults `session.cookie.secure` to `true`, as an `https` `baseURL` does, so the session cookie, the silent login cookie and the transaction cookie are marked `Secure`. Previously autodetect forced `secure: false` and rejected `true`. Apps serving autodetect over plain http, other than `localhost`, must set `session.cookie.secure: false`, which logs a warning

## v0.3.4 (2026-10-12)

- back-channel logout token verification honours `clockTolerance: 0` instead of falling back to 60 seconds
- `backchannelLogout: true` is normalized to an options object when validating config
- use [`mocha-scenarios`](https://www.npmjs.com/package/mocha-scenarios) in favor of `mocha-cakes-2`

## v0.3.3 (2026-10-03)

- change origin to Aller Media Nordic repository

## v0.3.2 (2026-09-16)

### Additions

- README API section documents every export with its options and defaults, plus the default routes and how to override them, and a table of contents generated with `npm run toc` (`@0dep/toc`)
- `prepack` script runs the type build so published packages include a fresh `types/index.d.ts` and its source map

## v0.3.1 (2026-09-02)

### Additions

- `claimIncludesAny(claim, ...values, options?)` — the OR counterpart of `claimIncludes`: at least one of the values must be present in the claim. Same 403 behaviour, `err.reason` and `ignoreCase`/`trim` options

## v0.3.0 (2026-09-02)

### Breaking

- `claimEquals`, `claimIncludes` and `claimCheck` now separate authentication from authorization: an anonymous request is still redirected to login (or answered 401 with `errorOnRequiredAuth`), but an authenticated request that fails the claim check calls `next()` with a `ForbiddenError` (403) instead of triggering login — the old behaviour looped between the app and the identity provider for signed-in users lacking the claim, e.g. Entra users without an app role. Apps that mapped these failures to 401 should handle 403 as well

### Additions

- `ForbiddenError` (`statusCode: 403`) is exported. Its `reason` holds `{ claim, expected, actual }` for the built-in claim checks, with `actual: undefined` when the claim is missing, so a missing claim can be told apart from a wrong value
- a `claimCheck` predicate may return an `Error` (e.g. a `ForbiddenError` with a custom `reason`) to reject the request with that error
- `errorOnRequiredAuth` can be overridden per middleware: `requiresAuth({ errorOnRequiredAuth: true })`, `requiresAuth(check, options)`, `claimEquals(claim, value, options)`, `claimIncludes(claim, ...values, options)` and `claimCheck(fn, options)`
- `{ ignoreCase: true }` makes `claimEquals` and `claimIncludes` compare string values case insensitively, `{ trim: true }` strips surrounding whitespace and splits space separated claims on runs of whitespace; other types stay strict and `err.reason` reports the original values
- `UnauthorizedError` is exported

## v0.2.0 (2026-07-31)

### Additions

- `requiresBearerAuth({ issuerBaseURL, audience, clockTolerance?, fallthrough? })` middleware protects JSON API routes with an issuer/JWKS-verified OAuth2 bearer access token (JWT), independent of the `auth()` cookie session. Verified claims land on `req.bearerAuth`; failures raise `UnauthorizedError` (401) carrying an RFC 6750 `WWW-Authenticate` challenge in `err.headers`. `fallthrough: true` lets requests without a bearer token continue unauthenticated so other auth methods can be chained
- `requiresAuth`, `claimEquals`, `claimIncludes` and `claimCheck` recognize bearer-authenticated requests, so claim checks can be chained after `requiresBearerAuth` — bearer token claims take precedence over session id_token claims when both are present

## v0.1.0 (2026-07-30)

### Breaking
- require node >= 22
- drop CJS build, package is now ESM only
- upgrade [cookie](https://www.npmjs.com/package/cookie) to v2

### Additions
- callback based express-session compatible session stores, e.g. [memorystore](https://www.npmjs.com/package/memorystore), now work via `auth.Store`

### Fixes
- close test coverage gaps and remove dead code

## v0.0.4 (2026-03-17)

### Breaking
- default `clientAuthMethod` to `client_secret_basic` if client secret is configured

### Additions
- configured `baseURL` accepts the string `autodetect` that will build `baseURL` from `req.protocol` and `req.host`. Simplifies caching of OpenID Clients since they are cached with configuration object ref as key

## v0.0.3 (2026-03-16)

Refactor cookie handling that unfortunately breaks v0.0.1-2 created cookies. Latest [jose](https://www.npmjs.com/package/jose) uses nodejs builtin [Web Crypto API](https://nodejs.org/docs/latest-v22.x/api/webcrypto.html) ([mdn](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)).

### Breaking
- use [jose](https://www.npmjs.com/package/jose) all over to encrypt session cookie, it's async so heavy refactoring was needed
- use [jose](https://www.npmjs.com/package/jose) to sign and verify custom store cookies

### Fixes
- refactor appSession middleware

## ~~v0.0.2 (2026-03-10)~~

- provenance pedigree release

## ~~v0.0.1 (2026-03-10)~~

- intial commit
