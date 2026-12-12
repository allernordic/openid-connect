# AGENTS.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`@aller/openid-connect` — Express, Hono and Next.js middleware, and a framework free Fetch API handler, providing OpenID Connect auth. Inspired by `express-openid-connect`, rebuilt on top of the current `openid-client` (v6) and `jose` (v6). Published as ESM only, entry points `src/index.js` (Express), `src/fetch-api.js` (`@aller/openid-connect/fetch`), `src/hono.js` (`@aller/openid-connect/hono`), `src/next.js` (`@aller/openid-connect/next`) and `src/kv-store.js` (`@aller/openid-connect/kv`), with generated `.d.ts` from JSDoc; `express`, `hono` and `next` are optional peers.

Node >= 22 required (`.nvmrc` pins 22). Type: `module`.

## Commands

- `npm test` — Mocha test suite (extension `js`, recursive, BDD Gherkin-style via `mocha-scenarios`). Posttest runs `build` + `typecheck` + `lint` + `test:md`.
- **Always lint after running tests.** `npm test` already chains `posttest` → `npm run build && npm run typecheck && npm run lint && npm run test:md`, so it's covered. If you run Mocha directly (e.g. `npx mocha test/foo.tests.js`), follow up with `npm run lint` before declaring a task done.
- `npm run lint` — ESLint (`eslint . --cache`) + Prettier check. `npm run test:md` — `texample` executes README fenced code blocks (part of `posttest`, not `lint`). `npm run typecheck` — `tsc --noEmit` over the root `tsconfig.json` (strict, `src`) and `test/tsconfig.json` (loose, tests).
- `npm run build` — `dts-buddy` emits `types/index.d.ts` from JSDoc in `src/`, then regenerates the README table of contents. Also runs as `prepack`, so `npm pack`/`npm publish` always ship fresh declarations and the gitignored `types/index.d.ts.map`.
- `npm run cov:html` / `npm run test:lcov` — Coverage via `c8` over `src`.
- `npm run toc` — `@0dep/toc` regenerates the README table of contents between the `<!-- toc -->` / `<!-- /toc -->` markers. Run it after adding or renaming README headings.
- Single test file: `npx mocha test/login.tests.js`. Grep by scenario: `npx mocha --grep "default configuration"`.
- Scenario globals (`Feature`, `Scenario`, `Given`, `When`, `Then`, `And`, `But`, `expect`) are provided by `mocha-scenarios` + `chai/register-expect.js` — see `.mocharc.json` and `eslint.config.js` (spreads `mocha-scenarios/globals`). Types come from the package's ambient declarations via `types` in `test/tsconfig.json`, which also overrides `typeRoots` because the root config limits it to `node_modules/@types`; `test/global.d.ts` only declares `expect` and the session aliases.
- `test/helpers/setup.js` calls `nock.disableNetConnect()` with localhost allowed — all issuer/discovery HTTP must be mocked via `nock` (see `test/helpers/openid-helper.js`).

## Architecture

Entry point `src/index.js` exports: `auth` (the middleware router factory), `attemptSilentLogin`, the `requiresAuth` family (`requiresAuth`, `claimEquals`, `claimIncludes`, `claimIncludesAny`, `claimCheck`), `requiresBearerAuth` (stateless bearer-token protection for APIs, `src/middleware/requiresBearerAuth.js`), the `UnauthorizedError` / `ForbiddenError` classes (`src/errors.js`), and the `Store` base class for custom session stores (`src/store.js`). Claim checks answer 401 for anonymous requests and 403 for authenticated users that fail the check.

### HTTP exchange (`src/http/*`)

The OIDC handling never touches a framework directly. `ResponseContext`, `RequestContext` and `AccessToken` (`src/context.js`, `src/access-token.js`) work against a per-request `HttpExchange` (`types/types.d.ts`): `req` (carries the session symbols, handed to hooks), `res` (a `CookieWriter`: `cookie()`/`clearCookie()`, handed to hooks), `method`, `originalUrl`, `query`, `form()`, `origin()`, `acceptsHtml()`, `setHeader()`, `redirect()`, `reply()`, `next(err)`. `expressExchange` wraps `req`/`res`/`next`; `fetchExchange` wraps a Fetch `Request` plus a `FetchResponseState` that collects headers and `Set-Cookie` values — its `redirect`/`reply` return a `Response`, `next()` returns `undefined` (continue) and `next(err)` throws. So the context actions resolve to a `Response` or `undefined` for Fetch, and to nothing for Express. Session loading, the Back-Channel `isLoggedOut` check and route path helpers are shared in `src/lifecycle.js`; the `requiresAuth` family's decisions live in `src/guards.js` (`checkAccess` returns `LOGIN`, an error, or `undefined`), with thin Express (`src/middleware/requiresAuth.js`) and Hono (`src/hono.js`) wrappers.

### Hono (`src/hono.js`, `src/fetch.js`)

`FetchAuth` is the Fetch API core: `load(request)` parses cookies, loads the session and sets `request.oidc` to a `FetchContext` (a `RequestContext` with the `ResponseContext` actions); `route(oidc)` answers the auth routes (case insensitive, optional trailing slash) and runs the Back-Channel `isLoggedOut` check; `commit(oidc)` saves to a custom store and returns the `Set-Cookie` values. The Hono `auth()` middleware runs load → route → `authRequired` guard → silent login, then `await next()` and commits onto `c.res` with `c.header(..., { append: true })`. When it throws it commits first, so the cookies reach the `app.onError` response. Hono middleware sets `c.var.oidc`; errors are thrown unchanged for `app.onError`.

### Cloudflare Workers

The Hono adapter runs on Workers with the `nodejs_compat` flag, which provides the `node:crypto` (`hkdfSync`, `timingSafeEqual`, `randomBytes`), `node:assert`, `node:util` and `Buffer` that the core uses; `jose` and `openid-client` are Web API based. Workers bundlers resolve the `browser` field, so dependencies load their browser builds: Joi's lacks `Joi.binary()`, which is why `src/config.js` validates byte secrets with its own `binary` extension. Keep `on-headers` and other Node-only modules out of the Fetch path (`src/fetch.js`, `src/hono.js`, `src/next.js` and what they import). `examples/cloudflare` is verified by bundling with `wrangler deploy --dry-run --outdir <dir>`. `KVStore` (`src/kv-store.js`, `@aller/openid-connect/kv`) adapts a KV namespace binding to the store interface (`get` returns `null` when missing, `set` stores JSON with `expiration` from `payload.cookie.expires`, raised to KV's minimum of 60 seconds ahead, `destroy`); `test/feature/kv-store-feature.js` uses a fake KV that enforces those rules.

### Fetch API handler (`src/fetch-api.js`)

`auth(params).handler(app, { guard, onError })` returns `(request) => Promise<Response>`: load (a store failure goes to `answerError`) → route → guard (a `Guard`, or a function of the request returning one; else `authRequired`) → silent login → `app(request, { oidc })` → commit. It also defines the guard factories that return plain `Guard` objects, which `src/next.js` re-exports. The helpers shared by the Fetch adapters live in `src/fetch.js`: `enforce` (guard → login response or thrown error), `answerError` (`onError`, else JSON for errors with a `statusCode`, else rethrow) and `finish` (append `Set-Cookie`, make `Location` absolute). `examples/node` runs it on `node:http` with a small `IncomingMessage`/`ServerResponse` ⇄ `Request`/`Response` conversion.

### Next.js (`src/next.js`)

`auth(params)` returns a `NextOidc` on the same `FetchAuth` core. `proxy(request, { guard, onError })` is for `proxy.js`: it answers the auth routes, enforces the guard (else `authRequired`) and silent login, commits, and for pass-through requests returns the `NextResponse.next({ request: { headers } })` equivalent with the `Cookie` request header updated by the committed `Set-Cookie`s, so pages and Route Handlers of the same request see a renewed or ended session. `withAuth(handler, { guard, onError })` wraps a Route Handler and commits; `getContext(headers)` loads a read-only context for Server Components. Guards here are plain `Guard` objects from `src/guards.js`. Errors with a `statusCode` are answered as JSON `{ error, message }` (never use the class name, production builds minify it); others are thrown. Two Next.js constraints shape the code: `src/next.js` must not import `next` (Turbopack compiles `next/server.js` imports from a dependency to `undefined`), so `src/http/next.js` builds the `x-middleware-*` pass-through response and `test/src/next-test.js` checks it against the installed `NextResponse.next()`; and Next.js rejects a relative `Location` from the proxy, so `finish()` makes redirects absolute.

### Express

`auth(params)` returns an `express.Router` that, in order, mounts: `appSession` (session load/save) → a middleware attaching `req.oidc: RequestContext` and `res.oidc: ResponseContext` → the configured `routes.login`/`logout`/`callback`/`backchannelLogout` handlers → optionally `requiresAuth()` (when `authRequired`, default `true`) → optionally `attemptSilentLogin()`. Handler bodies live on `ResponseContext` (`src/context.js`) — the routes are one-liners delegating to `res.oidc.login()` etc.

### Default routes

Documented in the README "Default routes" section. Defaults live in the `routes` Joi schema in `src/config.js` and are mounted in `src/middleware/auth.js`; `enforceLeadingSlash` normalizes every path and `false` skips mounting `login`/`logout`/`callback`.

### Config (`src/config.js`)

Joi schema validates every option and fills defaults. Returning the validated config object is what the rest of the code holds onto — it is also used as the **cache key** for the OpenID client (`getClient` in `src/client.js` keys its `Map` cache by config reference), so mutating or recreating the config invalidates discovery. `baseURL: 'autodetect'` defers to `req.protocol + req.host` at request time (see `ResponseContext#baseURL`). `clientAuthMethod` defaults: `private_key_jwt` if `clientAssertionSigningKey` is set, else `client_secret_basic` if `clientSecret` is set, else `none`.

### Session lifecycle (`src/session.js`, `src/cookie-store.js`, `src/middleware/appSession.js`)

Session data lives under `Symbol('session')` on the request (`SESSION` in `constants.js`); `req[config.session.name]` (default `appSession`) is a getter-only alias returning `.getSessionData()`. Assigning `null`/`undefined` clears it; any other assignment throws. Three `Session` subclasses:

- `Session` — base, in-memory
- `StoredSession` — reconstructed from persisted data; re-decodes claims from `id_token`
- `TokenSetSession` — built from a fresh `openid-client` token set after callback

Two cookie stores in `cookie-store.js`:

- `DefaultCookieStore` — encrypts the full session payload into the `appSession` cookie using `jose` (key store derived from `config.secret`). Large payloads are chunked across `appSession.0`, `appSession.1`, … up to `MAX_COOKIE_SIZE = 4096` bytes per cookie.
- `CustomCookieStore` — activated when `config.session.store` is supplied. Cookie holds only the session id (optionally HMAC-signed when `signSessionStoreCookie: true`); data is read/written via the user store. Uses `res.end` override + `onHeaders` to persist on response end, re-reading the entry first so that a slow request neither revives a session ended by another request nor, unless it changed the session itself, overwrites what others stored, and `REGENERATED_SESSION_ID` on identity change.

`replaceSession()` behavior differs between the two stores — default replaces in place, custom store also regenerates the id. Callback flow in `ResponseContext#callback` handles three cases: new sub ≠ current sub (replace), current session had no sub yet (merge via `session.update()`), or first-time (assign). A callback without a valid transaction cookie never reaches the token endpoint: it redirects to `baseURL` when already authenticated, else fails with 400. A failed callback leaves the existing session alone unless the new session was already assigned (e.g. `afterCallback` throws), then it is cleared.

### Backchannel logout (`src/hooks/backchannelLogout/*`, `ResponseContext#backchannelLogout`)

Enabled when `config.backchannelLogout` is truthy. Adds `POST /backchannel-logout` which verifies the `logout_token` JWT against the issuer JWKS (via `jose.createRemoteJWKSet` + `jwtVerify`), checking `typ === 'logout+jwt'`, the backchannel-logout event claim, and presence of `sid` or `sub`. `onLogoutToken` is the default hook (overridable) that marks the session as logged out in the configured `backchannelLogout.store`; `isLoggedOut` is invoked on every authenticated request to consult that store. `isInsecure: true` skips signature verification — only for tests.

Config requires one of: `backchannelLogout.store`, reuse of `session.store`, or custom `isLoggedOut`+`onLogoutToken` hooks (enforced in the Joi schema).

### Transient cookies (`src/transientHandler.js`)

`auth_verification` cookie (configurable via `transactionCookie.name`) carries `nonce`, encoded `state`, optional `max_age`, and PKCE `code_verifier` across the authorize→callback round trip. `response_mode: 'form_post'` forces `SameSite=None` on that cookie.

### Types

JSDoc in `src/` drives types. `types/types.d.ts` declares `Express.Request#oidc` / `Express.Response#oidc` globally and exposes config/option interfaces. `tsconfig.json` has `checkJs: true` + `strict` (but `strictNullChecks: false`). `dts-buddy` bundles the emitted declarations into `types/index.d.ts` during `build`.

## Examples

`examples/<framework>/` are runnable apps, npm workspaces of the root package (`"workspaces": ["examples/*"]`), each with its own `package.json` depending on `"@aller/openid-connect": "file:../.."`. They read `ISSUER_BASE_URL`, `CLIENT_ID`, `CLIENT_SECRET`, `SECRET` and `PORT` from `examples/.env` (see `examples/.env.example`); start one with `npm start -w examples/hono`. `examples/cloudflare` runs on workerd with `npm run dev -w examples/cloudflare` (Wrangler loads `../.env` as bindings; `.wrangler/` is ignored). `examples/next` needs `npm run build -w examples/next` first; its `next.config.mjs` sets the Turbopack root to the repository root because the library is linked from there, and `.jsx` files are linted with JSX parsing (`eslint.config.js`). They are linted with the root config.

## Testing conventions

- Feature files live in `test/feature/`, unit-ish tests at `test/*.tests.js`. Both styles use Gherkin blocks from `mocha-scenarios`.
- Hono tests (`test/feature/hono-feature.js`) call the app directly, no server.
- The Hono, Next.js and KV feature tests share `test/helpers/browser.js`, which sends Fetch API requests to an app and keeps its cookies.
- Next.js tests (`test/feature/next-feature.js`) run without Next: `createApp` calls `proxy()` and then the page or Route Handler with the request headers that the proxy overrides, as Next does.
- Use `nock` for issuer discovery and token endpoints — see `test/helpers/openid-helper.js` (`setupDiscovery`) and `test/fixture/` for shared certs, JWKS, and app builders.
- `node:test`'s `mock.timers` is used to freeze `Date` inside scenarios that assert cookie expiry or token timing.
- Never wait out a real timeout in a test: mock the timers with `node:test` and `mock.timers.tick` to the deadline. `mock.timers` in Node 22 does not cover `AbortSignal.timeout`, so use `mockAbortTimeout` and `createStalledFetch` from `test/helpers/stalled-fetch.js` to test a stalled issuer.
- Fenced code blocks in `README.md` are executed by `texample` during lint — keep them runnable.

## Code style

ESLint config in `eslint.config.js` is strict: `no-console: error`, `eqeqeq`, `prefer-const`, `require-await`, mandatory semicolons, alphabetized `import/order` with `newlines-between: 'always'`. Prettier enforces formatting; `.prettierrc` sets the repo style.
