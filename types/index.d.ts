declare module '@aller/openid-connect' {
	import type { default as express, Request as Request_1, Response as Response_1 } from 'express';
	import type { JWK, CryptoKey } from 'jose';
	import type { KeyObject } from 'node:crypto';
	/**
	 * Attempt a login without user interaction, once per browser session, for anonymous requests that accept HTML
	 * */
	export function attemptSilentLogin(): import("express").RequestHandler;
	/**
	 * OpenID Connect authentication router: manages the session, handles login, logout and callback,
	 * and protects the routes mounted after it unless `authRequired` is `false`
	 *
	 * @param params configuration
	 *
	 * @returns the router
	 */
	export function auth(params?: Partial<ConfigParams>): express.Router;
	export namespace auth {
		export { Store };
	}
	/**
	 * Protect JSON API routes with an OAuth2 bearer access token (JWT) issued by the issuer for `audience`,
	 * e.g. for cross-origin AJAX callers or other services.
	 *
	 * The verified token is exposed as `req.bearerAuth = { payload, protectedHeader, token }`, and the
	 * `requiresAuth` family can be chained after this middleware to authorize on its claims. A missing or
	 * invalid token is rejected with an `UnauthorizedError` (401) whose `headers` carry the `WWW-Authenticate`
	 * challenge to apply to the response. A token without an `exp` claim is invalid. If the issuer is unavailable, so that the
	 * token cannot be verified, the request fails with a `ServiceUnavailableError` (503). With `fallthrough: true` a request
	 * without a token continues unauthenticated.
	 *
	 * */
	export function requiresBearerAuth(params: BearerAuthParams): import("express").RequestHandler;
	/**
	 * Express-session compatible session store base class, for callback based session stores.
	 *
	 * Session store factories that expect the express-session module can be instantiated
	 * with `auth`, which exposes this class as `auth.Store`.
	 * */
	export function Store(): void;
	export class Store {
	}
	/**
	 * Require an authenticated end-user, by session or by `requiresBearerAuth()`. Anonymous requests are sent to login,
	 * or rejected with an `UnauthorizedError` (401)
	 * @param requiresLoginCheck custom check returning `true` when login is required, or options
	 * 
	 */
	export function requiresAuth(requiresLoginCheck?: ((req: import("express").Request) => boolean) | RequiresAuthOptions, options?: RequiresAuthOptions): import("express").RequestHandler<import("express-serve-static-core").ParamsDictionary, any, any, import("qs").ParsedQs, Record<string, any>>;
	/**
	 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
	 * 
	 */
	export function claimEquals(claim: string, expected: string | number | boolean | null, options?: RequiresAuthOptions): import("express").RequestHandler<import("express-serve-static-core").ParamsDictionary, any, any, import("qs").ParsedQs, Record<string, any>>;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include every value. Pass options as the last argument.
	 * */
	export function claimIncludes(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): import("express").RequestHandler<import("express-serve-static-core").ParamsDictionary, any, any, import("qs").ParsedQs, Record<string, any>>;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include at least one value. Pass options as the last argument.
	 * */
	export function claimIncludesAny(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): import("express").RequestHandler<import("express-serve-static-core").ParamsDictionary, any, any, import("qs").ParsedQs, Record<string, any>>;
	/**
	 * Authorize an authenticated request with a custom check. Return a truthy value to allow
	 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
	 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
	 * 
	 */
	export function claimCheck(func: (req: import("express").Request, claims: IdTokenClaims) => unknown, options?: RequiresAuthOptions): import("express").RequestHandler<import("express-serve-static-core").ParamsDictionary, any, any, import("qs").ParsedQs, Record<string, any>>;
	export class OpenIDConnectError extends Error {
		/**
		 * Raised when the issuer answers the login with an OAuth error, e.g. `access_denied`
		 * 
		 */
		constructor(error: string, errorDescription?: string, errorUri?: string);
		error: string;
		error_description: string;
		error_uri: string;
		/** @type {Record<string, any> | undefined} verified login state, as returned by `getLoginState` */
		state: Record<string, any> | undefined;
		statusCode: number;
	}
	export class OpenIDConnectBadRequest extends Error {
		/**
		 * Raised when a request cannot be completed, e.g. a callback without a matching login transaction or a refresh without a refresh token
		 * */
		constructor(message: string);
		statusCode: number;
	}
	export class UnauthorizedError extends Error {
		/**
		 * @param headers response headers the error handler should apply, e.g. a `WWW-Authenticate` challenge
		 */
		constructor(msg: string, headers?: Record<string, string>);
		statusCode: number;
		headers: Record<string, string>;
	}
	export class ForbiddenError extends Error {
		/**
		 * Raised by the claim check middlewares when an authenticated request fails the claim check
		 * @param reason what failed, e.g. `{ claim, expected, actual }`
		 */
		constructor(msg: string, reason?: ForbiddenReason);
		statusCode: number;
		reason: ForbiddenReason;
	}
	export class ServiceUnavailableError extends Error {
		/**
		 * Raised when a request cannot be verified since the issuer is unavailable
		 * @param options e.g. the error that made the issuer unavailable as `cause`
		 */
		constructor(msg: string, options?: ErrorOptions);
		statusCode: number;
	}
  /**
   * Authorization parameters for the OIDC authorization request.
   * These parameters are passed to the authorization endpoint.
   */
  interface AuthorizationParameters {
	/**
	 * The response type. Defaults to 'code' for authorization code flow.
	 */
	response_type?: 'code' | 'code id_token';
	/**
	 * The scope of the access request.
	 */
	scope?: string;
	/**
	 * The response mode for returning authorization response parameters.
	 */
	response_mode?: 'query' | 'form_post' | 'fragment';
	/**
	 * The redirect URI for the authorization response.
	 */
	redirect_uri?: string;
	/**
	 * The nonce value for replay protection.
	 */
	nonce?: string;
	/**
	 * The state value for CSRF protection.
	 */
	state?: string;
	/**
	 * The code challenge for PKCE.
	 */
	code_challenge?: string;
	/**
	 * The code challenge method for PKCE.
	 */
	code_challenge_method?: 'S256' | 'plain';
	/**
	 * Audience for the authorization request.
	 */
	audience?: string;
	/**
	 * ID Token `auth_time` claim value will be checked
	 * to be present and conform to this `maxAge` value. Use of this option is
	 * required if you sent a `max_age` parameter in the authorization request.
	 * Default is ClientMetadata.default_max_age and falls back to not
	 * checking the claim's value beyond it being a number when present.
	 */
	max_age?: number;
	/**
	 * Additional custom parameters.
	 */
	[key: string]: unknown;
  }

  /**
   * Claims from an ID Token.
   */
  interface IdTokenClaims {
	/**
	 * Issuer Identifier.
	 */
	iss?: string;
	/**
	 * Subject Identifier.
	 */
	sub?: string;
	/**
	 * Audience(s).
	 */
	aud?: string | string[];
	/**
	 * Expiration time.
	 */
	exp?: number;
	/**
	 * Issued at time.
	 */
	iat?: number;
	/**
	 * Time when authentication occurred.
	 */
	auth_time?: number;
	/**
	 * Nonce value.
	 */
	nonce?: string;
	/**
	 * Access Token hash value.
	 */
	at_hash?: string;
	/**
	 * Code hash value.
	 */
	c_hash?: string;
	/**
	 * Session ID.
	 */
	sid?: string;
	/**
	 * Additional claims.
	 */
	[key: string]: unknown;
  }

  /**
   * Session object
   */
  interface Session {
	/**
	 * Values stored in an authentication session
	 */
	id_token: string;
	access_token: string;
	refresh_token: string;
	token_type: string;
	expires_at: number;
	[key: string]: any;
	[key: symbol]: any;
  }

  /**
   * Custom options to pass to login.
   */
  interface LoginOptions {
	/**
	 * Override the default {@link ConfigParams.authorizationParams authorizationParams}, if also passing a custom callback
	 * route then  {@link AuthorizationParameters.redirect_uri redirect_uri} must be provided here or in
	 * {@link ConfigParams.authorizationParams config}
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 *  URL to return to after login, overrides the Default is {@link express!Request.originalUrl Request.originalUrl}.
	 *  Must be on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`,
	 *  else the login returns to `baseURL`
	 */
	returnTo?: string;

	/**
	 *  Used by {@link ConfigParams.attemptSilentLogin} to swallow callback errors on silent login.
	 */
	silent?: boolean;
  }

  /**
   * Custom options to configure Back-Channel Logout on your application.
   */
  interface BackchannelLogoutOptions<Req = Request_1> {
	/**
	 * Used to store Back-Channel Logout entries, you can specify a separate store
	 * for this or just reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * The store should have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore<Pick<SessionStorePayload, 'cookie'>>;

	/**
	 * On receipt of a Logout Token the SDK validates the token then by default stores 2 entries: one
	 * by the token's `sid` claim (if available) and one by the token's `sub` claim (if available).
	 *
	 * If a session subsequently shows up with either the same `sid` or `sub`, the user if forbidden access and
	 * their cookie is deleted.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogoutToken?: (decodedToken: object, config: ConfigParams) => Promise<void> | void;

	/**
	 * When {@link backchannelLogout} is enabled all requests that have a session
	 * will be checked for a previous Back-Channel logout. By default, this
	 * uses the `sub` and the `sid` (if available) from the session's ID token to look up a previous logout and
	 * logs the user out if one is found that came after the login.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	isLoggedOut?: false | ((req: Req, config: ConfigParams) => Promise<boolean> | boolean);

	/**
	 * When {@link backchannelLogout} is enabled, upon successful login the SDK keeps an earlier Back-Channel
	 * logout for the same `sub` or `sid` from ending the new login. Sessions from before the logout stay logged out.
	 * With a custom {@link isLoggedOut} the logout entries are removed.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogin?: false | ((req: Req, config: ConfigParams) => Promise<void> | void);

	/**
	 * For testing only - allows insecure JWT decoding without verification
	 */
	isInsecure?: boolean;
  }

  /**
   * Configuration parameters passed to the `auth()` middleware.
   *
   * {@link ConfigParams.issuerBaseURL issuerBaseURL}, {@link ConfigParams.baseURL baseURL}, {@link ConfigParams.clientID clientID}
   * and {@link ConfigParams.secret secret} are required but can be configured with environmental variables. {@link ConfigParams.clientSecret clientSecret} is not required but can also be configured this way.
   */
  interface ConfigParams<Req = Request_1, Res = Response_1> {
	/**
	 * REQUIRED. The secret(s) used to derive an encryption key for the user identity in a stateless session cookie,
	 * to sign the transient cookies used by the login callback and to sign the custom session store cookies if
	 * {@Link signSessionStoreCookie} is `true`. Use a single string key or array of keys. A secret must be at least 8 characters or bytes. Use at
	 * least 32, e.g. from `openssl rand -hex 32`: a shorter first secret logs a debug warning, and 32 will be required in the next
	 * major version. If an array of secrets is provided, only the first element will be used to sign or encrypt the values,
	 * while all the elements will be considered when decrypting or verifying the values.
	 */
	secret?: string | Uint8Array | Array<string | Uint8Array>;

	/**
	 * Object defining application session cookie attributes.
	 */
	session?: SessionConfigParams<Req>;

	/**
	 *  URL parameters used when redirecting users to the authorization server to log in.
	 *
	 *  If this property is not provided by your application, its default values will be:
	 *
	 * ```js
	 * {
	 *   response_type: 'id_token',
	 *   response_mode: 'form_post',
	 *   scope: 'openid profile email'
	 * }
	 * ```
	 *
	 * New values can be passed in to change what is returned from the authorization server depending on your specific scenario.
	 *
	 * For example, to receive an access token for an API, you could initialize like the sample below. Note that `response_mode` can be omitted because the OAuth2 default mode of `query` is fine:
	 *
	 * ```js
	 * app.use(
	 *   auth({
	 *     authorizationParams: {
	 *       response_type: 'code',
	 *       scope: 'openid profile email read:reports',
	 *       audience: 'https://your-api-identifier',
	 *     },
	 *   })
	 * );
	 * ```
	 *
	 * Additional custom parameters can be added as well:
	 *
	 * ```js
	 * app.use(auth({
	 *   authorizationParams: {
	 *     // Note: you need to provide required parameters if this object is set.
	 *     response_type: "id_token",
	 *     response_mode: "form_post",
	 *     scope: "openid profile email"
	 *    // Additional parameters
	 *    acr_value: "tenant:test-tenant",
	 *    custom_param: "custom-value"
	 *   }
	 * }));
	 * ```
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };

	/**
	 * REQUIRED. The root URL for the application router, eg https://localhost
	 *
	 * Note: In the event that the URL has a path at the end, the `auth` middleware
	 * will need to be bound relative to that path. I.e
	 *
	 * ```js
	 * app.use('/some/path', auth({
	 *  baseURL: "https://example.com/some/path"
	 *  [...]
	 * })
	 * ```
	 *
	 * Set to `autodetect` if trust proxy is enabled. Base URL will be built from headers `x-forwarded-proto` and `x-forwarded-host`
	 */
	baseURL?: string;

	/**
	 * REQUIRED. The Client ID for your application.
	 */
	clientID?: string;

	/**
	 * The Client Secret for your application.
	 * Required when requesting access tokens.
	 */
	clientSecret?: string;

	/**
	 * Integer value for the system clock's tolerance (leeway) in seconds for ID token verification.`
	 * Default is 60
	 */
	clockTolerance?: number;

	/**
	 * Throw a 401 error instead of triggering the login process for routes that require authentication.
	 * Default is `false`
	 */
	errorOnRequiredAuth?: boolean;

	/**
	 * Attempt silent login (`prompt: 'none'`) on the first unauthenticated route the user visits.
	 * For protected routes this can be useful if your Identity Provider does not default to
	 * `prompt: 'none'` and you'd like to attempt this before requiring the user to interact with a login prompt.
	 * For unprotected routes this can be useful if you want to check the user's logged in state on their IDP, to
	 * show them a login/logout button for example.
	 * Default is `false`
	 */
	attemptSilentLogin?: boolean;

	/**
	 * Function that returns an object with URL-safe state values for `res.oidc.login()`.
	 * Used for passing custom state parameters to your authorization server.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   getLoginState(req, options) {
	 *     return {
	 *       returnTo: options.returnTo || req.originalUrl,
	 *       customState: 'foo'
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	getLoginState?: (req: Req, options: LoginOptions) => Record<string, any> | Promise<Record<string, any>>;

	/**
	 * Function for custom callback handling after receiving and validating the ID Token and before redirecting.
	 * This can be used for handling token storage, making userinfo calls, claim validation, etc.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   afterCallback: async (req, res, session, decodedState) => {
	 *     const userProfile = await request(`${issuerBaseURL}/userinfo`);
	 *     return {
	 *       ...session,
	 *       userProfile // access using `req.appSession.userProfile`
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	afterCallback?: (
	  req: Req,
	  res: Res,
	  session: Session,
	  decodedState?: { [key: string]: any }
	) => Session | Record<string, any> | Promise<Session | Record<string, any>>;

	/**
	 * Array value of claims to remove from the ID token before storing the cookie session.
	 * Default is `['aud', 'iss', 'iat', 'exp', 'nbf', 'nonce', 'azp', 'auth_time', 's_hash', 'at_hash', 'c_hash' ]`
	 */
	identityClaimFilter?: string[];

	/**
	 * Boolean value to log the user out from the identity provider on application logout. Default is `false`
	 */
	idpLogout?: boolean;

	/**
	 * String value for the expected ID token algorithm. Default is 'RS256'
	 */
	idTokenSigningAlg?: string;

	/**
	 * Verify the signature of ID tokens from the token endpoint, at login and refresh, and of signed userinfo responses,
	 * with the keys at the issuer's `jwks_uri`. Issuer, audience, expiry and nonce are always validated.
	 * Not supported with `HS*` ID token algorithms. Default is `false`
	 */
	verifyIdTokenSignature?: boolean;

	/**
	 * REQUIRED. The root URL for the token issuer with no trailing slash.
	 */
	issuerBaseURL?: string;

	/**
	 * Set a fallback cookie with no SameSite attribute when response_mode is form_post.
	 * Default is true
	 */
	legacySameSiteCookie?: boolean;

	/**
	 * Require authentication for all routes.
	 */
	authRequired?: boolean;

	/**
	 * Perform a Pushed Authorization Request at the issuer's pushed_authorization_request_endpoint at login.
	 */
	pushedAuthorizationRequests?: boolean;

	/**
	 * Set to `true` to enable Back-Channel Logout in your application.
	 * This will set up a web hook on your app at {@link ConfigParams.routes routes.backchannelLogout}
	 * On receipt of a Logout Token the webhook will store the token, then on any
	 * subsequent requests, will check the store for a Logout Token that corresponds to the
	 * current session. If it finds one, it will log the user out.
	 *
	 * In order for this to work you need to specify a {@link ConfigParams.backchannelLogout.store},
	 * which can be any `express-session` compatible store, or you can
	 * reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * See: https://openid.net/specs/openid-connect-backchannel-1_0.html
	 */
	backchannelLogout?: boolean | BackchannelLogoutOptions<Req>;

	/**
	 * Configuration for the login, logout, callback and postLogoutRedirect routes.
	 */
	routes?: {
	  /**
	   * Relative path to application login.
	   */
	  login?: string | false;

	  /**
	   * Relative path to application logout.
	   */
	  logout?: string | false;

	  /**
	   * Either a relative path to the application or a valid URI to an external domain.
	   * This value must be registered on the authorization server.
	   * The user will be redirected to this after a logout has been performed.
	   */
	  postLogoutRedirect?: string;

	  /**
	   * Relative path to the application callback to process the response from the authorization server.
	   */
	  callback?: string | false;

	  /**
	   * Relative path to the application's Back-Channel Logout web hook.
	   */
	  backchannelLogout?: string;
	};

	/**
	 * Configuration parameters used for the transaction cookie.
	 */
	transactionCookie?: Pick<CookieConfigParams, 'sameSite'> & { name?: string };

	/**
	 * String value for the client's authentication method. Default is `none` when using response_type='id_token', `private_key_jwt` when using a `clientAssertionSigningKey`, otherwise `client_secret_basic`.
	 */
	clientAuthMethod?: string;

	/**
	 * Private key for use with 'private_key_jwt' clients.
	 *
	 * Can be a PEM:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----',
	 * }))
	 * ```
	 *
	 * Or JWK:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: {
	 *     kty: 'RSA',
	 *     n: 'u2fhZ...XIqhQ',
	 *     e: 'AQAB',
	 *     d: 'Cmvt9...g__Jw',
	 *     p: 'y5iuh...dIMwM',
	 *     q: '66Rex...IZcdc',
	 *     dp: 'GVGVc...La4a0',
	 *     dq: 'SyER8...Dnaes',
	 *     qi: 'JTtu5...P2HMw'
	 *   },
	 * }))
	 * ```
	 *
	 * Or KeyObject:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: crypto.createPrivateKey({ key: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----' }),
	 * }))
	 * ```
	 */
	clientAssertionSigningKey?: CryptoKey | KeyObject | JWK | string | Buffer;

	/**
	 * The algorithm to sign the client assertion JWT.
	 * Uses one of `token_endpoint_auth_signing_alg_values_supported` if not specified.
	 * If the Authorization Server discovery document does not list `token_endpoint_auth_signing_alg_values_supported`
	 * this property will be required.
	 */
	clientAssertionSigningAlg?: ClientAssertionSigningAlg | keyof typeof ClientAssertionSigningAlg;

	/**
	 * Additional request body properties to be sent to the `token_endpoint` during authorization code exchange or token refresh.
	 */
	tokenEndpointParams?: TokenParameters;

	/**
	 * Maximum time (in milliseconds) to wait before fetching the Identity Provider's Discovery document again. Default is 600000 (10 minutes).
	 */
	discoveryCacheMaxAge?: number;

	/**
	 * Timeout in milliseconds for requests to the issuer, at least 500. Default is 5000.
	 */
	httpTimeout?: number;

	/**
	 * Optional User-Agent header value for oidc client requests.
	 */
	httpUserAgent?: string;

	/**
	 * Allow insecure requests
	 */
	allowInsecureRequests?: boolean;

	/**
	 * Custom fetch method for requests to the issuer
	 */
	customFetch?: (...args: Parameters<typeof globalThis.fetch>) => ReturnType<typeof globalThis.fetch>;
  }

  /**
   * Per-middleware options for the `requiresAuth` family.
   */
  interface RequiresAuthOptions {
	/**
	 * Override {@link ConfigParams.errorOnRequiredAuth} for this middleware only:
	 * `true` fails an unauthenticated request with an `UnauthorizedError` (401)
	 * instead of triggering login, `false` triggers login even when the global
	 * option is `true`. Default: the global option.
	 */
	errorOnRequiredAuth?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: compare string values case
	 * insensitively. Numbers, booleans and null are still matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	ignoreCase?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: trim surrounding whitespace from
	 * string values before comparing. A space separated claim is then also split
	 * on runs of whitespace. Other types are matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	trim?: boolean;
  }

  /**
   * What a failed claim check was looking for, attached to `ForbiddenError#reason`.
   */
  interface ForbiddenReason {
	/**
	 * The checked claim.
	 */
	claim?: string;
	/**
	 * The expected claim value (`claimEquals`) or values (`claimIncludes`).
	 */
	expected?: unknown;
	/**
	 * The actual claim value, `undefined` when the claim is missing.
	 */
	actual?: unknown;
	[x: string]: unknown;
  }

  interface SessionHeaders {
	/**
	 * timestamp (in secs) when the session was created.
	 */
	iat: number;
	/**
	 * timestamp (in secs) when the session was last touched.
	 */
	uat: number;
	/**
	 * timestamp (in secs) when the session expires.
	 */
	exp: number;
  }

  interface SessionStorePayload<Data = Session> {
	header: SessionHeaders;

	/**
	 * The session data.
	 */
	data: Data;

	/**
	 * This makes it compatible with some `express-session` stores that use this
	 * to set their ttl.
	 */
	cookie: {
	  expires: number;
	  maxAge: number;
	};
  }

  interface SessionStore<Data = Session> {
	/**
	 * Gets the session from the store given a session ID and passes it to `callback`.
	 */
	get(sid: string, callback: (err: any, session?: SessionStorePayload<Data> | null) => void): void;
	get(sid: string): Promise<SessionStorePayload<Data> | null>;

	/**
	 * Upsert a session in the store given a session ID and `SessionData`
	 */
	set(sid: string, session: SessionStorePayload<Data>, callback?: (err?: any) => void): void;
	set(sid: string, session: SessionStorePayload<Data>): Promise<void>;

	/**
	 * Destroys the session with the given session ID.
	 */
	destroy(sid: string, callback?: (err?: any) => void): void;
	destroy(sid: string): Promise<void>;

	[key: string]: any;
  }

  /**
   * Configuration parameters used for the application session.
   */
  interface SessionConfigParams<Req = Request_1> {
	/**
	 * String value for the cookie name used for the internal session.
	 * This value must only include letters, numbers, and underscores.
	 * Default is `appSession`.
	 */
	name?: string;

	/**
	 * By default the session is stored in an encrypted cookie. But when the session
	 * gets too large it can bump up against the limits of cookie storage.
	 * In these instances you can use a custom session store. The store should
	 * have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore;

	/**
	 * A Function for generating a session id when using a custom session store.
	 * For full details see the documentation for express-session
	 * at [genid](https://github.com/expressjs/session/blob/master/README.md#genid).
	 *
	 * Be aware the default implementation is slightly different in this library as
	 * compared to the default session id generation used in express-session.
	 *
	 * **IMPORTANT** If you override this method you should be careful to generate
	 * unique IDs so your sessions do not conflict. Also, to reduce the ability
	 * to hijack a session by guessing the session ID, you must use a suitable
	 * cryptographically strong random value of sufficient size or sign the cookie
	 * by setting {@Link signSessionStoreCookie} to `true`.
	 */
	genid?: (req: Req) => Promise<string> | string;

	/**
	 * Sign the session store cookies to reduce the chance of collisions
	 * and reduce the ability to hijack a session by guessing the session ID.
	 *
	 * This is required if you override {@Link genid} and don't use a suitable
	 * cryptographically strong random value of sufficient size.
	 */
	signSessionStoreCookie?: boolean;

	/**
	 * If you enable {@Link signSessionStoreCookie} your existing sessions will
	 * be invalidated. You can use this flag to temporarily allow unsigned cookies
	 * while you sign your user's session cookies. For example:
	 *
	 * Set {@Link signSessionStoreCookie} to `true` and {@Link requireSignedSessionStoreCookie} to `false`.
	 * Wait for your {@Link rollingDuration} (default 1 day) or {@Link absoluteDuration} (default 1 week)
	 * to pass (which ever comes first). By this time all your sessions cookies will either be signed or
	 * have expired, then you can remove the {@Link requireSignedSessionStoreCookie} config option which
	 * will set it to `true`.
	 *
	 * Signed session store cookies will be mandatory in the next major release.
	 */
	requireSignedSessionStoreCookie?: boolean;

	/**
	 * If you want your session duration to be rolling, eg reset everytime the
	 * user is active on your site, set this to a `true`. If you want the session
	 * duration to be absolute, where the user is logged out a fixed time after login,
	 * regardless of activity, set this to `false`
	 * Default is `true`.
	 */
	rolling?: boolean;

	/**
	 * Integer value, in seconds, for application session rolling duration.
	 * The amount of time for which the user must be idle for then to be logged out.
	 * Default is 86400 seconds (1 day).
	 */
	rollingDuration?: number;

	/**
	 * Integer value, in seconds, for application absolute rolling duration.
	 * The amount of time after the user has logged in that they will be logged out.
	 * Set this to `false` if you don't want an absolute duration on your session.
	 * Default is 604800 seconds (7 days).
	 */
	absoluteDuration?: boolean | number;

	/**
	 * Configuration parameters used for the session cookie and transient cookies.
	 */
	cookie?: CookieConfigParams;
  }

  interface CookieConfigParams {
	/**
	 * Domain name for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `domain`
	 */
	domain?: string;

	/**
	 * Path for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `path`
	 */
	path?: string;

	/**
	 * Set to true to use a transient cookie (cookie without an explicit expiration).
	 * Default is `false`
	 */
	transient?: boolean;

	/**
	 * Flags the cookie to be accessible only by the web server.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `httponly`.
	 * Defaults to `true`.
	 */
	httpOnly?: boolean;

	/**
	 * Marks the cookie to be used over secure channels only.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `secure`.
	 * Defaults to the protocol of {@link ConfigParams.baseURL}, and to `true` when it is `autodetect`.
	 */
	secure?: boolean;

	/**
	 * Value of the SameSite Set-Cookie attribute.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `samesite`.
	 * Defaults to "Lax" but will be adjusted based on {@link AuthorizationParameters.response_type}.
	 * When setting to 'None' (uncommon), you should implement CSRF protection on your own routes
	 */
	sameSite?: boolean | 'lax' | 'strict' | 'none';
  }

  interface TokenParameters {
	[key: string]: unknown;
  }

  interface BearerAuthParams {
	/**
	 * Base URL of the token issuer, e.g. `https://login.microsoftonline.com/{tenant}/v2.0`.
	 * The JWKS location is resolved from `{issuerBaseURL}/.well-known/openid-configuration`.
	 */
	issuerBaseURL: string;
	/**
	 * The audience tokens must be addressed to — this API's own identifier.
	 */
	audience: string | string[];
	/**
	 * Allowed clock skew in seconds when validating token timestamps. Default 60.
	 */
	clockTolerance?: number;
	/**
	 * Timeout in milliseconds for the issuer discovery request, an integer of at least 500. Default 5000.
	 */
	httpTimeout?: number;
	/**
	 * When `true` a request without a bearer token continues to the next handler
	 * unauthenticated (`req.auth` unset) instead of failing with a 401, so other
	 * auth methods can be chained after this one. A presented-but-invalid token
	 * is still rejected. Default `false`.
	 */
	fallthrough?: boolean;
	/**
	 * Required `typ` header of the token, e.g. `'at+jwt'` for RFC 9068 access tokens, so that other tokens
	 * of the issuer, such as ID tokens, are rejected. Compared case insensitively and without the `application/`
	 * prefix. Default: not checked, since not every issuer sets it.
	 */
	typ?: string;
	/**
	 * Accepted signing algorithms, e.g. `['RS256']`. Default: any algorithm that a key of the issuer JWKS can verify.
	 */
	algorithms?: string[];
  }

  enum ClientAssertionSigningAlg {
	RS256 = 'RS256',
	RS384 = 'RS384',
	RS512 = 'RS512',
	PS256 = 'PS256',
	PS384 = 'PS384',
	PS512 = 'PS512',
	ES256 = 'ES256',
	ES256K = 'ES256K',
	ES384 = 'ES384',
	ES512 = 'ES512',
	EdDSA = 'EdDSA',
  }

	export {};
}

declare module '@aller/openid-connect/fetch' {
	import type { Request as Request_1, Response as Response_1 } from 'express';
	import type { JWK, CryptoKey, JWTPayload, JWTHeaderParameters } from 'jose';
	import type { KeyObject } from 'node:crypto';
	/**
	 * @typedef {import('../types/types.d.ts').FetchConfigParams} FetchConfigParams configuration of `auth()`
	 * @typedef {import('../types/types.d.ts').OidcRequest} OidcRequest request that hooks and claim checks receive
	 * @typedef {import('../types/types.d.ts').Guard} Guard access requirement from `requiresAuth()` and the claim checks
	 * @typedef {import('../types/types.d.ts').FetchHandlerOptions} FetchHandlerOptions options of `handler()`
	 */
	/**
	 * OpenID Connect auth for servers that answer a Fetch API `Request` with a `Response`, e.g. `Bun.serve()`,
	 * `Deno.serve()`, or Node.js `http` with a conversion. Create it once and wrap the app with `handler()`
	 * @param params configuration
	 */
	export function auth(params?: Partial<FetchConfigParams>): FetchOidc;
	/**
	 * Require an authenticated end-user. Anonymous requests are sent to login, or rejected with an `UnauthorizedError` (401)
	 * @param requiresLoginCheck custom check returning `true` when login is required, or options
	 * */
	export function requiresAuth(requiresLoginCheck?: ((req: OidcRequest) => boolean) | RequiresAuthOptions, options?: RequiresAuthOptions): Guard;
	/**
	 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
	 * */
	export function claimEquals(claim: string, expected: string | number | boolean | null, options?: RequiresAuthOptions): Guard;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include every value. Pass options as the last argument.
	 * */
	export function claimIncludes(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): Guard;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include at least one value. Pass options as the last argument.
	 * */
	export function claimIncludesAny(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): Guard;
	/**
	 * Authorize an authenticated request with a custom check. Return a truthy value to allow
	 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
	 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
	 * */
	export function claimCheck(func: (req: OidcRequest, claims: IdTokenClaims) => unknown, options?: RequiresAuthOptions): Guard;
	export class FetchOidc {
		/**
		 * @param params configuration
		 */
		constructor(params?: Partial<FetchConfigParams>);
		/**
		 * Request handler: answers the login, logout and callback routes, enforces the guard, or `authRequired`, and
		 * passes other requests to `app` with the auth context as `oidc`. Changes to the session, e.g. a refreshed access
		 * token, are saved. Errors are answered by `options.onError`, or as JSON with their `statusCode`; others reject
		 * */
		handler(app: (request: Request, context: {
			oidc: FetchContext;
		}) => Response | Promise<Response>, options?: FetchHandlerOptions): (request: Request) => Promise<Response>;
		/**
		 * Auth context of a request, for an app that reads the session without owning it, e.g. a Worker in front of the
		 * app that logs users in. No cookie is set: the session is not renewed and changes to it are not saved. A session
		 * logged out by Back-Channel Logout is ended. The request is left as it is, so it can still go to `handler()`.
		 * Rejects if the custom session store fails
		 * */
		getContext(request: Request): Promise<FetchContext>;
		#private;
	}
	/**
	 * configuration of `auth()`
	 */
	export type FetchConfigParams = FetchConfigParams_1;
	/**
	 * request that hooks and claim checks receive
	 */
	export type OidcRequest = OidcRequest_1;
	/**
	 * access requirement from `requiresAuth()` and the claim checks
	 */
	export type Guard = Guard_1;
	/**
	 * options of `handler()`
	 */
	export type FetchHandlerOptions = FetchHandlerOptions_1;
  /**
   * Authorization parameters for the OIDC authorization request.
   * These parameters are passed to the authorization endpoint.
   */
  interface AuthorizationParameters {
	/**
	 * The response type. Defaults to 'code' for authorization code flow.
	 */
	response_type?: 'code' | 'code id_token';
	/**
	 * The scope of the access request.
	 */
	scope?: string;
	/**
	 * The response mode for returning authorization response parameters.
	 */
	response_mode?: 'query' | 'form_post' | 'fragment';
	/**
	 * The redirect URI for the authorization response.
	 */
	redirect_uri?: string;
	/**
	 * The nonce value for replay protection.
	 */
	nonce?: string;
	/**
	 * The state value for CSRF protection.
	 */
	state?: string;
	/**
	 * The code challenge for PKCE.
	 */
	code_challenge?: string;
	/**
	 * The code challenge method for PKCE.
	 */
	code_challenge_method?: 'S256' | 'plain';
	/**
	 * Audience for the authorization request.
	 */
	audience?: string;
	/**
	 * ID Token `auth_time` claim value will be checked
	 * to be present and conform to this `maxAge` value. Use of this option is
	 * required if you sent a `max_age` parameter in the authorization request.
	 * Default is ClientMetadata.default_max_age and falls back to not
	 * checking the claim's value beyond it being a number when present.
	 */
	max_age?: number;
	/**
	 * Additional custom parameters.
	 */
	[key: string]: unknown;
  }

  /**
   * Claims from an ID Token.
   */
  interface IdTokenClaims {
	/**
	 * Issuer Identifier.
	 */
	iss?: string;
	/**
	 * Subject Identifier.
	 */
	sub?: string;
	/**
	 * Audience(s).
	 */
	aud?: string | string[];
	/**
	 * Expiration time.
	 */
	exp?: number;
	/**
	 * Issued at time.
	 */
	iat?: number;
	/**
	 * Time when authentication occurred.
	 */
	auth_time?: number;
	/**
	 * Nonce value.
	 */
	nonce?: string;
	/**
	 * Access Token hash value.
	 */
	at_hash?: string;
	/**
	 * Code hash value.
	 */
	c_hash?: string;
	/**
	 * Session ID.
	 */
	sid?: string;
	/**
	 * Additional claims.
	 */
	[key: string]: unknown;
  }

  /**
   * Session object
   */
  interface Session {
	/**
	 * Values stored in an authentication session
	 */
	id_token: string;
	access_token: string;
	refresh_token: string;
	token_type: string;
	expires_at: number;
	[key: string]: any;
	[key: symbol]: any;
  }

  /**
   * Custom options to pass to login.
   */
  interface LoginOptions {
	/**
	 * Override the default {@link ConfigParams.authorizationParams authorizationParams}, if also passing a custom callback
	 * route then  {@link AuthorizationParameters.redirect_uri redirect_uri} must be provided here or in
	 * {@link ConfigParams.authorizationParams config}
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 *  URL to return to after login, overrides the Default is {@link express!Request.originalUrl Request.originalUrl}.
	 *  Must be on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`,
	 *  else the login returns to `baseURL`
	 */
	returnTo?: string;

	/**
	 *  Used by {@link ConfigParams.attemptSilentLogin} to swallow callback errors on silent login.
	 */
	silent?: boolean;
  }

  /**
   * Custom options to pass to logout.
   */
  interface LogoutOptions {
	/**
	 *  URL to returnTo after logout, overrides the Default in {@link ConfigParams.routes routes.postLogoutRedirect}.
	 *  Ignored unless it is on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`
	 */
	returnTo?: string;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };
  }

  interface CallbackOptions {
	/**
	 * This is useful to specify in addition to {@link ConfigParams.baseURL} when your app runs on multiple domains,
	 * it should match {@link LoginOptions.authorizationParams.redirect_uri}
	 */
	redirectUri?: string;

	/**
	 * Additional request body properties to be sent to the `token_endpoint.
	 */
	tokenEndpointParams?: TokenParameters;
  }

  /**
   * Custom options to configure Back-Channel Logout on your application.
   */
  interface BackchannelLogoutOptions<Req = Request_1> {
	/**
	 * Used to store Back-Channel Logout entries, you can specify a separate store
	 * for this or just reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * The store should have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore<Pick<SessionStorePayload, 'cookie'>>;

	/**
	 * On receipt of a Logout Token the SDK validates the token then by default stores 2 entries: one
	 * by the token's `sid` claim (if available) and one by the token's `sub` claim (if available).
	 *
	 * If a session subsequently shows up with either the same `sid` or `sub`, the user if forbidden access and
	 * their cookie is deleted.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogoutToken?: (decodedToken: object, config: ConfigParams) => Promise<void> | void;

	/**
	 * When {@link backchannelLogout} is enabled all requests that have a session
	 * will be checked for a previous Back-Channel logout. By default, this
	 * uses the `sub` and the `sid` (if available) from the session's ID token to look up a previous logout and
	 * logs the user out if one is found that came after the login.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	isLoggedOut?: false | ((req: Req, config: ConfigParams) => Promise<boolean> | boolean);

	/**
	 * When {@link backchannelLogout} is enabled, upon successful login the SDK keeps an earlier Back-Channel
	 * logout for the same `sub` or `sid` from ending the new login. Sessions from before the logout stay logged out.
	 * With a custom {@link isLoggedOut} the logout entries are removed.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogin?: false | ((req: Req, config: ConfigParams) => Promise<void> | void);

	/**
	 * For testing only - allows insecure JWT decoding without verification
	 */
	isInsecure?: boolean;
  }

  /**
   * Configuration parameters passed to the `auth()` middleware.
   *
   * {@link ConfigParams.issuerBaseURL issuerBaseURL}, {@link ConfigParams.baseURL baseURL}, {@link ConfigParams.clientID clientID}
   * and {@link ConfigParams.secret secret} are required but can be configured with environmental variables. {@link ConfigParams.clientSecret clientSecret} is not required but can also be configured this way.
   */
  interface ConfigParams<Req = Request_1, Res = Response_1> {
	/**
	 * REQUIRED. The secret(s) used to derive an encryption key for the user identity in a stateless session cookie,
	 * to sign the transient cookies used by the login callback and to sign the custom session store cookies if
	 * {@Link signSessionStoreCookie} is `true`. Use a single string key or array of keys. A secret must be at least 8 characters or bytes. Use at
	 * least 32, e.g. from `openssl rand -hex 32`: a shorter first secret logs a debug warning, and 32 will be required in the next
	 * major version. If an array of secrets is provided, only the first element will be used to sign or encrypt the values,
	 * while all the elements will be considered when decrypting or verifying the values.
	 */
	secret?: string | Uint8Array | Array<string | Uint8Array>;

	/**
	 * Object defining application session cookie attributes.
	 */
	session?: SessionConfigParams<Req>;

	/**
	 *  URL parameters used when redirecting users to the authorization server to log in.
	 *
	 *  If this property is not provided by your application, its default values will be:
	 *
	 * ```js
	 * {
	 *   response_type: 'id_token',
	 *   response_mode: 'form_post',
	 *   scope: 'openid profile email'
	 * }
	 * ```
	 *
	 * New values can be passed in to change what is returned from the authorization server depending on your specific scenario.
	 *
	 * For example, to receive an access token for an API, you could initialize like the sample below. Note that `response_mode` can be omitted because the OAuth2 default mode of `query` is fine:
	 *
	 * ```js
	 * app.use(
	 *   auth({
	 *     authorizationParams: {
	 *       response_type: 'code',
	 *       scope: 'openid profile email read:reports',
	 *       audience: 'https://your-api-identifier',
	 *     },
	 *   })
	 * );
	 * ```
	 *
	 * Additional custom parameters can be added as well:
	 *
	 * ```js
	 * app.use(auth({
	 *   authorizationParams: {
	 *     // Note: you need to provide required parameters if this object is set.
	 *     response_type: "id_token",
	 *     response_mode: "form_post",
	 *     scope: "openid profile email"
	 *    // Additional parameters
	 *    acr_value: "tenant:test-tenant",
	 *    custom_param: "custom-value"
	 *   }
	 * }));
	 * ```
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };

	/**
	 * REQUIRED. The root URL for the application router, eg https://localhost
	 *
	 * Note: In the event that the URL has a path at the end, the `auth` middleware
	 * will need to be bound relative to that path. I.e
	 *
	 * ```js
	 * app.use('/some/path', auth({
	 *  baseURL: "https://example.com/some/path"
	 *  [...]
	 * })
	 * ```
	 *
	 * Set to `autodetect` if trust proxy is enabled. Base URL will be built from headers `x-forwarded-proto` and `x-forwarded-host`
	 */
	baseURL?: string;

	/**
	 * REQUIRED. The Client ID for your application.
	 */
	clientID?: string;

	/**
	 * The Client Secret for your application.
	 * Required when requesting access tokens.
	 */
	clientSecret?: string;

	/**
	 * Integer value for the system clock's tolerance (leeway) in seconds for ID token verification.`
	 * Default is 60
	 */
	clockTolerance?: number;

	/**
	 * Throw a 401 error instead of triggering the login process for routes that require authentication.
	 * Default is `false`
	 */
	errorOnRequiredAuth?: boolean;

	/**
	 * Attempt silent login (`prompt: 'none'`) on the first unauthenticated route the user visits.
	 * For protected routes this can be useful if your Identity Provider does not default to
	 * `prompt: 'none'` and you'd like to attempt this before requiring the user to interact with a login prompt.
	 * For unprotected routes this can be useful if you want to check the user's logged in state on their IDP, to
	 * show them a login/logout button for example.
	 * Default is `false`
	 */
	attemptSilentLogin?: boolean;

	/**
	 * Function that returns an object with URL-safe state values for `res.oidc.login()`.
	 * Used for passing custom state parameters to your authorization server.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   getLoginState(req, options) {
	 *     return {
	 *       returnTo: options.returnTo || req.originalUrl,
	 *       customState: 'foo'
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	getLoginState?: (req: Req, options: LoginOptions) => Record<string, any> | Promise<Record<string, any>>;

	/**
	 * Function for custom callback handling after receiving and validating the ID Token and before redirecting.
	 * This can be used for handling token storage, making userinfo calls, claim validation, etc.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   afterCallback: async (req, res, session, decodedState) => {
	 *     const userProfile = await request(`${issuerBaseURL}/userinfo`);
	 *     return {
	 *       ...session,
	 *       userProfile // access using `req.appSession.userProfile`
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	afterCallback?: (
	  req: Req,
	  res: Res,
	  session: Session,
	  decodedState?: { [key: string]: any }
	) => Session | Record<string, any> | Promise<Session | Record<string, any>>;

	/**
	 * Array value of claims to remove from the ID token before storing the cookie session.
	 * Default is `['aud', 'iss', 'iat', 'exp', 'nbf', 'nonce', 'azp', 'auth_time', 's_hash', 'at_hash', 'c_hash' ]`
	 */
	identityClaimFilter?: string[];

	/**
	 * Boolean value to log the user out from the identity provider on application logout. Default is `false`
	 */
	idpLogout?: boolean;

	/**
	 * String value for the expected ID token algorithm. Default is 'RS256'
	 */
	idTokenSigningAlg?: string;

	/**
	 * Verify the signature of ID tokens from the token endpoint, at login and refresh, and of signed userinfo responses,
	 * with the keys at the issuer's `jwks_uri`. Issuer, audience, expiry and nonce are always validated.
	 * Not supported with `HS*` ID token algorithms. Default is `false`
	 */
	verifyIdTokenSignature?: boolean;

	/**
	 * REQUIRED. The root URL for the token issuer with no trailing slash.
	 */
	issuerBaseURL?: string;

	/**
	 * Set a fallback cookie with no SameSite attribute when response_mode is form_post.
	 * Default is true
	 */
	legacySameSiteCookie?: boolean;

	/**
	 * Require authentication for all routes.
	 */
	authRequired?: boolean;

	/**
	 * Perform a Pushed Authorization Request at the issuer's pushed_authorization_request_endpoint at login.
	 */
	pushedAuthorizationRequests?: boolean;

	/**
	 * Set to `true` to enable Back-Channel Logout in your application.
	 * This will set up a web hook on your app at {@link ConfigParams.routes routes.backchannelLogout}
	 * On receipt of a Logout Token the webhook will store the token, then on any
	 * subsequent requests, will check the store for a Logout Token that corresponds to the
	 * current session. If it finds one, it will log the user out.
	 *
	 * In order for this to work you need to specify a {@link ConfigParams.backchannelLogout.store},
	 * which can be any `express-session` compatible store, or you can
	 * reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * See: https://openid.net/specs/openid-connect-backchannel-1_0.html
	 */
	backchannelLogout?: boolean | BackchannelLogoutOptions<Req>;

	/**
	 * Configuration for the login, logout, callback and postLogoutRedirect routes.
	 */
	routes?: {
	  /**
	   * Relative path to application login.
	   */
	  login?: string | false;

	  /**
	   * Relative path to application logout.
	   */
	  logout?: string | false;

	  /**
	   * Either a relative path to the application or a valid URI to an external domain.
	   * This value must be registered on the authorization server.
	   * The user will be redirected to this after a logout has been performed.
	   */
	  postLogoutRedirect?: string;

	  /**
	   * Relative path to the application callback to process the response from the authorization server.
	   */
	  callback?: string | false;

	  /**
	   * Relative path to the application's Back-Channel Logout web hook.
	   */
	  backchannelLogout?: string;
	};

	/**
	 * Configuration parameters used for the transaction cookie.
	 */
	transactionCookie?: Pick<CookieConfigParams, 'sameSite'> & { name?: string };

	/**
	 * String value for the client's authentication method. Default is `none` when using response_type='id_token', `private_key_jwt` when using a `clientAssertionSigningKey`, otherwise `client_secret_basic`.
	 */
	clientAuthMethod?: string;

	/**
	 * Private key for use with 'private_key_jwt' clients.
	 *
	 * Can be a PEM:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----',
	 * }))
	 * ```
	 *
	 * Or JWK:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: {
	 *     kty: 'RSA',
	 *     n: 'u2fhZ...XIqhQ',
	 *     e: 'AQAB',
	 *     d: 'Cmvt9...g__Jw',
	 *     p: 'y5iuh...dIMwM',
	 *     q: '66Rex...IZcdc',
	 *     dp: 'GVGVc...La4a0',
	 *     dq: 'SyER8...Dnaes',
	 *     qi: 'JTtu5...P2HMw'
	 *   },
	 * }))
	 * ```
	 *
	 * Or KeyObject:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: crypto.createPrivateKey({ key: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----' }),
	 * }))
	 * ```
	 */
	clientAssertionSigningKey?: CryptoKey | KeyObject | JWK | string | Buffer;

	/**
	 * The algorithm to sign the client assertion JWT.
	 * Uses one of `token_endpoint_auth_signing_alg_values_supported` if not specified.
	 * If the Authorization Server discovery document does not list `token_endpoint_auth_signing_alg_values_supported`
	 * this property will be required.
	 */
	clientAssertionSigningAlg?: ClientAssertionSigningAlg | keyof typeof ClientAssertionSigningAlg;

	/**
	 * Additional request body properties to be sent to the `token_endpoint` during authorization code exchange or token refresh.
	 */
	tokenEndpointParams?: TokenParameters;

	/**
	 * Maximum time (in milliseconds) to wait before fetching the Identity Provider's Discovery document again. Default is 600000 (10 minutes).
	 */
	discoveryCacheMaxAge?: number;

	/**
	 * Timeout in milliseconds for requests to the issuer, at least 500. Default is 5000.
	 */
	httpTimeout?: number;

	/**
	 * Optional User-Agent header value for oidc client requests.
	 */
	httpUserAgent?: string;

	/**
	 * Allow insecure requests
	 */
	allowInsecureRequests?: boolean;

	/**
	 * Custom fetch method for requests to the issuer
	 */
	customFetch?: (...args: Parameters<typeof globalThis.fetch>) => ReturnType<typeof globalThis.fetch>;
  }

  /**
   * Per-middleware options for the `requiresAuth` family.
   */
  interface RequiresAuthOptions {
	/**
	 * Override {@link ConfigParams.errorOnRequiredAuth} for this middleware only:
	 * `true` fails an unauthenticated request with an `UnauthorizedError` (401)
	 * instead of triggering login, `false` triggers login even when the global
	 * option is `true`. Default: the global option.
	 */
	errorOnRequiredAuth?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: compare string values case
	 * insensitively. Numbers, booleans and null are still matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	ignoreCase?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: trim surrounding whitespace from
	 * string values before comparing. A space separated claim is then also split
	 * on runs of whitespace. Other types are matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	trim?: boolean;
  }

  /**
   * What a failed claim check was looking for, attached to `ForbiddenError#reason`.
   */
  interface ForbiddenReason {
	/**
	 * The checked claim.
	 */
	claim?: string;
	/**
	 * The expected claim value (`claimEquals`) or values (`claimIncludes`).
	 */
	expected?: unknown;
	/**
	 * The actual claim value, `undefined` when the claim is missing.
	 */
	actual?: unknown;
	[x: string]: unknown;
  }

  interface SessionHeaders {
	/**
	 * timestamp (in secs) when the session was created.
	 */
	iat: number;
	/**
	 * timestamp (in secs) when the session was last touched.
	 */
	uat: number;
	/**
	 * timestamp (in secs) when the session expires.
	 */
	exp: number;
  }

  interface SessionStorePayload<Data = Session> {
	header: SessionHeaders;

	/**
	 * The session data.
	 */
	data: Data;

	/**
	 * This makes it compatible with some `express-session` stores that use this
	 * to set their ttl.
	 */
	cookie: {
	  expires: number;
	  maxAge: number;
	};
  }

  interface SessionStore<Data = Session> {
	/**
	 * Gets the session from the store given a session ID and passes it to `callback`.
	 */
	get(sid: string, callback: (err: any, session?: SessionStorePayload<Data> | null) => void): void;
	get(sid: string): Promise<SessionStorePayload<Data> | null>;

	/**
	 * Upsert a session in the store given a session ID and `SessionData`
	 */
	set(sid: string, session: SessionStorePayload<Data>, callback?: (err?: any) => void): void;
	set(sid: string, session: SessionStorePayload<Data>): Promise<void>;

	/**
	 * Destroys the session with the given session ID.
	 */
	destroy(sid: string, callback?: (err?: any) => void): void;
	destroy(sid: string): Promise<void>;

	[key: string]: any;
  }

  /**
   * Configuration parameters used for the application session.
   */
  interface SessionConfigParams<Req = Request_1> {
	/**
	 * String value for the cookie name used for the internal session.
	 * This value must only include letters, numbers, and underscores.
	 * Default is `appSession`.
	 */
	name?: string;

	/**
	 * By default the session is stored in an encrypted cookie. But when the session
	 * gets too large it can bump up against the limits of cookie storage.
	 * In these instances you can use a custom session store. The store should
	 * have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore;

	/**
	 * A Function for generating a session id when using a custom session store.
	 * For full details see the documentation for express-session
	 * at [genid](https://github.com/expressjs/session/blob/master/README.md#genid).
	 *
	 * Be aware the default implementation is slightly different in this library as
	 * compared to the default session id generation used in express-session.
	 *
	 * **IMPORTANT** If you override this method you should be careful to generate
	 * unique IDs so your sessions do not conflict. Also, to reduce the ability
	 * to hijack a session by guessing the session ID, you must use a suitable
	 * cryptographically strong random value of sufficient size or sign the cookie
	 * by setting {@Link signSessionStoreCookie} to `true`.
	 */
	genid?: (req: Req) => Promise<string> | string;

	/**
	 * Sign the session store cookies to reduce the chance of collisions
	 * and reduce the ability to hijack a session by guessing the session ID.
	 *
	 * This is required if you override {@Link genid} and don't use a suitable
	 * cryptographically strong random value of sufficient size.
	 */
	signSessionStoreCookie?: boolean;

	/**
	 * If you enable {@Link signSessionStoreCookie} your existing sessions will
	 * be invalidated. You can use this flag to temporarily allow unsigned cookies
	 * while you sign your user's session cookies. For example:
	 *
	 * Set {@Link signSessionStoreCookie} to `true` and {@Link requireSignedSessionStoreCookie} to `false`.
	 * Wait for your {@Link rollingDuration} (default 1 day) or {@Link absoluteDuration} (default 1 week)
	 * to pass (which ever comes first). By this time all your sessions cookies will either be signed or
	 * have expired, then you can remove the {@Link requireSignedSessionStoreCookie} config option which
	 * will set it to `true`.
	 *
	 * Signed session store cookies will be mandatory in the next major release.
	 */
	requireSignedSessionStoreCookie?: boolean;

	/**
	 * If you want your session duration to be rolling, eg reset everytime the
	 * user is active on your site, set this to a `true`. If you want the session
	 * duration to be absolute, where the user is logged out a fixed time after login,
	 * regardless of activity, set this to `false`
	 * Default is `true`.
	 */
	rolling?: boolean;

	/**
	 * Integer value, in seconds, for application session rolling duration.
	 * The amount of time for which the user must be idle for then to be logged out.
	 * Default is 86400 seconds (1 day).
	 */
	rollingDuration?: number;

	/**
	 * Integer value, in seconds, for application absolute rolling duration.
	 * The amount of time after the user has logged in that they will be logged out.
	 * Set this to `false` if you don't want an absolute duration on your session.
	 * Default is 604800 seconds (7 days).
	 */
	absoluteDuration?: boolean | number;

	/**
	 * Configuration parameters used for the session cookie and transient cookies.
	 */
	cookie?: CookieConfigParams;
  }

  interface CookieConfigParams {
	/**
	 * Domain name for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `domain`
	 */
	domain?: string;

	/**
	 * Path for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `path`
	 */
	path?: string;

	/**
	 * Set to true to use a transient cookie (cookie without an explicit expiration).
	 * Default is `false`
	 */
	transient?: boolean;

	/**
	 * Flags the cookie to be accessible only by the web server.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `httponly`.
	 * Defaults to `true`.
	 */
	httpOnly?: boolean;

	/**
	 * Marks the cookie to be used over secure channels only.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `secure`.
	 * Defaults to the protocol of {@link ConfigParams.baseURL}, and to `true` when it is `autodetect`.
	 */
	secure?: boolean;

	/**
	 * Value of the SameSite Set-Cookie attribute.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `samesite`.
	 * Defaults to "Lax" but will be adjusted based on {@link AuthorizationParameters.response_type}.
	 * When setting to 'None' (uncommon), you should implement CSRF protection on your own routes
	 */
	sameSite?: boolean | 'lax' | 'strict' | 'none';
  }

  interface TokenParameters {
	[key: string]: unknown;
  }

  interface BearerAuthContext {
	/**
	 * The verified JWT claims.
	 */
	payload: JWTPayload;
	/**
	 * The verified JWT protected header.
	 */
	protectedHeader: JWTHeaderParameters;
	/**
	 * The raw bearer token as presented.
	 */
	token: string;
  }

  enum ClientAssertionSigningAlg {
	RS256 = 'RS256',
	RS384 = 'RS384',
	RS512 = 'RS512',
	PS256 = 'PS256',
	PS384 = 'PS384',
	PS512 = 'PS512',
	ES256 = 'ES256',
	ES256K = 'ES256K',
	ES384 = 'ES384',
	ES512 = 'ES512',
	EdDSA = 'EdDSA',
  }

  /**
   * Fetch API request handled by a Fetch based adapter, e.g. Hono. Hooks receive it in place of the Express request
   */
  interface OidcRequest_1 extends globalThis.Request {
	oidc: FetchContext;
	[x: symbol]: any;
  }

  /**
   * Configuration of the Fetch based adapters, e.g. Hono. Hooks receive the {@link OidcRequest} and, in place of the
   * Express response, the response state that collects the cookies to set
   */
  type FetchConfigParams_1 = ConfigParams<OidcRequest_1, FetchResponseState>;

  /**
   * Request as the session, guards and hooks see it, an Express request or an {@link OidcRequest}
   */
  interface OidcRequestState {
	oidc?: RequestContext;
	bearerAuth?: BearerAuthContext;
	url?: string;
	[x: symbol]: any;
  }

  /**
   * Sets and clears response cookies, an Express response or a `FetchResponseState`
   */
  interface CookieWriter {
	cookie(name: string, value: unknown, options?: Record<string, any>): unknown;
	clearCookie(name: string, options?: Record<string, any>): unknown;
  }

  /**
   * Per-request HTTP exchange that login, logout and callback work against, for Express or the Fetch API
   */
  interface HttpExchange {
	/** Request handed to hooks, carries the session */
	req: any;
	/** Response handed to hooks, sets cookies */
	res: any;
	method: string;
	/** Path and query of the request */
	originalUrl: string;
	query: Record<string, any>;
	/** URL encoded request body, if any */
	form(): Promise<Record<string, any> | undefined>;
	/** Protocol and host of the request, for an autodetected `baseURL` */
	origin(): string;
	acceptsHtml(): boolean;
	setHeader(name: string, value: string): void;
	/** Redirect, the Fetch API exchange resolves to the response */
	redirect(url: string): any;
	/** Answer with a status and an optional JSON body, the Fetch API exchange resolves to the response */
	reply(status: number, body?: object): any;
	/** Continue to the app, or fail with an error */
	next(err?: unknown): any;
  }

  /**
   * Access requirement of the `requiresAuth` family
   */
  interface Guard_1 {
	/** `true` when the request is not authenticated */
	requiresLogin(req: any): boolean;
	/** Error when the authenticated request is not authorized */
	authorize?: (req: any) => Error | void;
	options: RequiresAuthOptions;
  }

  /**
   * Options of the Fetch API `handler()`
   */
  interface FetchHandlerOptions_1 {
	/**
	 * Access requirement, from `requiresAuth()` or a claim check, or a function choosing one for the request, e.g. by path.
	 * Without one for a request {@link ConfigParams.authRequired} applies
	 */
	guard?: Guard_1 | ((request: globalThis.Request) => Guard_1 | undefined);
	/**
	 * Answer an error, e.g. a failed callback or a refused guard. By default errors with a `statusCode` are answered
	 * with it as JSON and other errors are thrown
	 */
	onError?: (err: any, request: globalThis.Request) => globalThis.Response | Promise<globalThis.Response>;
  }
	/**
	 * Auth context of a Fetch API request: the session, as `req.oidc` in Express, and the login, logout and callback
	 * actions, as `res.oidc` in Express. The actions resolve to the `Response` to answer with, or `undefined` when
	 * the request should continue to the app, e.g. when a silent login is not attempted
	 */
	export class FetchContext extends RequestContext {
		
		constructor(config: ConfigParams, ex: HttpExchange, transient: TransientCookieHandler);
		/**
		 * Whether an unauthenticated request to a protected route fails instead of starting a login
		 */
		get errorOnRequiredAuth(): boolean;
		/**
		 * Whether the request accepts an HTML response, i.e. comes from a browser that can be sent to login
		 */
		acceptsHtml(): boolean;
		/**
		 * Start a login at the issuer
		 * */
		login(options?: LoginOptions): Promise<Response | undefined>;
		/**
		 * End the session, and at the issuer when `idpLogout` is enabled
		 * */
		logout(options?: LogoutOptions): Promise<Response>;
		/**
		 * Complete a login when the issuer calls back
		 * */
		callback(options?: CallbackOptions): Promise<Response>;
		/**
		 * Answer a Back-Channel Logout request from the issuer
		 * */
		backchannelLogout(): Promise<Response>;
		/**
		 * Attempt a login without user interaction, once per browser session, for an anonymous request that accepts HTML.
		 * Resolves to `undefined` when no attempt is made
		 * */
		silentLogin(options?: LoginOptions): Promise<Response | undefined>;
		#private;
	}
	/**
	 * Express-session compatible session store base class, for callback based session stores.
	 *
	 * Session store factories that expect the express-session module can be instantiated
	 * with `auth`, which exposes this class as `auth.Store`.
	 * */
	export function Store(): void;
	export class Store {
	}
	export class OpenIDConnectError extends Error {
		/**
		 * Raised when the issuer answers the login with an OAuth error, e.g. `access_denied`
		 * 
		 */
		constructor(error: string, errorDescription?: string, errorUri?: string);
		error: string;
		error_description: string;
		error_uri: string;
		/** @type {Record<string, any> | undefined} verified login state, as returned by `getLoginState` */
		state: Record<string, any> | undefined;
		statusCode: number;
	}
	export class OpenIDConnectBadRequest extends Error {
		/**
		 * Raised when a request cannot be completed, e.g. a callback without a matching login transaction or a refresh without a refresh token
		 * */
		constructor(message: string);
		statusCode: number;
	}
	export class UnauthorizedError extends Error {
		/**
		 * @param headers response headers the error handler should apply, e.g. a `WWW-Authenticate` challenge
		 */
		constructor(msg: string, headers?: Record<string, string>);
		statusCode: number;
		headers: Record<string, string>;
	}
	export class ForbiddenError extends Error {
		/**
		 * Raised by the claim check middlewares when an authenticated request fails the claim check
		 * @param reason what failed, e.g. `{ claim, expected, actual }`
		 */
		constructor(msg: string, reason?: ForbiddenReason);
		statusCode: number;
		reason: ForbiddenReason;
	}
	export class ServiceUnavailableError extends Error {
		/**
		 * Raised when a request cannot be verified since the issuer is unavailable
		 * @param options e.g. the error that made the issuer unavailable as `cause`
		 */
		constructor(msg: string, options?: ErrorOptions);
		statusCode: number;
	}
	class RequestContext {
		
		constructor(config: ConfigParams, ex: HttpExchange);
		
		get session(): Session_1;
		get idToken(): string;
		get refreshToken(): string;
		get accessToken(): AccessToken;
		get idTokenClaims(): {
			[x: string]: import("oauth4webapi").JsonValue;
			iss: string;
			sub: string;
			aud: string | string[];
			iat: number;
			exp: number;
			nonce?: string;
			auth_time?: number;
			azp?: string;
			jti?: string;
			nbf?: number;
			cnf?: import("oauth4webapi").ConfirmationClaims;
		};
		get user(): {
			[x: string]: import("oauth4webapi").JsonValue;
			iss: string;
			sub: string;
			aud: string | string[];
			iat: number;
			exp: number;
			nonce?: string;
			auth_time?: number;
			azp?: string;
			jti?: string;
			nbf?: number;
			cnf?: import("oauth4webapi").ConfirmationClaims;
		};
		isAuthenticated(): boolean;
		fetchUserInfo(): Promise<import("oauth4webapi").UserInfoResponse>;
		#private;
	}
	/**
	 * Response headers and cookies collected while a Fetch API request is handled, to be applied to the response
	 * that the app returns. Hooks receive it in place of the Express response
	 */
	class FetchResponseState {
		/** Headers for the responses that login, logout and callback return */
		headers: Headers;
		/**
		 * `Set-Cookie` header values, in the order they were set
		 * */
		cookies: string[];
		/**
		 * Set a cookie
		 * 
		 */
		cookie(name: string, value: unknown, options?: Omit<import("cookie").SetCookie, "name" | "value">): void;
		/**
		 * Clear a cookie
		 * */
		clearCookie(name: string, options: Omit<import("cookie").SetCookie, "name" | "value">): void;
	}
	/**
	 * Handle the transaction cookie carried from login to callback
	 */
	class TransientCookieHandler {
		
		constructor(config: Partial<ConfigParams>);
		currentSigningKey: Buffer<ArrayBufferLike>;
		signingKeyStore: Buffer<ArrayBufferLike>[];
		
		sessionCookieConfig: Partial<CookieConfigParams>;
		legacySameSiteCookie: boolean;
		/**
		 * Set the transaction cookie
		 *
		 * @param res response cookie writer.
		 * @param value Cookie value
		 * @param {Object} opts Cookie options
		 * @return {Promise<string>} Cookie value that was set.
		 */
		setTransactionCookie(res: CookieWriter, value: string, opts?: {
			sameSite?: "lax" | "none" | "strict" | boolean;
			legacySameSiteCookie?: boolean;
		}): Promise<string>;
		/**
		 * Get the verified value of the transaction cookie
		 *
		 * @param req request carrying the parsed cookies.
		 *
		 * @return {Promise<string|undefined>} Cookie value or undefined if the cookie was not found or is invalid.
		 */
		getTransactionCookie(req: OidcRequestState): Promise<string | undefined>;
		/**
		 * Clear the transaction cookie from the browser
		 *
		 * @param res response cookie writer.
		 */
		clearTransactionCookie(res: CookieWriter): void;
		/**
		 * Clear a cookie from the browser
		 *
		 * @param name Cookie name
		 * @param res response cookie writer
		 * @param opts Optional SameSite and Secure cookie options for modern browsers
		 */
		deleteCookie(name: string, res: CookieWriter, opts?: any): void;
		#private;
	}
	class Session_1 {
		
		constructor(data: Record<string, any>, headers: Partial<SessionHeaders>);
		/**
		 * The access token issued by the authorization server.
		 * */
		access_token: string;
		/**
		 * The lifetime in seconds of the access token.
		 * For example, the value "3600" denotes that the access token will expire in one hour from the time the response was generated.
		 * */
		expires_in: number;
		/**
		 * The type of the token issued
		 * */
		token_type: string;
		/**
		 * The refresh token, which can be used to obtain new access tokens. To retrieve it add the scope "offline" to your access token request.
		 * */
		refresh_token: string;
		/**
		 * ID token
		 * */
		id_token: string;
		/**
		 * Decorations from hook functions
		 * */
		decorated: Record<string, any> | null;
		
		headers: Partial<SessionHeaders>;
		
		claims: Partial<import("openid-client").IDToken>;
		/**
		 * Expires at epoch seconds
		 * */
		expires_at: number;
		/**
		 * ID token subject
		 * */
		sub: string;
		/**
		 * ID token session ID
		 * */
		sid: string;
		/**
		 * Update session
		 * */
		update(session: Session_1): this;
		/**
		 * Decorate session
		 * */
		decorate(decorationData: Record<string, any>): void;
		/**
		 * Get ID token claims
		 * */
		getClaims(): { -readonly [P in keyof import("openid-client").IDToken]: import("openid-client").IDToken[P]; } | undefined;
		/**
		 * Get session headers
		 * */
		getSessionHeaders(): Partial<SessionHeaders>;
		/**
		 * Get session data
		 * */
		getSessionData(): Session;
		/**
		 * Check if session has expired
		 * @param rollingDuration expired according to rolling duration
		 * @param absoluteDuration expired according to absolute duration
		 */
		assertExpired(rollingDuration: number, absoluteDuration: number): void;
		
		[kClaims]: import("openid-client").IDToken;
	}
	const kClaims: unique symbol;
	class AccessToken {
		
		constructor(config: ConfigParams, ex: HttpExchange);
		/**
		 * Access token
		 */
		get access_token(): string;
		/**
		 * Token type
		 */
		get token_type(): string;
		/**
		 * Access token expires in seconds
		 */
		get expires_in(): number;
		isExpired(): boolean;
		/**
		 * Refresh access token
		 * */
		refresh({ tokenEndpointParams }?: Partial<CallbackOptions>): Promise<AccessToken>;
		toJSON(): {
			access_token: string;
			token_type: string;
			expires_in: number;
		};
		#private;
	}

	export {};
}

declare module '@aller/openid-connect/hono' {
	import type { Request as Request_1, Response as Response_1 } from 'express';
	import type { JWK, CryptoKey, JWTPayload, JWTHeaderParameters } from 'jose';
	import type { KeyObject } from 'node:crypto';
	/**
	 * @typedef {import('../types/types.d.ts').FetchConfigParams} FetchConfigParams configuration of `auth()`
	 * @typedef {import('../types/types.d.ts').OidcEnv} OidcEnv Hono environment with the auth context as `c.var.oidc`
	 * @typedef {import('../types/types.d.ts').OidcRequest} OidcRequest request that hooks and claim checks receive
	 */
	/**
	 * OpenID Connect authentication middleware for Hono: manages the session, answers the login, logout and callback
	 * routes, and protects the routes after it unless `authRequired` is `false`. The auth context is available as
	 * `c.var.oidc`. Errors, e.g. a failed callback or an `UnauthorizedError`, are thrown for `app.onError` to answer
	 * @param params configuration
	 * */
	export function auth(params?: Partial<FetchConfigParams_1>): import("hono").MiddlewareHandler<OidcEnv_1>;
	/**
	 * Require an authenticated end-user. Anonymous requests are sent to login, or rejected with an `UnauthorizedError` (401)
	 * @param requiresLoginCheck custom check returning `true` when login is required, or options
	 * 
	 */
	export function requiresAuth(requiresLoginCheck?: ((req: OidcRequest_1) => boolean) | RequiresAuthOptions, options?: RequiresAuthOptions): import("hono").MiddlewareHandler<OidcEnv_1, string, {}, Response>;
	/**
	 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
	 * 
	 */
	export function claimEquals(claim: string, expected: string | number | boolean | null, options?: RequiresAuthOptions): import("hono").MiddlewareHandler<OidcEnv_1, string, {}, Response>;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include every value. Pass options as the last argument.
	 * */
	export function claimIncludes(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): import("hono").MiddlewareHandler<OidcEnv_1, string, {}, Response>;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include at least one value. Pass options as the last argument.
	 * */
	export function claimIncludesAny(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): import("hono").MiddlewareHandler<OidcEnv_1, string, {}, Response>;
	/**
	 * Authorize an authenticated request with a custom check. Return a truthy value to allow
	 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
	 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
	 * 
	 */
	export function claimCheck(func: (req: OidcRequest_1, claims: IdTokenClaims) => unknown, options?: RequiresAuthOptions): import("hono").MiddlewareHandler<OidcEnv_1, string, {}, Response>;
	/**
	 * Attempt a login without user interaction, once per browser session, for anonymous requests that accept HTML
	 * */
	export function attemptSilentLogin(): import("hono").MiddlewareHandler<OidcEnv_1>;
	/**
	 * configuration of `auth()`
	 */
	export type FetchConfigParams = FetchConfigParams_1;
	/**
	 * Hono environment with the auth context as `c.var.oidc`
	 */
	export type OidcEnv = OidcEnv_1;
	/**
	 * request that hooks and claim checks receive
	 */
	export type OidcRequest = OidcRequest_1;
  /**
   * Authorization parameters for the OIDC authorization request.
   * These parameters are passed to the authorization endpoint.
   */
  interface AuthorizationParameters {
	/**
	 * The response type. Defaults to 'code' for authorization code flow.
	 */
	response_type?: 'code' | 'code id_token';
	/**
	 * The scope of the access request.
	 */
	scope?: string;
	/**
	 * The response mode for returning authorization response parameters.
	 */
	response_mode?: 'query' | 'form_post' | 'fragment';
	/**
	 * The redirect URI for the authorization response.
	 */
	redirect_uri?: string;
	/**
	 * The nonce value for replay protection.
	 */
	nonce?: string;
	/**
	 * The state value for CSRF protection.
	 */
	state?: string;
	/**
	 * The code challenge for PKCE.
	 */
	code_challenge?: string;
	/**
	 * The code challenge method for PKCE.
	 */
	code_challenge_method?: 'S256' | 'plain';
	/**
	 * Audience for the authorization request.
	 */
	audience?: string;
	/**
	 * ID Token `auth_time` claim value will be checked
	 * to be present and conform to this `maxAge` value. Use of this option is
	 * required if you sent a `max_age` parameter in the authorization request.
	 * Default is ClientMetadata.default_max_age and falls back to not
	 * checking the claim's value beyond it being a number when present.
	 */
	max_age?: number;
	/**
	 * Additional custom parameters.
	 */
	[key: string]: unknown;
  }

  /**
   * Claims from an ID Token.
   */
  interface IdTokenClaims {
	/**
	 * Issuer Identifier.
	 */
	iss?: string;
	/**
	 * Subject Identifier.
	 */
	sub?: string;
	/**
	 * Audience(s).
	 */
	aud?: string | string[];
	/**
	 * Expiration time.
	 */
	exp?: number;
	/**
	 * Issued at time.
	 */
	iat?: number;
	/**
	 * Time when authentication occurred.
	 */
	auth_time?: number;
	/**
	 * Nonce value.
	 */
	nonce?: string;
	/**
	 * Access Token hash value.
	 */
	at_hash?: string;
	/**
	 * Code hash value.
	 */
	c_hash?: string;
	/**
	 * Session ID.
	 */
	sid?: string;
	/**
	 * Additional claims.
	 */
	[key: string]: unknown;
  }

  /**
   * Session object
   */
  interface Session {
	/**
	 * Values stored in an authentication session
	 */
	id_token: string;
	access_token: string;
	refresh_token: string;
	token_type: string;
	expires_at: number;
	[key: string]: any;
	[key: symbol]: any;
  }

  /**
   * Custom options to pass to login.
   */
  interface LoginOptions {
	/**
	 * Override the default {@link ConfigParams.authorizationParams authorizationParams}, if also passing a custom callback
	 * route then  {@link AuthorizationParameters.redirect_uri redirect_uri} must be provided here or in
	 * {@link ConfigParams.authorizationParams config}
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 *  URL to return to after login, overrides the Default is {@link express!Request.originalUrl Request.originalUrl}.
	 *  Must be on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`,
	 *  else the login returns to `baseURL`
	 */
	returnTo?: string;

	/**
	 *  Used by {@link ConfigParams.attemptSilentLogin} to swallow callback errors on silent login.
	 */
	silent?: boolean;
  }

  /**
   * Custom options to pass to logout.
   */
  interface LogoutOptions {
	/**
	 *  URL to returnTo after logout, overrides the Default in {@link ConfigParams.routes routes.postLogoutRedirect}.
	 *  Ignored unless it is on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`
	 */
	returnTo?: string;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };
  }

  interface CallbackOptions {
	/**
	 * This is useful to specify in addition to {@link ConfigParams.baseURL} when your app runs on multiple domains,
	 * it should match {@link LoginOptions.authorizationParams.redirect_uri}
	 */
	redirectUri?: string;

	/**
	 * Additional request body properties to be sent to the `token_endpoint.
	 */
	tokenEndpointParams?: TokenParameters;
  }

  /**
   * Custom options to configure Back-Channel Logout on your application.
   */
  interface BackchannelLogoutOptions<Req = Request_1> {
	/**
	 * Used to store Back-Channel Logout entries, you can specify a separate store
	 * for this or just reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * The store should have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore<Pick<SessionStorePayload, 'cookie'>>;

	/**
	 * On receipt of a Logout Token the SDK validates the token then by default stores 2 entries: one
	 * by the token's `sid` claim (if available) and one by the token's `sub` claim (if available).
	 *
	 * If a session subsequently shows up with either the same `sid` or `sub`, the user if forbidden access and
	 * their cookie is deleted.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogoutToken?: (decodedToken: object, config: ConfigParams) => Promise<void> | void;

	/**
	 * When {@link backchannelLogout} is enabled all requests that have a session
	 * will be checked for a previous Back-Channel logout. By default, this
	 * uses the `sub` and the `sid` (if available) from the session's ID token to look up a previous logout and
	 * logs the user out if one is found that came after the login.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	isLoggedOut?: false | ((req: Req, config: ConfigParams) => Promise<boolean> | boolean);

	/**
	 * When {@link backchannelLogout} is enabled, upon successful login the SDK keeps an earlier Back-Channel
	 * logout for the same `sub` or `sid` from ending the new login. Sessions from before the logout stay logged out.
	 * With a custom {@link isLoggedOut} the logout entries are removed.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogin?: false | ((req: Req, config: ConfigParams) => Promise<void> | void);

	/**
	 * For testing only - allows insecure JWT decoding without verification
	 */
	isInsecure?: boolean;
  }

  /**
   * Configuration parameters passed to the `auth()` middleware.
   *
   * {@link ConfigParams.issuerBaseURL issuerBaseURL}, {@link ConfigParams.baseURL baseURL}, {@link ConfigParams.clientID clientID}
   * and {@link ConfigParams.secret secret} are required but can be configured with environmental variables. {@link ConfigParams.clientSecret clientSecret} is not required but can also be configured this way.
   */
  interface ConfigParams<Req = Request_1, Res = Response_1> {
	/**
	 * REQUIRED. The secret(s) used to derive an encryption key for the user identity in a stateless session cookie,
	 * to sign the transient cookies used by the login callback and to sign the custom session store cookies if
	 * {@Link signSessionStoreCookie} is `true`. Use a single string key or array of keys. A secret must be at least 8 characters or bytes. Use at
	 * least 32, e.g. from `openssl rand -hex 32`: a shorter first secret logs a debug warning, and 32 will be required in the next
	 * major version. If an array of secrets is provided, only the first element will be used to sign or encrypt the values,
	 * while all the elements will be considered when decrypting or verifying the values.
	 */
	secret?: string | Uint8Array | Array<string | Uint8Array>;

	/**
	 * Object defining application session cookie attributes.
	 */
	session?: SessionConfigParams<Req>;

	/**
	 *  URL parameters used when redirecting users to the authorization server to log in.
	 *
	 *  If this property is not provided by your application, its default values will be:
	 *
	 * ```js
	 * {
	 *   response_type: 'id_token',
	 *   response_mode: 'form_post',
	 *   scope: 'openid profile email'
	 * }
	 * ```
	 *
	 * New values can be passed in to change what is returned from the authorization server depending on your specific scenario.
	 *
	 * For example, to receive an access token for an API, you could initialize like the sample below. Note that `response_mode` can be omitted because the OAuth2 default mode of `query` is fine:
	 *
	 * ```js
	 * app.use(
	 *   auth({
	 *     authorizationParams: {
	 *       response_type: 'code',
	 *       scope: 'openid profile email read:reports',
	 *       audience: 'https://your-api-identifier',
	 *     },
	 *   })
	 * );
	 * ```
	 *
	 * Additional custom parameters can be added as well:
	 *
	 * ```js
	 * app.use(auth({
	 *   authorizationParams: {
	 *     // Note: you need to provide required parameters if this object is set.
	 *     response_type: "id_token",
	 *     response_mode: "form_post",
	 *     scope: "openid profile email"
	 *    // Additional parameters
	 *    acr_value: "tenant:test-tenant",
	 *    custom_param: "custom-value"
	 *   }
	 * }));
	 * ```
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };

	/**
	 * REQUIRED. The root URL for the application router, eg https://localhost
	 *
	 * Note: In the event that the URL has a path at the end, the `auth` middleware
	 * will need to be bound relative to that path. I.e
	 *
	 * ```js
	 * app.use('/some/path', auth({
	 *  baseURL: "https://example.com/some/path"
	 *  [...]
	 * })
	 * ```
	 *
	 * Set to `autodetect` if trust proxy is enabled. Base URL will be built from headers `x-forwarded-proto` and `x-forwarded-host`
	 */
	baseURL?: string;

	/**
	 * REQUIRED. The Client ID for your application.
	 */
	clientID?: string;

	/**
	 * The Client Secret for your application.
	 * Required when requesting access tokens.
	 */
	clientSecret?: string;

	/**
	 * Integer value for the system clock's tolerance (leeway) in seconds for ID token verification.`
	 * Default is 60
	 */
	clockTolerance?: number;

	/**
	 * Throw a 401 error instead of triggering the login process for routes that require authentication.
	 * Default is `false`
	 */
	errorOnRequiredAuth?: boolean;

	/**
	 * Attempt silent login (`prompt: 'none'`) on the first unauthenticated route the user visits.
	 * For protected routes this can be useful if your Identity Provider does not default to
	 * `prompt: 'none'` and you'd like to attempt this before requiring the user to interact with a login prompt.
	 * For unprotected routes this can be useful if you want to check the user's logged in state on their IDP, to
	 * show them a login/logout button for example.
	 * Default is `false`
	 */
	attemptSilentLogin?: boolean;

	/**
	 * Function that returns an object with URL-safe state values for `res.oidc.login()`.
	 * Used for passing custom state parameters to your authorization server.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   getLoginState(req, options) {
	 *     return {
	 *       returnTo: options.returnTo || req.originalUrl,
	 *       customState: 'foo'
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	getLoginState?: (req: Req, options: LoginOptions) => Record<string, any> | Promise<Record<string, any>>;

	/**
	 * Function for custom callback handling after receiving and validating the ID Token and before redirecting.
	 * This can be used for handling token storage, making userinfo calls, claim validation, etc.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   afterCallback: async (req, res, session, decodedState) => {
	 *     const userProfile = await request(`${issuerBaseURL}/userinfo`);
	 *     return {
	 *       ...session,
	 *       userProfile // access using `req.appSession.userProfile`
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	afterCallback?: (
	  req: Req,
	  res: Res,
	  session: Session,
	  decodedState?: { [key: string]: any }
	) => Session | Record<string, any> | Promise<Session | Record<string, any>>;

	/**
	 * Array value of claims to remove from the ID token before storing the cookie session.
	 * Default is `['aud', 'iss', 'iat', 'exp', 'nbf', 'nonce', 'azp', 'auth_time', 's_hash', 'at_hash', 'c_hash' ]`
	 */
	identityClaimFilter?: string[];

	/**
	 * Boolean value to log the user out from the identity provider on application logout. Default is `false`
	 */
	idpLogout?: boolean;

	/**
	 * String value for the expected ID token algorithm. Default is 'RS256'
	 */
	idTokenSigningAlg?: string;

	/**
	 * Verify the signature of ID tokens from the token endpoint, at login and refresh, and of signed userinfo responses,
	 * with the keys at the issuer's `jwks_uri`. Issuer, audience, expiry and nonce are always validated.
	 * Not supported with `HS*` ID token algorithms. Default is `false`
	 */
	verifyIdTokenSignature?: boolean;

	/**
	 * REQUIRED. The root URL for the token issuer with no trailing slash.
	 */
	issuerBaseURL?: string;

	/**
	 * Set a fallback cookie with no SameSite attribute when response_mode is form_post.
	 * Default is true
	 */
	legacySameSiteCookie?: boolean;

	/**
	 * Require authentication for all routes.
	 */
	authRequired?: boolean;

	/**
	 * Perform a Pushed Authorization Request at the issuer's pushed_authorization_request_endpoint at login.
	 */
	pushedAuthorizationRequests?: boolean;

	/**
	 * Set to `true` to enable Back-Channel Logout in your application.
	 * This will set up a web hook on your app at {@link ConfigParams.routes routes.backchannelLogout}
	 * On receipt of a Logout Token the webhook will store the token, then on any
	 * subsequent requests, will check the store for a Logout Token that corresponds to the
	 * current session. If it finds one, it will log the user out.
	 *
	 * In order for this to work you need to specify a {@link ConfigParams.backchannelLogout.store},
	 * which can be any `express-session` compatible store, or you can
	 * reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * See: https://openid.net/specs/openid-connect-backchannel-1_0.html
	 */
	backchannelLogout?: boolean | BackchannelLogoutOptions<Req>;

	/**
	 * Configuration for the login, logout, callback and postLogoutRedirect routes.
	 */
	routes?: {
	  /**
	   * Relative path to application login.
	   */
	  login?: string | false;

	  /**
	   * Relative path to application logout.
	   */
	  logout?: string | false;

	  /**
	   * Either a relative path to the application or a valid URI to an external domain.
	   * This value must be registered on the authorization server.
	   * The user will be redirected to this after a logout has been performed.
	   */
	  postLogoutRedirect?: string;

	  /**
	   * Relative path to the application callback to process the response from the authorization server.
	   */
	  callback?: string | false;

	  /**
	   * Relative path to the application's Back-Channel Logout web hook.
	   */
	  backchannelLogout?: string;
	};

	/**
	 * Configuration parameters used for the transaction cookie.
	 */
	transactionCookie?: Pick<CookieConfigParams, 'sameSite'> & { name?: string };

	/**
	 * String value for the client's authentication method. Default is `none` when using response_type='id_token', `private_key_jwt` when using a `clientAssertionSigningKey`, otherwise `client_secret_basic`.
	 */
	clientAuthMethod?: string;

	/**
	 * Private key for use with 'private_key_jwt' clients.
	 *
	 * Can be a PEM:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----',
	 * }))
	 * ```
	 *
	 * Or JWK:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: {
	 *     kty: 'RSA',
	 *     n: 'u2fhZ...XIqhQ',
	 *     e: 'AQAB',
	 *     d: 'Cmvt9...g__Jw',
	 *     p: 'y5iuh...dIMwM',
	 *     q: '66Rex...IZcdc',
	 *     dp: 'GVGVc...La4a0',
	 *     dq: 'SyER8...Dnaes',
	 *     qi: 'JTtu5...P2HMw'
	 *   },
	 * }))
	 * ```
	 *
	 * Or KeyObject:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: crypto.createPrivateKey({ key: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----' }),
	 * }))
	 * ```
	 */
	clientAssertionSigningKey?: CryptoKey | KeyObject | JWK | string | Buffer;

	/**
	 * The algorithm to sign the client assertion JWT.
	 * Uses one of `token_endpoint_auth_signing_alg_values_supported` if not specified.
	 * If the Authorization Server discovery document does not list `token_endpoint_auth_signing_alg_values_supported`
	 * this property will be required.
	 */
	clientAssertionSigningAlg?: ClientAssertionSigningAlg | keyof typeof ClientAssertionSigningAlg;

	/**
	 * Additional request body properties to be sent to the `token_endpoint` during authorization code exchange or token refresh.
	 */
	tokenEndpointParams?: TokenParameters;

	/**
	 * Maximum time (in milliseconds) to wait before fetching the Identity Provider's Discovery document again. Default is 600000 (10 minutes).
	 */
	discoveryCacheMaxAge?: number;

	/**
	 * Timeout in milliseconds for requests to the issuer, at least 500. Default is 5000.
	 */
	httpTimeout?: number;

	/**
	 * Optional User-Agent header value for oidc client requests.
	 */
	httpUserAgent?: string;

	/**
	 * Allow insecure requests
	 */
	allowInsecureRequests?: boolean;

	/**
	 * Custom fetch method for requests to the issuer
	 */
	customFetch?: (...args: Parameters<typeof globalThis.fetch>) => ReturnType<typeof globalThis.fetch>;
  }

  /**
   * Per-middleware options for the `requiresAuth` family.
   */
  interface RequiresAuthOptions {
	/**
	 * Override {@link ConfigParams.errorOnRequiredAuth} for this middleware only:
	 * `true` fails an unauthenticated request with an `UnauthorizedError` (401)
	 * instead of triggering login, `false` triggers login even when the global
	 * option is `true`. Default: the global option.
	 */
	errorOnRequiredAuth?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: compare string values case
	 * insensitively. Numbers, booleans and null are still matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	ignoreCase?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: trim surrounding whitespace from
	 * string values before comparing. A space separated claim is then also split
	 * on runs of whitespace. Other types are matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	trim?: boolean;
  }

  /**
   * What a failed claim check was looking for, attached to `ForbiddenError#reason`.
   */
  interface ForbiddenReason {
	/**
	 * The checked claim.
	 */
	claim?: string;
	/**
	 * The expected claim value (`claimEquals`) or values (`claimIncludes`).
	 */
	expected?: unknown;
	/**
	 * The actual claim value, `undefined` when the claim is missing.
	 */
	actual?: unknown;
	[x: string]: unknown;
  }

  interface SessionHeaders {
	/**
	 * timestamp (in secs) when the session was created.
	 */
	iat: number;
	/**
	 * timestamp (in secs) when the session was last touched.
	 */
	uat: number;
	/**
	 * timestamp (in secs) when the session expires.
	 */
	exp: number;
  }

  interface SessionStorePayload<Data = Session> {
	header: SessionHeaders;

	/**
	 * The session data.
	 */
	data: Data;

	/**
	 * This makes it compatible with some `express-session` stores that use this
	 * to set their ttl.
	 */
	cookie: {
	  expires: number;
	  maxAge: number;
	};
  }

  interface SessionStore<Data = Session> {
	/**
	 * Gets the session from the store given a session ID and passes it to `callback`.
	 */
	get(sid: string, callback: (err: any, session?: SessionStorePayload<Data> | null) => void): void;
	get(sid: string): Promise<SessionStorePayload<Data> | null>;

	/**
	 * Upsert a session in the store given a session ID and `SessionData`
	 */
	set(sid: string, session: SessionStorePayload<Data>, callback?: (err?: any) => void): void;
	set(sid: string, session: SessionStorePayload<Data>): Promise<void>;

	/**
	 * Destroys the session with the given session ID.
	 */
	destroy(sid: string, callback?: (err?: any) => void): void;
	destroy(sid: string): Promise<void>;

	[key: string]: any;
  }

  /**
   * Configuration parameters used for the application session.
   */
  interface SessionConfigParams<Req = Request_1> {
	/**
	 * String value for the cookie name used for the internal session.
	 * This value must only include letters, numbers, and underscores.
	 * Default is `appSession`.
	 */
	name?: string;

	/**
	 * By default the session is stored in an encrypted cookie. But when the session
	 * gets too large it can bump up against the limits of cookie storage.
	 * In these instances you can use a custom session store. The store should
	 * have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore;

	/**
	 * A Function for generating a session id when using a custom session store.
	 * For full details see the documentation for express-session
	 * at [genid](https://github.com/expressjs/session/blob/master/README.md#genid).
	 *
	 * Be aware the default implementation is slightly different in this library as
	 * compared to the default session id generation used in express-session.
	 *
	 * **IMPORTANT** If you override this method you should be careful to generate
	 * unique IDs so your sessions do not conflict. Also, to reduce the ability
	 * to hijack a session by guessing the session ID, you must use a suitable
	 * cryptographically strong random value of sufficient size or sign the cookie
	 * by setting {@Link signSessionStoreCookie} to `true`.
	 */
	genid?: (req: Req) => Promise<string> | string;

	/**
	 * Sign the session store cookies to reduce the chance of collisions
	 * and reduce the ability to hijack a session by guessing the session ID.
	 *
	 * This is required if you override {@Link genid} and don't use a suitable
	 * cryptographically strong random value of sufficient size.
	 */
	signSessionStoreCookie?: boolean;

	/**
	 * If you enable {@Link signSessionStoreCookie} your existing sessions will
	 * be invalidated. You can use this flag to temporarily allow unsigned cookies
	 * while you sign your user's session cookies. For example:
	 *
	 * Set {@Link signSessionStoreCookie} to `true` and {@Link requireSignedSessionStoreCookie} to `false`.
	 * Wait for your {@Link rollingDuration} (default 1 day) or {@Link absoluteDuration} (default 1 week)
	 * to pass (which ever comes first). By this time all your sessions cookies will either be signed or
	 * have expired, then you can remove the {@Link requireSignedSessionStoreCookie} config option which
	 * will set it to `true`.
	 *
	 * Signed session store cookies will be mandatory in the next major release.
	 */
	requireSignedSessionStoreCookie?: boolean;

	/**
	 * If you want your session duration to be rolling, eg reset everytime the
	 * user is active on your site, set this to a `true`. If you want the session
	 * duration to be absolute, where the user is logged out a fixed time after login,
	 * regardless of activity, set this to `false`
	 * Default is `true`.
	 */
	rolling?: boolean;

	/**
	 * Integer value, in seconds, for application session rolling duration.
	 * The amount of time for which the user must be idle for then to be logged out.
	 * Default is 86400 seconds (1 day).
	 */
	rollingDuration?: number;

	/**
	 * Integer value, in seconds, for application absolute rolling duration.
	 * The amount of time after the user has logged in that they will be logged out.
	 * Set this to `false` if you don't want an absolute duration on your session.
	 * Default is 604800 seconds (7 days).
	 */
	absoluteDuration?: boolean | number;

	/**
	 * Configuration parameters used for the session cookie and transient cookies.
	 */
	cookie?: CookieConfigParams;
  }

  interface CookieConfigParams {
	/**
	 * Domain name for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `domain`
	 */
	domain?: string;

	/**
	 * Path for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `path`
	 */
	path?: string;

	/**
	 * Set to true to use a transient cookie (cookie without an explicit expiration).
	 * Default is `false`
	 */
	transient?: boolean;

	/**
	 * Flags the cookie to be accessible only by the web server.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `httponly`.
	 * Defaults to `true`.
	 */
	httpOnly?: boolean;

	/**
	 * Marks the cookie to be used over secure channels only.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `secure`.
	 * Defaults to the protocol of {@link ConfigParams.baseURL}, and to `true` when it is `autodetect`.
	 */
	secure?: boolean;

	/**
	 * Value of the SameSite Set-Cookie attribute.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `samesite`.
	 * Defaults to "Lax" but will be adjusted based on {@link AuthorizationParameters.response_type}.
	 * When setting to 'None' (uncommon), you should implement CSRF protection on your own routes
	 */
	sameSite?: boolean | 'lax' | 'strict' | 'none';
  }

  interface TokenParameters {
	[key: string]: unknown;
  }

  interface BearerAuthContext {
	/**
	 * The verified JWT claims.
	 */
	payload: JWTPayload;
	/**
	 * The verified JWT protected header.
	 */
	protectedHeader: JWTHeaderParameters;
	/**
	 * The raw bearer token as presented.
	 */
	token: string;
  }

  enum ClientAssertionSigningAlg {
	RS256 = 'RS256',
	RS384 = 'RS384',
	RS512 = 'RS512',
	PS256 = 'PS256',
	PS384 = 'PS384',
	PS512 = 'PS512',
	ES256 = 'ES256',
	ES256K = 'ES256K',
	ES384 = 'ES384',
	ES512 = 'ES512',
	EdDSA = 'EdDSA',
  }

  /**
   * Fetch API request handled by a Fetch based adapter, e.g. Hono. Hooks receive it in place of the Express request
   */
  interface OidcRequest_1 extends globalThis.Request {
	oidc: FetchContext;
	[x: symbol]: any;
  }

  /**
   * Configuration of the Fetch based adapters, e.g. Hono. Hooks receive the {@link OidcRequest} and, in place of the
   * Express response, the response state that collects the cookies to set
   */
  type FetchConfigParams_1 = ConfigParams<OidcRequest_1, FetchResponseState>;

  /**
   * Hono environment of the routes after the `auth()` middleware, the auth context is `c.var.oidc`
   */
  interface OidcEnv_1 {
	Variables: {
	  oidc: FetchContext;
	};
  }

  /**
   * Request as the session, guards and hooks see it, an Express request or an {@link OidcRequest}
   */
  interface OidcRequestState {
	oidc?: RequestContext;
	bearerAuth?: BearerAuthContext;
	url?: string;
	[x: symbol]: any;
  }

  /**
   * Sets and clears response cookies, an Express response or a `FetchResponseState`
   */
  interface CookieWriter {
	cookie(name: string, value: unknown, options?: Record<string, any>): unknown;
	clearCookie(name: string, options?: Record<string, any>): unknown;
  }

  /**
   * Per-request HTTP exchange that login, logout and callback work against, for Express or the Fetch API
   */
  interface HttpExchange {
	/** Request handed to hooks, carries the session */
	req: any;
	/** Response handed to hooks, sets cookies */
	res: any;
	method: string;
	/** Path and query of the request */
	originalUrl: string;
	query: Record<string, any>;
	/** URL encoded request body, if any */
	form(): Promise<Record<string, any> | undefined>;
	/** Protocol and host of the request, for an autodetected `baseURL` */
	origin(): string;
	acceptsHtml(): boolean;
	setHeader(name: string, value: string): void;
	/** Redirect, the Fetch API exchange resolves to the response */
	redirect(url: string): any;
	/** Answer with a status and an optional JSON body, the Fetch API exchange resolves to the response */
	reply(status: number, body?: object): any;
	/** Continue to the app, or fail with an error */
	next(err?: unknown): any;
  }
	/**
	 * Auth context of a Fetch API request: the session, as `req.oidc` in Express, and the login, logout and callback
	 * actions, as `res.oidc` in Express. The actions resolve to the `Response` to answer with, or `undefined` when
	 * the request should continue to the app, e.g. when a silent login is not attempted
	 */
	export class FetchContext extends RequestContext {
		
		constructor(config: ConfigParams, ex: HttpExchange, transient: TransientCookieHandler);
		/**
		 * Whether an unauthenticated request to a protected route fails instead of starting a login
		 */
		get errorOnRequiredAuth(): boolean;
		/**
		 * Whether the request accepts an HTML response, i.e. comes from a browser that can be sent to login
		 */
		acceptsHtml(): boolean;
		/**
		 * Start a login at the issuer
		 * */
		login(options?: LoginOptions): Promise<Response | undefined>;
		/**
		 * End the session, and at the issuer when `idpLogout` is enabled
		 * */
		logout(options?: LogoutOptions): Promise<Response>;
		/**
		 * Complete a login when the issuer calls back
		 * */
		callback(options?: CallbackOptions): Promise<Response>;
		/**
		 * Answer a Back-Channel Logout request from the issuer
		 * */
		backchannelLogout(): Promise<Response>;
		/**
		 * Attempt a login without user interaction, once per browser session, for an anonymous request that accepts HTML.
		 * Resolves to `undefined` when no attempt is made
		 * */
		silentLogin(options?: LoginOptions): Promise<Response | undefined>;
		#private;
	}
	/**
	 * Express-session compatible session store base class, for callback based session stores.
	 *
	 * Session store factories that expect the express-session module can be instantiated
	 * with `auth`, which exposes this class as `auth.Store`.
	 * */
	export function Store(): void;
	export class Store {
	}
	export class OpenIDConnectError extends Error {
		/**
		 * Raised when the issuer answers the login with an OAuth error, e.g. `access_denied`
		 * 
		 */
		constructor(error: string, errorDescription?: string, errorUri?: string);
		error: string;
		error_description: string;
		error_uri: string;
		/** @type {Record<string, any> | undefined} verified login state, as returned by `getLoginState` */
		state: Record<string, any> | undefined;
		statusCode: number;
	}
	export class OpenIDConnectBadRequest extends Error {
		/**
		 * Raised when a request cannot be completed, e.g. a callback without a matching login transaction or a refresh without a refresh token
		 * */
		constructor(message: string);
		statusCode: number;
	}
	export class UnauthorizedError extends Error {
		/**
		 * @param headers response headers the error handler should apply, e.g. a `WWW-Authenticate` challenge
		 */
		constructor(msg: string, headers?: Record<string, string>);
		statusCode: number;
		headers: Record<string, string>;
	}
	export class ForbiddenError extends Error {
		/**
		 * Raised by the claim check middlewares when an authenticated request fails the claim check
		 * @param reason what failed, e.g. `{ claim, expected, actual }`
		 */
		constructor(msg: string, reason?: ForbiddenReason);
		statusCode: number;
		reason: ForbiddenReason;
	}
	export class ServiceUnavailableError extends Error {
		/**
		 * Raised when a request cannot be verified since the issuer is unavailable
		 * @param options e.g. the error that made the issuer unavailable as `cause`
		 */
		constructor(msg: string, options?: ErrorOptions);
		statusCode: number;
	}
	class RequestContext {
		
		constructor(config: ConfigParams, ex: HttpExchange);
		
		get session(): Session_1;
		get idToken(): string;
		get refreshToken(): string;
		get accessToken(): AccessToken;
		get idTokenClaims(): {
			[x: string]: import("oauth4webapi").JsonValue;
			iss: string;
			sub: string;
			aud: string | string[];
			iat: number;
			exp: number;
			nonce?: string;
			auth_time?: number;
			azp?: string;
			jti?: string;
			nbf?: number;
			cnf?: import("oauth4webapi").ConfirmationClaims;
		};
		get user(): {
			[x: string]: import("oauth4webapi").JsonValue;
			iss: string;
			sub: string;
			aud: string | string[];
			iat: number;
			exp: number;
			nonce?: string;
			auth_time?: number;
			azp?: string;
			jti?: string;
			nbf?: number;
			cnf?: import("oauth4webapi").ConfirmationClaims;
		};
		isAuthenticated(): boolean;
		fetchUserInfo(): Promise<import("oauth4webapi").UserInfoResponse>;
		#private;
	}
	/**
	 * Response headers and cookies collected while a Fetch API request is handled, to be applied to the response
	 * that the app returns. Hooks receive it in place of the Express response
	 */
	class FetchResponseState {
		/** Headers for the responses that login, logout and callback return */
		headers: Headers;
		/**
		 * `Set-Cookie` header values, in the order they were set
		 * */
		cookies: string[];
		/**
		 * Set a cookie
		 * 
		 */
		cookie(name: string, value: unknown, options?: Omit<import("cookie").SetCookie, "name" | "value">): void;
		/**
		 * Clear a cookie
		 * */
		clearCookie(name: string, options: Omit<import("cookie").SetCookie, "name" | "value">): void;
	}
	/**
	 * Handle the transaction cookie carried from login to callback
	 */
	class TransientCookieHandler {
		
		constructor(config: Partial<ConfigParams>);
		currentSigningKey: Buffer<ArrayBufferLike>;
		signingKeyStore: Buffer<ArrayBufferLike>[];
		
		sessionCookieConfig: Partial<CookieConfigParams>;
		legacySameSiteCookie: boolean;
		/**
		 * Set the transaction cookie
		 *
		 * @param res response cookie writer.
		 * @param value Cookie value
		 * @param {Object} opts Cookie options
		 * @return {Promise<string>} Cookie value that was set.
		 */
		setTransactionCookie(res: CookieWriter, value: string, opts?: {
			sameSite?: "lax" | "none" | "strict" | boolean;
			legacySameSiteCookie?: boolean;
		}): Promise<string>;
		/**
		 * Get the verified value of the transaction cookie
		 *
		 * @param req request carrying the parsed cookies.
		 *
		 * @return {Promise<string|undefined>} Cookie value or undefined if the cookie was not found or is invalid.
		 */
		getTransactionCookie(req: OidcRequestState): Promise<string | undefined>;
		/**
		 * Clear the transaction cookie from the browser
		 *
		 * @param res response cookie writer.
		 */
		clearTransactionCookie(res: CookieWriter): void;
		/**
		 * Clear a cookie from the browser
		 *
		 * @param name Cookie name
		 * @param res response cookie writer
		 * @param opts Optional SameSite and Secure cookie options for modern browsers
		 */
		deleteCookie(name: string, res: CookieWriter, opts?: any): void;
		#private;
	}
	class Session_1 {
		
		constructor(data: Record<string, any>, headers: Partial<SessionHeaders>);
		/**
		 * The access token issued by the authorization server.
		 * */
		access_token: string;
		/**
		 * The lifetime in seconds of the access token.
		 * For example, the value "3600" denotes that the access token will expire in one hour from the time the response was generated.
		 * */
		expires_in: number;
		/**
		 * The type of the token issued
		 * */
		token_type: string;
		/**
		 * The refresh token, which can be used to obtain new access tokens. To retrieve it add the scope "offline" to your access token request.
		 * */
		refresh_token: string;
		/**
		 * ID token
		 * */
		id_token: string;
		/**
		 * Decorations from hook functions
		 * */
		decorated: Record<string, any> | null;
		
		headers: Partial<SessionHeaders>;
		
		claims: Partial<import("openid-client").IDToken>;
		/**
		 * Expires at epoch seconds
		 * */
		expires_at: number;
		/**
		 * ID token subject
		 * */
		sub: string;
		/**
		 * ID token session ID
		 * */
		sid: string;
		/**
		 * Update session
		 * */
		update(session: Session_1): this;
		/**
		 * Decorate session
		 * */
		decorate(decorationData: Record<string, any>): void;
		/**
		 * Get ID token claims
		 * */
		getClaims(): { -readonly [P in keyof import("openid-client").IDToken]: import("openid-client").IDToken[P]; } | undefined;
		/**
		 * Get session headers
		 * */
		getSessionHeaders(): Partial<SessionHeaders>;
		/**
		 * Get session data
		 * */
		getSessionData(): Session;
		/**
		 * Check if session has expired
		 * @param rollingDuration expired according to rolling duration
		 * @param absoluteDuration expired according to absolute duration
		 */
		assertExpired(rollingDuration: number, absoluteDuration: number): void;
		
		[kClaims]: import("openid-client").IDToken;
	}
	const kClaims: unique symbol;
	class AccessToken {
		
		constructor(config: ConfigParams, ex: HttpExchange);
		/**
		 * Access token
		 */
		get access_token(): string;
		/**
		 * Token type
		 */
		get token_type(): string;
		/**
		 * Access token expires in seconds
		 */
		get expires_in(): number;
		isExpired(): boolean;
		/**
		 * Refresh access token
		 * */
		refresh({ tokenEndpointParams }?: Partial<CallbackOptions>): Promise<AccessToken>;
		toJSON(): {
			access_token: string;
			token_type: string;
			expires_in: number;
		};
		#private;
	}

	export {};
}

declare module '@aller/openid-connect/next' {
	import type { Request as Request_1, Response as Response_1 } from 'express';
	import type { JWK, CryptoKey, JWTPayload, JWTHeaderParameters } from 'jose';
	import type { KeyObject } from 'node:crypto';
	/**
	 * @typedef {import('../types/types.d.ts').FetchConfigParams} FetchConfigParams configuration of `auth()`
	 * @typedef {import('../types/types.d.ts').OidcRequest} OidcRequest request that hooks and claim checks receive
	 * @typedef {import('../types/types.d.ts').Guard} Guard access requirement from `requiresAuth()` and the claim checks
	 * @typedef {import('../types/types.d.ts').NextHandlerOptions} NextHandlerOptions options of `proxy()` and `withAuth()`
	 */
	/**
	 * OpenID Connect auth for the Next.js App Router. Create it once, e.g. in `lib/auth.js`, and use it in `proxy.js`,
	 * which answers the login, logout and callback routes and protects pages, in Route Handlers with `withAuth()`, and
	 * in Server Components with `getContext()`
	 * @param params configuration
	 */
	export function auth(params?: Partial<FetchConfigParams>): NextOidc;
	export class NextOidc {
		/**
		 * @param params configuration
		 */
		constructor(params?: Partial<FetchConfigParams>);
		/**
		 * Next.js proxy: answers the auth routes, enforces the guard, or `authRequired`, and renews the session cookie.
		 * Pages and Route Handlers of the same request see the renewed session cookies
		 * */
		proxy(request: Request, options?: NextHandlerOptions): Promise<Response>;
		/**
		 * Wrap a Route Handler: the auth context is passed as `oidc` in its second argument, the guard is enforced and
		 * changes to the session, e.g. a refreshed access token, are saved
		 * @template {Record<string, any>} [Context=Record<string, any>] the second argument that Next.js passes, e.g. `{ params }`
		 * */
		withAuth<Context extends Record<string, any> = Record<string, any>>(handler: (request: Request, context: Context & {
			oidc: FetchContext;
		}) => Response | Promise<Response>, options?: NextHandlerOptions): (request: Request, context?: Context) => Promise<Response>;
		/**
		 * Auth context for a Server Component or a Server Action, from the request headers, e.g. `await headers()`
		 * from `next/headers`. Changes to the session are not saved, change it in a Route Handler with `withAuth()`
		 * @param headers request headers
		 * */
		getContext(headers: Headers): Promise<FetchContext>;
		#private;
	}
	/**
	 * configuration of `auth()`
	 */
	export type FetchConfigParams = FetchConfigParams_1;
	/**
	 * request that hooks and claim checks receive
	 */
	export type OidcRequest = OidcRequest_1;
	/**
	 * access requirement from `requiresAuth()` and the claim checks
	 */
	export type Guard = Guard_1;
	/**
	 * options of `proxy()` and `withAuth()`
	 */
	export type NextHandlerOptions = NextHandlerOptions_1;
	/**
	 * Auth context of a Fetch API request: the session, as `req.oidc` in Express, and the login, logout and callback
	 * actions, as `res.oidc` in Express. The actions resolve to the `Response` to answer with, or `undefined` when
	 * the request should continue to the app, e.g. when a silent login is not attempted
	 */
	export class FetchContext extends RequestContext {
		
		constructor(config: ConfigParams, ex: HttpExchange, transient: TransientCookieHandler);
		/**
		 * Whether an unauthenticated request to a protected route fails instead of starting a login
		 */
		get errorOnRequiredAuth(): boolean;
		/**
		 * Whether the request accepts an HTML response, i.e. comes from a browser that can be sent to login
		 */
		acceptsHtml(): boolean;
		/**
		 * Start a login at the issuer
		 * */
		login(options?: LoginOptions): Promise<Response | undefined>;
		/**
		 * End the session, and at the issuer when `idpLogout` is enabled
		 * */
		logout(options?: LogoutOptions): Promise<Response>;
		/**
		 * Complete a login when the issuer calls back
		 * */
		callback(options?: CallbackOptions): Promise<Response>;
		/**
		 * Answer a Back-Channel Logout request from the issuer
		 * */
		backchannelLogout(): Promise<Response>;
		/**
		 * Attempt a login without user interaction, once per browser session, for an anonymous request that accepts HTML.
		 * Resolves to `undefined` when no attempt is made
		 * */
		silentLogin(options?: LoginOptions): Promise<Response | undefined>;
		#private;
	}
	/**
	 * Express-session compatible session store base class, for callback based session stores.
	 *
	 * Session store factories that expect the express-session module can be instantiated
	 * with `auth`, which exposes this class as `auth.Store`.
	 * */
	export function Store(): void;
	export class Store {
	}
  /**
   * Authorization parameters for the OIDC authorization request.
   * These parameters are passed to the authorization endpoint.
   */
  interface AuthorizationParameters {
	/**
	 * The response type. Defaults to 'code' for authorization code flow.
	 */
	response_type?: 'code' | 'code id_token';
	/**
	 * The scope of the access request.
	 */
	scope?: string;
	/**
	 * The response mode for returning authorization response parameters.
	 */
	response_mode?: 'query' | 'form_post' | 'fragment';
	/**
	 * The redirect URI for the authorization response.
	 */
	redirect_uri?: string;
	/**
	 * The nonce value for replay protection.
	 */
	nonce?: string;
	/**
	 * The state value for CSRF protection.
	 */
	state?: string;
	/**
	 * The code challenge for PKCE.
	 */
	code_challenge?: string;
	/**
	 * The code challenge method for PKCE.
	 */
	code_challenge_method?: 'S256' | 'plain';
	/**
	 * Audience for the authorization request.
	 */
	audience?: string;
	/**
	 * ID Token `auth_time` claim value will be checked
	 * to be present and conform to this `maxAge` value. Use of this option is
	 * required if you sent a `max_age` parameter in the authorization request.
	 * Default is ClientMetadata.default_max_age and falls back to not
	 * checking the claim's value beyond it being a number when present.
	 */
	max_age?: number;
	/**
	 * Additional custom parameters.
	 */
	[key: string]: unknown;
  }

  /**
   * Claims from an ID Token.
   */
  interface IdTokenClaims {
	/**
	 * Issuer Identifier.
	 */
	iss?: string;
	/**
	 * Subject Identifier.
	 */
	sub?: string;
	/**
	 * Audience(s).
	 */
	aud?: string | string[];
	/**
	 * Expiration time.
	 */
	exp?: number;
	/**
	 * Issued at time.
	 */
	iat?: number;
	/**
	 * Time when authentication occurred.
	 */
	auth_time?: number;
	/**
	 * Nonce value.
	 */
	nonce?: string;
	/**
	 * Access Token hash value.
	 */
	at_hash?: string;
	/**
	 * Code hash value.
	 */
	c_hash?: string;
	/**
	 * Session ID.
	 */
	sid?: string;
	/**
	 * Additional claims.
	 */
	[key: string]: unknown;
  }

  /**
   * Session object
   */
  interface Session {
	/**
	 * Values stored in an authentication session
	 */
	id_token: string;
	access_token: string;
	refresh_token: string;
	token_type: string;
	expires_at: number;
	[key: string]: any;
	[key: symbol]: any;
  }

  /**
   * Custom options to pass to login.
   */
  interface LoginOptions {
	/**
	 * Override the default {@link ConfigParams.authorizationParams authorizationParams}, if also passing a custom callback
	 * route then  {@link AuthorizationParameters.redirect_uri redirect_uri} must be provided here or in
	 * {@link ConfigParams.authorizationParams config}
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 *  URL to return to after login, overrides the Default is {@link express!Request.originalUrl Request.originalUrl}.
	 *  Must be on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`,
	 *  else the login returns to `baseURL`
	 */
	returnTo?: string;

	/**
	 *  Used by {@link ConfigParams.attemptSilentLogin} to swallow callback errors on silent login.
	 */
	silent?: boolean;
  }

  /**
   * Custom options to pass to logout.
   */
  interface LogoutOptions {
	/**
	 *  URL to returnTo after logout, overrides the Default in {@link ConfigParams.routes routes.postLogoutRedirect}.
	 *  Ignored unless it is on the origin of {@link ConfigParams.baseURL baseURL}, or of the request when it is `'autodetect'`
	 */
	returnTo?: string;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };
  }

  interface CallbackOptions {
	/**
	 * This is useful to specify in addition to {@link ConfigParams.baseURL} when your app runs on multiple domains,
	 * it should match {@link LoginOptions.authorizationParams.redirect_uri}
	 */
	redirectUri?: string;

	/**
	 * Additional request body properties to be sent to the `token_endpoint.
	 */
	tokenEndpointParams?: TokenParameters;
  }

  /**
   * Custom options to configure Back-Channel Logout on your application.
   */
  interface BackchannelLogoutOptions<Req = Request_1> {
	/**
	 * Used to store Back-Channel Logout entries, you can specify a separate store
	 * for this or just reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * The store should have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore<Pick<SessionStorePayload, 'cookie'>>;

	/**
	 * On receipt of a Logout Token the SDK validates the token then by default stores 2 entries: one
	 * by the token's `sid` claim (if available) and one by the token's `sub` claim (if available).
	 *
	 * If a session subsequently shows up with either the same `sid` or `sub`, the user if forbidden access and
	 * their cookie is deleted.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogoutToken?: (decodedToken: object, config: ConfigParams) => Promise<void> | void;

	/**
	 * When {@link backchannelLogout} is enabled all requests that have a session
	 * will be checked for a previous Back-Channel logout. By default, this
	 * uses the `sub` and the `sid` (if available) from the session's ID token to look up a previous logout and
	 * logs the user out if one is found that came after the login.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	isLoggedOut?: false | ((req: Req, config: ConfigParams) => Promise<boolean> | boolean);

	/**
	 * When {@link backchannelLogout} is enabled, upon successful login the SDK keeps an earlier Back-Channel
	 * logout for the same `sub` or `sid` from ending the new login. Sessions from before the logout stay logged out.
	 * With a custom {@link isLoggedOut} the logout entries are removed.
	 *
	 * You can override this to implement your own Back-Channel Logout logic
	 */
	onLogin?: false | ((req: Req, config: ConfigParams) => Promise<void> | void);

	/**
	 * For testing only - allows insecure JWT decoding without verification
	 */
	isInsecure?: boolean;
  }

  /**
   * Configuration parameters passed to the `auth()` middleware.
   *
   * {@link ConfigParams.issuerBaseURL issuerBaseURL}, {@link ConfigParams.baseURL baseURL}, {@link ConfigParams.clientID clientID}
   * and {@link ConfigParams.secret secret} are required but can be configured with environmental variables. {@link ConfigParams.clientSecret clientSecret} is not required but can also be configured this way.
   */
  interface ConfigParams<Req = Request_1, Res = Response_1> {
	/**
	 * REQUIRED. The secret(s) used to derive an encryption key for the user identity in a stateless session cookie,
	 * to sign the transient cookies used by the login callback and to sign the custom session store cookies if
	 * {@Link signSessionStoreCookie} is `true`. Use a single string key or array of keys. A secret must be at least 8 characters or bytes. Use at
	 * least 32, e.g. from `openssl rand -hex 32`: a shorter first secret logs a debug warning, and 32 will be required in the next
	 * major version. If an array of secrets is provided, only the first element will be used to sign or encrypt the values,
	 * while all the elements will be considered when decrypting or verifying the values.
	 */
	secret?: string | Uint8Array | Array<string | Uint8Array>;

	/**
	 * Object defining application session cookie attributes.
	 */
	session?: SessionConfigParams<Req>;

	/**
	 *  URL parameters used when redirecting users to the authorization server to log in.
	 *
	 *  If this property is not provided by your application, its default values will be:
	 *
	 * ```js
	 * {
	 *   response_type: 'id_token',
	 *   response_mode: 'form_post',
	 *   scope: 'openid profile email'
	 * }
	 * ```
	 *
	 * New values can be passed in to change what is returned from the authorization server depending on your specific scenario.
	 *
	 * For example, to receive an access token for an API, you could initialize like the sample below. Note that `response_mode` can be omitted because the OAuth2 default mode of `query` is fine:
	 *
	 * ```js
	 * app.use(
	 *   auth({
	 *     authorizationParams: {
	 *       response_type: 'code',
	 *       scope: 'openid profile email read:reports',
	 *       audience: 'https://your-api-identifier',
	 *     },
	 *   })
	 * );
	 * ```
	 *
	 * Additional custom parameters can be added as well:
	 *
	 * ```js
	 * app.use(auth({
	 *   authorizationParams: {
	 *     // Note: you need to provide required parameters if this object is set.
	 *     response_type: "id_token",
	 *     response_mode: "form_post",
	 *     scope: "openid profile email"
	 *    // Additional parameters
	 *    acr_value: "tenant:test-tenant",
	 *    custom_param: "custom-value"
	 *   }
	 * }));
	 * ```
	 */
	authorizationParams?: AuthorizationParameters;

	/**
	 * Additional custom parameters to pass to the logout endpoint.
	 */
	logoutParams?: { [key: string]: any };

	/**
	 * REQUIRED. The root URL for the application router, eg https://localhost
	 *
	 * Note: In the event that the URL has a path at the end, the `auth` middleware
	 * will need to be bound relative to that path. I.e
	 *
	 * ```js
	 * app.use('/some/path', auth({
	 *  baseURL: "https://example.com/some/path"
	 *  [...]
	 * })
	 * ```
	 *
	 * Set to `autodetect` if trust proxy is enabled. Base URL will be built from headers `x-forwarded-proto` and `x-forwarded-host`
	 */
	baseURL?: string;

	/**
	 * REQUIRED. The Client ID for your application.
	 */
	clientID?: string;

	/**
	 * The Client Secret for your application.
	 * Required when requesting access tokens.
	 */
	clientSecret?: string;

	/**
	 * Integer value for the system clock's tolerance (leeway) in seconds for ID token verification.`
	 * Default is 60
	 */
	clockTolerance?: number;

	/**
	 * Throw a 401 error instead of triggering the login process for routes that require authentication.
	 * Default is `false`
	 */
	errorOnRequiredAuth?: boolean;

	/**
	 * Attempt silent login (`prompt: 'none'`) on the first unauthenticated route the user visits.
	 * For protected routes this can be useful if your Identity Provider does not default to
	 * `prompt: 'none'` and you'd like to attempt this before requiring the user to interact with a login prompt.
	 * For unprotected routes this can be useful if you want to check the user's logged in state on their IDP, to
	 * show them a login/logout button for example.
	 * Default is `false`
	 */
	attemptSilentLogin?: boolean;

	/**
	 * Function that returns an object with URL-safe state values for `res.oidc.login()`.
	 * Used for passing custom state parameters to your authorization server.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   getLoginState(req, options) {
	 *     return {
	 *       returnTo: options.returnTo || req.originalUrl,
	 *       customState: 'foo'
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	getLoginState?: (req: Req, options: LoginOptions) => Record<string, any> | Promise<Record<string, any>>;

	/**
	 * Function for custom callback handling after receiving and validating the ID Token and before redirecting.
	 * This can be used for handling token storage, making userinfo calls, claim validation, etc.
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   afterCallback: async (req, res, session, decodedState) => {
	 *     const userProfile = await request(`${issuerBaseURL}/userinfo`);
	 *     return {
	 *       ...session,
	 *       userProfile // access using `req.appSession.userProfile`
	 *     };
	 *   }
	 * }))
	 * ``
	 */
	afterCallback?: (
	  req: Req,
	  res: Res,
	  session: Session,
	  decodedState?: { [key: string]: any }
	) => Session | Record<string, any> | Promise<Session | Record<string, any>>;

	/**
	 * Array value of claims to remove from the ID token before storing the cookie session.
	 * Default is `['aud', 'iss', 'iat', 'exp', 'nbf', 'nonce', 'azp', 'auth_time', 's_hash', 'at_hash', 'c_hash' ]`
	 */
	identityClaimFilter?: string[];

	/**
	 * Boolean value to log the user out from the identity provider on application logout. Default is `false`
	 */
	idpLogout?: boolean;

	/**
	 * String value for the expected ID token algorithm. Default is 'RS256'
	 */
	idTokenSigningAlg?: string;

	/**
	 * Verify the signature of ID tokens from the token endpoint, at login and refresh, and of signed userinfo responses,
	 * with the keys at the issuer's `jwks_uri`. Issuer, audience, expiry and nonce are always validated.
	 * Not supported with `HS*` ID token algorithms. Default is `false`
	 */
	verifyIdTokenSignature?: boolean;

	/**
	 * REQUIRED. The root URL for the token issuer with no trailing slash.
	 */
	issuerBaseURL?: string;

	/**
	 * Set a fallback cookie with no SameSite attribute when response_mode is form_post.
	 * Default is true
	 */
	legacySameSiteCookie?: boolean;

	/**
	 * Require authentication for all routes.
	 */
	authRequired?: boolean;

	/**
	 * Perform a Pushed Authorization Request at the issuer's pushed_authorization_request_endpoint at login.
	 */
	pushedAuthorizationRequests?: boolean;

	/**
	 * Set to `true` to enable Back-Channel Logout in your application.
	 * This will set up a web hook on your app at {@link ConfigParams.routes routes.backchannelLogout}
	 * On receipt of a Logout Token the webhook will store the token, then on any
	 * subsequent requests, will check the store for a Logout Token that corresponds to the
	 * current session. If it finds one, it will log the user out.
	 *
	 * In order for this to work you need to specify a {@link ConfigParams.backchannelLogout.store},
	 * which can be any `express-session` compatible store, or you can
	 * reuse {@link SessionConfigParams.store} if you are using one already.
	 *
	 * See: https://openid.net/specs/openid-connect-backchannel-1_0.html
	 */
	backchannelLogout?: boolean | BackchannelLogoutOptions<Req>;

	/**
	 * Configuration for the login, logout, callback and postLogoutRedirect routes.
	 */
	routes?: {
	  /**
	   * Relative path to application login.
	   */
	  login?: string | false;

	  /**
	   * Relative path to application logout.
	   */
	  logout?: string | false;

	  /**
	   * Either a relative path to the application or a valid URI to an external domain.
	   * This value must be registered on the authorization server.
	   * The user will be redirected to this after a logout has been performed.
	   */
	  postLogoutRedirect?: string;

	  /**
	   * Relative path to the application callback to process the response from the authorization server.
	   */
	  callback?: string | false;

	  /**
	   * Relative path to the application's Back-Channel Logout web hook.
	   */
	  backchannelLogout?: string;
	};

	/**
	 * Configuration parameters used for the transaction cookie.
	 */
	transactionCookie?: Pick<CookieConfigParams, 'sameSite'> & { name?: string };

	/**
	 * String value for the client's authentication method. Default is `none` when using response_type='id_token', `private_key_jwt` when using a `clientAssertionSigningKey`, otherwise `client_secret_basic`.
	 */
	clientAuthMethod?: string;

	/**
	 * Private key for use with 'private_key_jwt' clients.
	 *
	 * Can be a PEM:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----',
	 * }))
	 * ```
	 *
	 * Or JWK:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: {
	 *     kty: 'RSA',
	 *     n: 'u2fhZ...XIqhQ',
	 *     e: 'AQAB',
	 *     d: 'Cmvt9...g__Jw',
	 *     p: 'y5iuh...dIMwM',
	 *     q: '66Rex...IZcdc',
	 *     dp: 'GVGVc...La4a0',
	 *     dq: 'SyER8...Dnaes',
	 *     qi: 'JTtu5...P2HMw'
	 *   },
	 * }))
	 * ```
	 *
	 * Or KeyObject:
	 *
	 * ```js
	 * app.use(auth({
	 *   ...
	 *   clientAssertionSigningKey: crypto.createPrivateKey({ key: '-----BEGIN PRIVATE KEY-----\nMIIEo...PgCaw\n-----END PRIVATE KEY-----' }),
	 * }))
	 * ```
	 */
	clientAssertionSigningKey?: CryptoKey | KeyObject | JWK | string | Buffer;

	/**
	 * The algorithm to sign the client assertion JWT.
	 * Uses one of `token_endpoint_auth_signing_alg_values_supported` if not specified.
	 * If the Authorization Server discovery document does not list `token_endpoint_auth_signing_alg_values_supported`
	 * this property will be required.
	 */
	clientAssertionSigningAlg?: ClientAssertionSigningAlg | keyof typeof ClientAssertionSigningAlg;

	/**
	 * Additional request body properties to be sent to the `token_endpoint` during authorization code exchange or token refresh.
	 */
	tokenEndpointParams?: TokenParameters;

	/**
	 * Maximum time (in milliseconds) to wait before fetching the Identity Provider's Discovery document again. Default is 600000 (10 minutes).
	 */
	discoveryCacheMaxAge?: number;

	/**
	 * Timeout in milliseconds for requests to the issuer, at least 500. Default is 5000.
	 */
	httpTimeout?: number;

	/**
	 * Optional User-Agent header value for oidc client requests.
	 */
	httpUserAgent?: string;

	/**
	 * Allow insecure requests
	 */
	allowInsecureRequests?: boolean;

	/**
	 * Custom fetch method for requests to the issuer
	 */
	customFetch?: (...args: Parameters<typeof globalThis.fetch>) => ReturnType<typeof globalThis.fetch>;
  }

  /**
   * Per-middleware options for the `requiresAuth` family.
   */
  interface RequiresAuthOptions {
	/**
	 * Override {@link ConfigParams.errorOnRequiredAuth} for this middleware only:
	 * `true` fails an unauthenticated request with an `UnauthorizedError` (401)
	 * instead of triggering login, `false` triggers login even when the global
	 * option is `true`. Default: the global option.
	 */
	errorOnRequiredAuth?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: compare string values case
	 * insensitively. Numbers, booleans and null are still matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	ignoreCase?: boolean;
	/**
	 * `claimEquals`, `claimIncludes` and `claimIncludesAny` only: trim surrounding whitespace from
	 * string values before comparing. A space separated claim is then also split
	 * on runs of whitespace. Other types are matched strictly, and
	 * `ForbiddenError#reason` reports the original values. Default `false`.
	 */
	trim?: boolean;
  }

  /**
   * What a failed claim check was looking for, attached to `ForbiddenError#reason`.
   */
  interface ForbiddenReason {
	/**
	 * The checked claim.
	 */
	claim?: string;
	/**
	 * The expected claim value (`claimEquals`) or values (`claimIncludes`).
	 */
	expected?: unknown;
	/**
	 * The actual claim value, `undefined` when the claim is missing.
	 */
	actual?: unknown;
	[x: string]: unknown;
  }

  interface SessionHeaders {
	/**
	 * timestamp (in secs) when the session was created.
	 */
	iat: number;
	/**
	 * timestamp (in secs) when the session was last touched.
	 */
	uat: number;
	/**
	 * timestamp (in secs) when the session expires.
	 */
	exp: number;
  }

  interface SessionStorePayload<Data = Session> {
	header: SessionHeaders;

	/**
	 * The session data.
	 */
	data: Data;

	/**
	 * This makes it compatible with some `express-session` stores that use this
	 * to set their ttl.
	 */
	cookie: {
	  expires: number;
	  maxAge: number;
	};
  }

  interface SessionStore<Data = Session> {
	/**
	 * Gets the session from the store given a session ID and passes it to `callback`.
	 */
	get(sid: string, callback: (err: any, session?: SessionStorePayload<Data> | null) => void): void;
	get(sid: string): Promise<SessionStorePayload<Data> | null>;

	/**
	 * Upsert a session in the store given a session ID and `SessionData`
	 */
	set(sid: string, session: SessionStorePayload<Data>, callback?: (err?: any) => void): void;
	set(sid: string, session: SessionStorePayload<Data>): Promise<void>;

	/**
	 * Destroys the session with the given session ID.
	 */
	destroy(sid: string, callback?: (err?: any) => void): void;
	destroy(sid: string): Promise<void>;

	[key: string]: any;
  }

  /**
   * Configuration parameters used for the application session.
   */
  interface SessionConfigParams<Req = Request_1> {
	/**
	 * String value for the cookie name used for the internal session.
	 * This value must only include letters, numbers, and underscores.
	 * Default is `appSession`.
	 */
	name?: string;

	/**
	 * By default the session is stored in an encrypted cookie. But when the session
	 * gets too large it can bump up against the limits of cookie storage.
	 * In these instances you can use a custom session store. The store should
	 * have `get`, `set` and `destroy` methods, making it compatible
	 * with [express-session stores](https://github.com/expressjs/session#session-store-implementation).
	 */
	store?: SessionStore;

	/**
	 * A Function for generating a session id when using a custom session store.
	 * For full details see the documentation for express-session
	 * at [genid](https://github.com/expressjs/session/blob/master/README.md#genid).
	 *
	 * Be aware the default implementation is slightly different in this library as
	 * compared to the default session id generation used in express-session.
	 *
	 * **IMPORTANT** If you override this method you should be careful to generate
	 * unique IDs so your sessions do not conflict. Also, to reduce the ability
	 * to hijack a session by guessing the session ID, you must use a suitable
	 * cryptographically strong random value of sufficient size or sign the cookie
	 * by setting {@Link signSessionStoreCookie} to `true`.
	 */
	genid?: (req: Req) => Promise<string> | string;

	/**
	 * Sign the session store cookies to reduce the chance of collisions
	 * and reduce the ability to hijack a session by guessing the session ID.
	 *
	 * This is required if you override {@Link genid} and don't use a suitable
	 * cryptographically strong random value of sufficient size.
	 */
	signSessionStoreCookie?: boolean;

	/**
	 * If you enable {@Link signSessionStoreCookie} your existing sessions will
	 * be invalidated. You can use this flag to temporarily allow unsigned cookies
	 * while you sign your user's session cookies. For example:
	 *
	 * Set {@Link signSessionStoreCookie} to `true` and {@Link requireSignedSessionStoreCookie} to `false`.
	 * Wait for your {@Link rollingDuration} (default 1 day) or {@Link absoluteDuration} (default 1 week)
	 * to pass (which ever comes first). By this time all your sessions cookies will either be signed or
	 * have expired, then you can remove the {@Link requireSignedSessionStoreCookie} config option which
	 * will set it to `true`.
	 *
	 * Signed session store cookies will be mandatory in the next major release.
	 */
	requireSignedSessionStoreCookie?: boolean;

	/**
	 * If you want your session duration to be rolling, eg reset everytime the
	 * user is active on your site, set this to a `true`. If you want the session
	 * duration to be absolute, where the user is logged out a fixed time after login,
	 * regardless of activity, set this to `false`
	 * Default is `true`.
	 */
	rolling?: boolean;

	/**
	 * Integer value, in seconds, for application session rolling duration.
	 * The amount of time for which the user must be idle for then to be logged out.
	 * Default is 86400 seconds (1 day).
	 */
	rollingDuration?: number;

	/**
	 * Integer value, in seconds, for application absolute rolling duration.
	 * The amount of time after the user has logged in that they will be logged out.
	 * Set this to `false` if you don't want an absolute duration on your session.
	 * Default is 604800 seconds (7 days).
	 */
	absoluteDuration?: boolean | number;

	/**
	 * Configuration parameters used for the session cookie and transient cookies.
	 */
	cookie?: CookieConfigParams;
  }

  interface CookieConfigParams {
	/**
	 * Domain name for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `domain`
	 */
	domain?: string;

	/**
	 * Path for the cookie.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `path`
	 */
	path?: string;

	/**
	 * Set to true to use a transient cookie (cookie without an explicit expiration).
	 * Default is `false`
	 */
	transient?: boolean;

	/**
	 * Flags the cookie to be accessible only by the web server.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `httponly`.
	 * Defaults to `true`.
	 */
	httpOnly?: boolean;

	/**
	 * Marks the cookie to be used over secure channels only.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `secure`.
	 * Defaults to the protocol of {@link ConfigParams.baseURL}, and to `true` when it is `autodetect`.
	 */
	secure?: boolean;

	/**
	 * Value of the SameSite Set-Cookie attribute.
	 * Passed to the [Response cookie](https://expressjs.com/en/api.html#res.cookie) as `samesite`.
	 * Defaults to "Lax" but will be adjusted based on {@link AuthorizationParameters.response_type}.
	 * When setting to 'None' (uncommon), you should implement CSRF protection on your own routes
	 */
	sameSite?: boolean | 'lax' | 'strict' | 'none';
  }

  interface TokenParameters {
	[key: string]: unknown;
  }

  interface BearerAuthContext {
	/**
	 * The verified JWT claims.
	 */
	payload: JWTPayload;
	/**
	 * The verified JWT protected header.
	 */
	protectedHeader: JWTHeaderParameters;
	/**
	 * The raw bearer token as presented.
	 */
	token: string;
  }

  enum ClientAssertionSigningAlg {
	RS256 = 'RS256',
	RS384 = 'RS384',
	RS512 = 'RS512',
	PS256 = 'PS256',
	PS384 = 'PS384',
	PS512 = 'PS512',
	ES256 = 'ES256',
	ES256K = 'ES256K',
	ES384 = 'ES384',
	ES512 = 'ES512',
	EdDSA = 'EdDSA',
  }

  /**
   * Fetch API request handled by a Fetch based adapter, e.g. Hono. Hooks receive it in place of the Express request
   */
  interface OidcRequest_1 extends globalThis.Request {
	oidc: FetchContext;
	[x: symbol]: any;
  }

  /**
   * Configuration of the Fetch based adapters, e.g. Hono. Hooks receive the {@link OidcRequest} and, in place of the
   * Express response, the response state that collects the cookies to set
   */
  type FetchConfigParams_1 = ConfigParams<OidcRequest_1, FetchResponseState>;

  /**
   * Request as the session, guards and hooks see it, an Express request or an {@link OidcRequest}
   */
  interface OidcRequestState {
	oidc?: RequestContext;
	bearerAuth?: BearerAuthContext;
	url?: string;
	[x: symbol]: any;
  }

  /**
   * Sets and clears response cookies, an Express response or a `FetchResponseState`
   */
  interface CookieWriter {
	cookie(name: string, value: unknown, options?: Record<string, any>): unknown;
	clearCookie(name: string, options?: Record<string, any>): unknown;
  }

  /**
   * Per-request HTTP exchange that login, logout and callback work against, for Express or the Fetch API
   */
  interface HttpExchange {
	/** Request handed to hooks, carries the session */
	req: any;
	/** Response handed to hooks, sets cookies */
	res: any;
	method: string;
	/** Path and query of the request */
	originalUrl: string;
	query: Record<string, any>;
	/** URL encoded request body, if any */
	form(): Promise<Record<string, any> | undefined>;
	/** Protocol and host of the request, for an autodetected `baseURL` */
	origin(): string;
	acceptsHtml(): boolean;
	setHeader(name: string, value: string): void;
	/** Redirect, the Fetch API exchange resolves to the response */
	redirect(url: string): any;
	/** Answer with a status and an optional JSON body, the Fetch API exchange resolves to the response */
	reply(status: number, body?: object): any;
	/** Continue to the app, or fail with an error */
	next(err?: unknown): any;
  }

  /**
   * Access requirement of the `requiresAuth` family
   */
  interface Guard_1 {
	/** `true` when the request is not authenticated */
	requiresLogin(req: any): boolean;
	/** Error when the authenticated request is not authorized */
	authorize?: (req: any) => Error | void;
	options: RequiresAuthOptions;
  }

  /**
   * Options of the Next.js `proxy()` and `withAuth()`
   */
  interface NextHandlerOptions_1 {
	/**
	 * Access requirement, from `requiresAuth()` or a claim check. In `proxy()` it replaces {@link ConfigParams.authRequired} for the request
	 */
	guard?: Guard_1;
	/**
	 * Answer an error, e.g. a failed callback or a refused guard. By default errors with a `statusCode` are answered
	 * with it as JSON and other errors are thrown
	 */
	onError?: (err: any, request: globalThis.Request) => globalThis.Response | Promise<globalThis.Response>;
  }
	/**
	 * Require an authenticated end-user. Anonymous requests are sent to login, or rejected with an `UnauthorizedError` (401)
	 * @param requiresLoginCheck custom check returning `true` when login is required, or options
	 * */
	export function requiresAuth(requiresLoginCheck?: ((req: OidcRequest_1_2) => boolean) | RequiresAuthOptions, options?: RequiresAuthOptions): Guard_1_2;
	/**
	 * Require a claim of the authenticated identity to equal a value, else reject with a `ForbiddenError` (403)
	 * */
	export function claimEquals(claim: string, expected: string | number | boolean | null, options?: RequiresAuthOptions): Guard_1_2;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include every value. Pass options as the last argument.
	 * */
	export function claimIncludes(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): Guard_1_2;
	/**
	 * Require a claim of the authenticated identity, an array or a space separated string,
	 * to include at least one value. Pass options as the last argument.
	 * */
	export function claimIncludesAny(claim: string, ...args: (string | number | boolean | null | RequiresAuthOptions)[]): Guard_1_2;
	/**
	 * Authorize an authenticated request with a custom check. Return a truthy value to allow
	 * the request, a falsy value to reject it with a `ForbiddenError`, or an `Error` to reject it with that error.
	 * The check must be synchronous, a returned promise rejects the request with a `TypeError`.
	 * */
	export function claimCheck(func: (req: OidcRequest_1_2, claims: IdTokenClaims) => unknown, options?: RequiresAuthOptions): Guard_1_2;
	/**
	 * request that hooks and claim checks receive
	 */
	type OidcRequest_1_2 = OidcRequest_1;
	/**
	 * access requirement from `requiresAuth()` and the claim checks
	 */
	type Guard_1_2 = Guard_1;
	export class OpenIDConnectError extends Error {
		/**
		 * Raised when the issuer answers the login with an OAuth error, e.g. `access_denied`
		 * 
		 */
		constructor(error: string, errorDescription?: string, errorUri?: string);
		error: string;
		error_description: string;
		error_uri: string;
		/** @type {Record<string, any> | undefined} verified login state, as returned by `getLoginState` */
		state: Record<string, any> | undefined;
		statusCode: number;
	}
	export class OpenIDConnectBadRequest extends Error {
		/**
		 * Raised when a request cannot be completed, e.g. a callback without a matching login transaction or a refresh without a refresh token
		 * */
		constructor(message: string);
		statusCode: number;
	}
	export class UnauthorizedError extends Error {
		/**
		 * @param headers response headers the error handler should apply, e.g. a `WWW-Authenticate` challenge
		 */
		constructor(msg: string, headers?: Record<string, string>);
		statusCode: number;
		headers: Record<string, string>;
	}
	export class ForbiddenError extends Error {
		/**
		 * Raised by the claim check middlewares when an authenticated request fails the claim check
		 * @param reason what failed, e.g. `{ claim, expected, actual }`
		 */
		constructor(msg: string, reason?: ForbiddenReason);
		statusCode: number;
		reason: ForbiddenReason;
	}
	export class ServiceUnavailableError extends Error {
		/**
		 * Raised when a request cannot be verified since the issuer is unavailable
		 * @param options e.g. the error that made the issuer unavailable as `cause`
		 */
		constructor(msg: string, options?: ErrorOptions);
		statusCode: number;
	}
	class RequestContext {
		
		constructor(config: ConfigParams, ex: HttpExchange);
		
		get session(): Session_1;
		get idToken(): string;
		get refreshToken(): string;
		get accessToken(): AccessToken;
		get idTokenClaims(): {
			[x: string]: import("oauth4webapi").JsonValue;
			iss: string;
			sub: string;
			aud: string | string[];
			iat: number;
			exp: number;
			nonce?: string;
			auth_time?: number;
			azp?: string;
			jti?: string;
			nbf?: number;
			cnf?: import("oauth4webapi").ConfirmationClaims;
		};
		get user(): {
			[x: string]: import("oauth4webapi").JsonValue;
			iss: string;
			sub: string;
			aud: string | string[];
			iat: number;
			exp: number;
			nonce?: string;
			auth_time?: number;
			azp?: string;
			jti?: string;
			nbf?: number;
			cnf?: import("oauth4webapi").ConfirmationClaims;
		};
		isAuthenticated(): boolean;
		fetchUserInfo(): Promise<import("oauth4webapi").UserInfoResponse>;
		#private;
	}
	/**
	 * Handle the transaction cookie carried from login to callback
	 */
	class TransientCookieHandler {
		
		constructor(config: Partial<ConfigParams>);
		currentSigningKey: Buffer<ArrayBufferLike>;
		signingKeyStore: Buffer<ArrayBufferLike>[];
		
		sessionCookieConfig: Partial<CookieConfigParams>;
		legacySameSiteCookie: boolean;
		/**
		 * Set the transaction cookie
		 *
		 * @param res response cookie writer.
		 * @param value Cookie value
		 * @param {Object} opts Cookie options
		 * @return {Promise<string>} Cookie value that was set.
		 */
		setTransactionCookie(res: CookieWriter, value: string, opts?: {
			sameSite?: "lax" | "none" | "strict" | boolean;
			legacySameSiteCookie?: boolean;
		}): Promise<string>;
		/**
		 * Get the verified value of the transaction cookie
		 *
		 * @param req request carrying the parsed cookies.
		 *
		 * @return {Promise<string|undefined>} Cookie value or undefined if the cookie was not found or is invalid.
		 */
		getTransactionCookie(req: OidcRequestState): Promise<string | undefined>;
		/**
		 * Clear the transaction cookie from the browser
		 *
		 * @param res response cookie writer.
		 */
		clearTransactionCookie(res: CookieWriter): void;
		/**
		 * Clear a cookie from the browser
		 *
		 * @param name Cookie name
		 * @param res response cookie writer
		 * @param opts Optional SameSite and Secure cookie options for modern browsers
		 */
		deleteCookie(name: string, res: CookieWriter, opts?: any): void;
		#private;
	}
	/**
	 * Response headers and cookies collected while a Fetch API request is handled, to be applied to the response
	 * that the app returns. Hooks receive it in place of the Express response
	 */
	class FetchResponseState {
		/** Headers for the responses that login, logout and callback return */
		headers: Headers;
		/**
		 * `Set-Cookie` header values, in the order they were set
		 * */
		cookies: string[];
		/**
		 * Set a cookie
		 * 
		 */
		cookie(name: string, value: unknown, options?: Omit<import("cookie").SetCookie, "name" | "value">): void;
		/**
		 * Clear a cookie
		 * */
		clearCookie(name: string, options: Omit<import("cookie").SetCookie, "name" | "value">): void;
	}
	class Session_1 {
		
		constructor(data: Record<string, any>, headers: Partial<SessionHeaders>);
		/**
		 * The access token issued by the authorization server.
		 * */
		access_token: string;
		/**
		 * The lifetime in seconds of the access token.
		 * For example, the value "3600" denotes that the access token will expire in one hour from the time the response was generated.
		 * */
		expires_in: number;
		/**
		 * The type of the token issued
		 * */
		token_type: string;
		/**
		 * The refresh token, which can be used to obtain new access tokens. To retrieve it add the scope "offline" to your access token request.
		 * */
		refresh_token: string;
		/**
		 * ID token
		 * */
		id_token: string;
		/**
		 * Decorations from hook functions
		 * */
		decorated: Record<string, any> | null;
		
		headers: Partial<SessionHeaders>;
		
		claims: Partial<import("openid-client").IDToken>;
		/**
		 * Expires at epoch seconds
		 * */
		expires_at: number;
		/**
		 * ID token subject
		 * */
		sub: string;
		/**
		 * ID token session ID
		 * */
		sid: string;
		/**
		 * Update session
		 * */
		update(session: Session_1): this;
		/**
		 * Decorate session
		 * */
		decorate(decorationData: Record<string, any>): void;
		/**
		 * Get ID token claims
		 * */
		getClaims(): { -readonly [P in keyof import("openid-client").IDToken]: import("openid-client").IDToken[P]; } | undefined;
		/**
		 * Get session headers
		 * */
		getSessionHeaders(): Partial<SessionHeaders>;
		/**
		 * Get session data
		 * */
		getSessionData(): Session;
		/**
		 * Check if session has expired
		 * @param rollingDuration expired according to rolling duration
		 * @param absoluteDuration expired according to absolute duration
		 */
		assertExpired(rollingDuration: number, absoluteDuration: number): void;
		
		[kClaims]: import("openid-client").IDToken;
	}
	const kClaims: unique symbol;
	class AccessToken {
		
		constructor(config: ConfigParams, ex: HttpExchange);
		/**
		 * Access token
		 */
		get access_token(): string;
		/**
		 * Token type
		 */
		get token_type(): string;
		/**
		 * Access token expires in seconds
		 */
		get expires_in(): number;
		isExpired(): boolean;
		/**
		 * Refresh access token
		 * */
		refresh({ tokenEndpointParams }?: Partial<CallbackOptions>): Promise<AccessToken>;
		toJSON(): {
			access_token: string;
			token_type: string;
			expires_in: number;
		};
		#private;
	}

	export {};
}

declare module '@aller/openid-connect/kv' {
	/**
	 * @typedef {import('../types/types.d.ts').KVNamespaceLike} KVNamespaceLike the part of a KV namespace binding that `KVStore` uses
	 */
	/**
	 * Session store on Cloudflare Workers KV, for `session.store` and `backchannelLogout.store`. Entries expire with
	 * the session or the logout they hold, though no sooner than 60 seconds from now, as KV requires.
	 *
	 * KV is eventually consistent: a change can take up to 60 seconds to reach other locations, so a logout may not
	 * end the session everywhere until then.
	 */
	export class KVStore {
		/**
		 * @param namespace the KV namespace binding, e.g. `env.SESSIONS`
		 * @param options `prefix` is put before every key, to share a namespace with other data
		 */
		constructor(namespace: KVNamespaceLike_1, options?: {
			prefix?: string;
		});
		/**
		 * Get an entry, `null` if there is none
		 * */
		get(id: string): Promise<any>;
		/**
		 * Store an entry until `payload.cookie.expires`, epoch milliseconds
		 * */
		set(id: string, payload: {
			cookie?: {
				expires?: number;
			};
		} & Record<string, any>): Promise<void>;
		/**
		 * Remove an entry
		 * */
		destroy(id: string): Promise<void>;
		#private;
	}
	/**
	 * the part of a KV namespace binding that `KVStore` uses
	 */
	export type KVNamespaceLike = KVNamespaceLike_1;
  /**
   * The part of a Cloudflare Workers KV namespace binding that `KVStore` uses
   */
  interface KVNamespaceLike_1 {
	get(key: string, type: 'json'): Promise<any>;
	put(key: string, value: string, options?: { expiration?: number; expirationTtl?: number }): Promise<void>;
	delete(key: string): Promise<void>;
  }

	export {};
}

//# sourceMappingURL=index.d.ts.map