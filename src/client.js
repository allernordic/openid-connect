import { isCryptoKey, isKeyObject } from 'node:util/types';

import { importJWK, importPKCS8 } from 'jose';
import {
  discovery,
  buildAuthorizationUrl,
  buildAuthorizationUrlWithPAR,
  Configuration,
  authorizationCodeGrant,
  refreshTokenGrant,
  fetchUserInfo,
  allowInsecureRequests,
  enableNonRepudiationChecks,
  useCodeIdTokenResponseType,
  PrivateKeyJwt,
  ClientSecretJwt,
  ClientSecretPost,
  ClientSecretBasic,
  customFetch,
  clockTolerance,
  None,
} from 'openid-client';

import { Debug } from './debug.js';
import { OpenIDConnectError, OpenIDConnectBadRequest } from './errors.js';

const debug = Debug('client');

/** @type {Record<string, string>} */
const ALG_BY_CURVE = { 'P-256': 'ES256', 'P-384': 'ES384', 'P-521': 'ES512', Ed25519: 'EdDSA' };

export class OpenIDConnectClient {
  /**
   * @param {import('types').ConfigParams} config
   * @param {*} serverMetadata
   * @param {Configuration} configuration
   */
  constructor(config, serverMetadata, configuration) {
    this.client_id = config.clientID;
    this.serverMetadata = serverMetadata;
    this.config = config;
    this.configuration = configuration;
    const fetchMethod = getFetch(config);
    if (fetchMethod) {
      configuration[customFetch] = fetchMethod;
    }
  }

  /**
   * Exchange the callback parameters for tokens. The caller must have verified the `state` of an error response
   * @param {string} redirectUri
   * @param {Record<string, any>} params
   * @param {import('types').AuthorizationParameters & {max_age?: number, code_verifier?: string}} checks
   * @param {*} extras
   * @returns {Promise<import('openid-client').TokenEndpointResponse & import('openid-client').TokenEndpointResponseHelpers>}
   */
  callback(redirectUri, params, checks, extras) {
    const callbackParams = new URLSearchParams(params);

    const error = callbackParams.get('error');
    if (error) {
      throw new OpenIDConnectError(error, callbackParams.get('error_description'), callbackParams.get('error_uri'));
    }

    if (!callbackParams.has('code')) {
      throw new OpenIDConnectBadRequest(
        'No authorization code found in callback parameters. Implicit flow is not supported - use authorization code flow with PKCE instead'
      );
    }

    // openid-client reads form_post callback params from a POST Request, not from the URL
    const isFormPost = extras?.isFormPost === true;
    const redirectUrl = new URL(redirectUri);

    let currentUrlOrRequest;
    if (isFormPost) {
      currentUrlOrRequest = new Request(redirectUrl.href, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: callbackParams.toString(),
      });
    } else {
      for (const [key, value] of callbackParams.entries()) {
        redirectUrl.searchParams.set(key, value);
      }
      currentUrlOrRequest = redirectUrl;
    }

    return authorizationCodeGrant(
      this.configuration,
      currentUrlOrRequest,
      {
        expectedState: checks?.state,
        expectedNonce: checks?.nonce,
        maxAge: checks?.max_age,
        pkceCodeVerifier: checks?.code_verifier,
      },
      extras?.exchangeBody,
      extras
    );
  }

  /**
   * Refresh
   * @param {string} refreshToken
   * @param {URLSearchParams | Record<string, string>} [extras]
   * @returns {Promise<import('openid-client').TokenEndpointResponse & import('openid-client').TokenEndpointResponseHelpers>}
   */
  refresh(refreshToken, extras) {
    return refreshTokenGrant(this.configuration, refreshToken, extras);
  }

  /**
   * Fetch user info
   * @param {string} accessToken
   * @param {*} options
   * @returns {Promise<import('openid-client').UserInfoResponse>}
   */
  async userinfo(accessToken, options = {}) {
    const expectedSubject = options?.expectedSubject;
    return await fetchUserInfo(this.configuration, accessToken, expectedSubject, options);
  }

  /**
   * Get the URL that starts a login at the issuer. Rejects if the issuer refuses a pushed authorization request
   * @param {URLSearchParams | Record<string, string>} params
   * @returns {URL | Promise<URL>}
   */
  authorizationUrl(params) {
    if (this.config.pushedAuthorizationRequests) return buildAuthorizationUrlWithPAR(this.configuration, params);
    return buildAuthorizationUrl(this.configuration, params);
  }

  /**
   * Create end session URL
   * @param {Record<string, any>} params
   */
  endSessionUrl(params) {
    if (this.serverMetadata.end_session_endpoint) {
      const parsedUrl = new URL(this.serverMetadata.end_session_endpoint);

      for (const [key, value] of Object.entries(params)) {
        if (value === null || value === undefined) continue;
        parsedUrl.searchParams.set(key, value);
      }

      // without an id token the issuer needs the client id to accept the post logout redirect uri
      if (!params.id_token_hint && !('client_id' in params)) {
        parsedUrl.searchParams.set('client_id', this.client_id);
      }

      return parsedUrl.toString();
    } else {
      throw new Error('End session endpoint not supported by the issuer');
    }
  }
}

/**
 * @param {string} str
 */
function sortSpaceDelimitedString(str) {
  return str.split(' ').sort().join(' ');
}

/**
 * Create OpenID client
 * @param {import('types').ConfigParams} config
 */
async function createClient(config) {
  debug('Creating client for issuer %s', config.issuerBaseURL);

  const timeout = config.httpTimeout && toTimeoutSeconds(config.httpTimeout);
  const fetchMethod = getFetch(config);

  /** @type {import('openid-client').DiscoveryRequestOptions} */
  const discoveryOptions = {
    ...(timeout && { timeout }),
    ...(config.allowInsecureRequests && { execute: [allowInsecureRequests] }),
    ...(fetchMethod && { [customFetch]: fetchMethod }),
  };

  const discoveredConfiguration = await discovery(new URL(config.issuerBaseURL), config.clientID, undefined, undefined, discoveryOptions);

  const serverMetadata = discoveredConfiguration.serverMetadata();

  debug('Discovery successful for %s', config.issuerBaseURL);

  validateConfiguration(config, serverMetadata);

  let clientAuthMethod = config.clientAuthMethod;
  if (!clientAuthMethod) {
    if (config.clientAssertionSigningKey) clientAuthMethod = 'private_key_jwt';
    else if (config.clientSecret) clientAuthMethod = 'client_secret_basic';
    else clientAuthMethod = 'none';
  }

  let clientAuthentication;

  switch (clientAuthMethod) {
    case 'private_key_jwt': {
      clientAuthentication = PrivateKeyJwt(await getClientAssertionKey(config));
      break;
    }
    case 'client_secret_jwt': {
      const authAlgOptions = config.clientAssertionSigningAlg ? { algorithm: config.clientAssertionSigningAlg } : undefined;
      // @ts-ignore
      clientAuthentication = ClientSecretJwt(config.clientSecret, authAlgOptions);
      break;
    }
    case 'client_secret_basic':
      clientAuthentication = ClientSecretBasic(config.clientSecret);
      break;
    case 'none':
      clientAuthentication = None();
      break;
    case 'client_secret_post':
    default:
      clientAuthentication = ClientSecretPost(config.clientSecret);
  }

  const configuration = new Configuration(
    serverMetadata,
    config.clientID,
    {
      client_id: config.clientID,
      id_token_signed_response_alg: config.idTokenSigningAlg,
      token_endpoint_auth_method: clientAuthMethod,
      ...(config.clientSecret && { client_secret: config.clientSecret }),
      ...(config.clientAssertionSigningAlg && {
        token_endpoint_auth_signing_alg: config.clientAssertionSigningAlg,
      }),
      [clockTolerance]: config.clockTolerance,
    },
    clientAuthentication
  );

  if (timeout) configuration.timeout = timeout;

  // must be applied after the Configuration is created
  if (config.allowInsecureRequests) {
    allowInsecureRequests(configuration);
  }

  if (config.verifyIdTokenSignature) enableNonRepudiationChecks(configuration);

  const responseType = config.authorizationParams?.response_type || 'code';
  if (responseType.includes('code') && responseType.includes('id_token')) {
    useCodeIdTokenResponseType(configuration);
  }

  const client = new OpenIDConnectClient(config, serverMetadata, configuration);

  return { client, issuer: serverMetadata };
}

/**
 * Get the private key that signs client assertions, with its key id if it has one
 * @param {import('types').ConfigParams} config
 * @returns {Promise<import('openid-client').PrivateKey>}
 */
async function getClientAssertionKey(config) {
  const privateKey = /** @type {any} */ (config.clientAssertionSigningKey);
  const alg = config.clientAssertionSigningAlg;

  if (typeof privateKey === 'string' || Buffer.isBuffer(privateKey)) {
    return { key: await importPKCS8(privateKey.toString('utf-8'), alg || 'RS256', { extractable: true }) };
  }
  if (isCryptoKey(privateKey)) return { key: privateKey };

  const jwk = isKeyObject(privateKey) ? privateKey.export({ format: 'jwk' }) : privateKey;
  const key = /** @type {import('openid-client').CryptoKey} */ (await importJWK(jwk, alg || jwk.alg || ALG_BY_CURVE[jwk.crv] || 'RS256'));
  return { key, kid: jwk.kid };
}

/**
 * Get the fetch method for issuer requests, undefined if the `openid-client` default applies
 * @param {import('types').ConfigParams} config
 * @returns {import('openid-client').CustomFetch | undefined}
 */
function getFetch(config) {
  const { httpUserAgent, customFetch: fetchMethod } = config;
  if (!httpUserAgent) return /** @type {any} */ (fetchMethod);

  return (url, options) =>
    (fetchMethod || fetch)(url, /** @type {any} */ ({ ...options, headers: { ...options.headers, 'user-agent': httpUserAgent } }));
}

/**
 * Convert milliseconds to a timeout in seconds that `openid-client` accepts, at most a few milliseconds longer
 * @param {number} milliseconds
 */
function toTimeoutSeconds(milliseconds) {
  let ms = Math.ceil(milliseconds);
  // openid-client multiplies by 1000 and AbortSignal.timeout throws on fractions, e.g. 1.001 * 1000 = 1000.9999999999999
  while (!Number.isInteger((ms / 1000) * 1000)) ms++;
  return ms / 1000;
}

/**
 * @param {import('types').ConfigParams} config
 * @param {*} serverMetadata
 */
function validateConfiguration(config, serverMetadata) {
  const issuerTokenAlgs = Array.isArray(serverMetadata.id_token_signing_alg_values_supported)
    ? serverMetadata.id_token_signing_alg_values_supported
    : [];
  if (!issuerTokenAlgs.includes(config.idTokenSigningAlg)) {
    debug(
      'ID token algorithm %o is not supported by the issuer. Supported ID token algorithms are: %o.',
      config.idTokenSigningAlg,
      issuerTokenAlgs
    );
  }

  const configRespType = sortSpaceDelimitedString(config.authorizationParams.response_type);
  const issuerRespTypes = Array.isArray(serverMetadata.response_types_supported)
    ? serverMetadata.response_types_supported.map(sortSpaceDelimitedString)
    : [];
  if (!issuerRespTypes.includes(configRespType)) {
    debug('Response type %o is not supported by the issuer. Supported response types are: %o.', configRespType, issuerRespTypes);
  }

  const configRespMode = config.authorizationParams.response_mode;
  const issuerRespModes = Array.isArray(serverMetadata.response_modes_supported) ? serverMetadata.response_modes_supported : [];
  if (configRespMode && !issuerRespModes.includes(configRespMode)) {
    debug('Response mode %o is not supported by the issuer. Supported response modes are %o.', configRespMode, issuerRespModes);
  }

  if (config.pushedAuthorizationRequests && !serverMetadata.pushed_authorization_request_endpoint) {
    throw new TypeError('pushed_authorization_request_endpoint must be configured on the issuer to use pushedAuthorizationRequests');
  }
}

/**
 * Longest time in milliseconds to wait between discovery attempts when the issuer is unavailable
 */
const DISCOVERY_RETRY_INTERVAL = 30 * 1000;

/** @type {Map<import('types').ConfigParams, {client: ReturnType<createClient>, expires: number}>} */
const cache = new Map();

/**
 * Get client for the issuer. Rejects if the issuer is unavailable, unless it has been discovered before
 * @param {import('types').ConfigParams} config config
 * @returns {ReturnType<createClient>}
 */
export function getClient(config) {
  const now = Date.now();
  const cached = cache.get(config);
  if (cached && now < cached.expires) {
    return cached.client;
  }

  /** @type {{client: ReturnType<createClient>, expires: number}} */
  const entry = { client: undefined, expires: now + config.discoveryCacheMaxAge };
  entry.client = createClient(config).catch(async (err) => {
    try {
      if (!cached) throw err;
      const previous = await cached.client;
      debug('Discovery failed for %s, using the previous discovery document: %s', config.issuerBaseURL, err.message);
      entry.expires = Date.now() + Math.min(config.discoveryCacheMaxAge, DISCOVERY_RETRY_INTERVAL);
      return previous;
    } catch {
      if (cache.get(config) === entry) cache.delete(config);
      throw err;
    }
  });
  cache.set(config, entry);
  return entry.client;
}
