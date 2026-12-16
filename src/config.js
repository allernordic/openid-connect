import { randomBytes } from 'node:crypto';

import Joi from 'joi';

import { BASE_URL_AUTODETECT } from './constants.js';
import { Debug } from './debug.js';
import { defaultState as getLoginState } from './hooks/getLoginState.js';
import { promisifyStore } from './store.js';

const debug = Debug('config');

const isHttps = /^https:/i;

const MIN_SECRET_LENGTH = 8;

/**
 * Shortest secret without a warning, the minimum from the next major version. A secret can be guessed offline against any
 * session cookie, e.g. the attacker's own
 */
const RECOMMENDED_SECRET_LENGTH = 32;

const defaultSessionIdGenerator = () => randomBytes(16).toString('hex');

/**
 * Bytes, e.g. a `Buffer`. In place of `Joi.binary()`, which the browser build of Joi lacks, e.g. when bundled for Cloudflare Workers
 * @type {Joi.Root & {binary(): Joi.AnySchema & {min(limit: number): Joi.AnySchema}}}
 */
const BytesJoi = Joi.extend({
  type: 'binary',
  base: Joi.any(),
  messages: {
    'binary.base': '{{#label}} must be a string or bytes',
    'binary.min': '{{#label}} must be at least {{#limit}} bytes',
  },
  validate(value, helpers) {
    if (!(value instanceof Uint8Array)) return { value, errors: helpers.error('binary.base') };
  },
  rules: {
    min: {
      method(limit) {
        return this.$_addRule({ name: 'min', args: { limit } });
      },
      args: ['limit'],
      validate(value, helpers, { limit }) {
        return value.length >= limit ? value : helpers.error('binary.min', { limit });
      },
    },
  },
});

const paramsSchema = Joi.object({
  secret: Joi.alternatives()
    .conditional(Joi.array(), {
      then: Joi.array()
        .ordered(secretSchema(MIN_SECRET_LENGTH, RECOMMENDED_SECRET_LENGTH).required())
        .items(secretSchema(MIN_SECRET_LENGTH)),
      otherwise: secretSchema(MIN_SECRET_LENGTH, RECOMMENDED_SECRET_LENGTH).messages({
        'binary.base': '{{#label}} must be a string, bytes or an array of them',
      }),
    })
    .required(),
  session: Joi.object({
    rolling: Joi.boolean().optional().default(true),
    rollingDuration: Joi.when(Joi.ref('rolling'), {
      is: true,
      then: Joi.number().integer().messages({
        'number.base': '"session.rollingDuration" must be provided an integer value when "session.rolling" is true',
      }),
      otherwise: Joi.boolean().valid(false).messages({
        'any.only': '"session.rollingDuration" must be false when "session.rolling" is disabled',
      }),
    })
      .optional()
      .default((parent) => (parent.rolling ? 24 * 60 * 60 : false)),
    absoluteDuration: Joi.when(Joi.ref('rolling'), {
      is: false,
      then: Joi.number().integer().messages({
        'number.base': '"session.absoluteDuration" must be provided an integer value when "session.rolling" is false',
      }),
      otherwise: Joi.alternatives([Joi.number().integer(), Joi.boolean().valid(false)]),
    })
      .optional()
      .default(7 * 24 * 60 * 60),
    name: Joi.string()
      .pattern(/^[0-9a-zA-Z_.-]+$/, { name: 'cookie name' })
      .optional()
      .default('appSession'),
    store: Joi.object()
      .optional()
      .when(Joi.ref('/backchannelLogout'), {
        not: false,
        then: Joi.when('/backchannelLogout.store', {
          not: Joi.exist(),
          then: Joi.when('/backchannelLogout.isLoggedOut', {
            not: Joi.exist(),
            then: Joi.object().required().messages({
              'any.required': `Back-Channel Logout requires a "backchannelLogout.store" (you can also reuse "session.store" if you have stateful sessions) or custom hooks for "isLoggedOut" and "onLogoutToken".`,
            }),
          }),
        }),
      }),
    genid: Joi.function()
      .maxArity(1)
      .optional()
      .default(() => defaultSessionIdGenerator),
    signSessionStoreCookie: Joi.boolean().optional().default(false),
    requireSignedSessionStoreCookie: Joi.boolean().optional().default(Joi.ref('signSessionStoreCookie')),
    cookie: Joi.object({
      domain: Joi.string().optional(),
      transient: Joi.boolean().optional().default(false),
      httpOnly: Joi.boolean().optional().default(true),
      sameSite: Joi.string().valid('lax', 'strict', 'none').lowercase().optional().default('Lax'),
      secure: Joi.when(Joi.ref('/baseURL'), {
        is: Joi.alternatives(Joi.string().pattern(isHttps), Joi.string().valid(BASE_URL_AUTODETECT)),
        then: Joi.boolean()
          .default(true)
          .custom((value, { warn }) => {
            if (!value) warn('insecure.cookie');
            return value;
          })
          .messages({
            'insecure.cookie':
              "Setting your cookie to insecure when over https or with autodetected baseURL is not recommended, I hope you know what you're doing.",
          }),
        otherwise: Joi.boolean().valid(false).default(false).messages({
          'any.only': 'Cookies set with the `Secure` property wont be attached to http requests',
        }),
      }),
      path: Joi.string().uri({ relativeOnly: true }).optional(),
    })
      .default()
      .unknown(false),
  })
    .default()
    .unknown(false),
  transactionCookie: Joi.object({
    sameSite: Joi.string().valid('Lax', 'Strict', 'None').optional().default(Joi.ref('...session.cookie.sameSite')),
    name: Joi.string().optional().default('auth_verification'),
  })
    .default()
    .unknown(false),
  tokenEndpointParams: Joi.object().optional(),
  authorizationParams: Joi.object({
    response_type: Joi.string().optional().valid('code id_token', 'code').default('code'),
    scope: Joi.string()
      .optional()
      .pattern(/\bopenid\b/, 'contains openid')
      .default('openid profile email'),
    response_mode: Joi.string()
      .optional()
      .when('response_type', {
        is: 'code',
        then: Joi.valid('query', 'form_post'),
        otherwise: Joi.valid('form_post').default('form_post'),
      }),
  })
    .optional()
    .unknown(true)
    .default(),
  logoutParams: Joi.object().optional(),
  backchannelLogout: Joi.alternatives([
    Joi.object({
      store: Joi.object().optional(),
      onLogin: Joi.alternatives([Joi.function(), Joi.boolean().valid(false)]).optional(),
      isLoggedOut: Joi.alternatives([Joi.function(), Joi.boolean().valid(false)]).optional(),
      onLogoutToken: Joi.function().optional(),
      isInsecure: Joi.boolean().optional(),
    }),
    Joi.boolean(),
  ]).default(false),
  baseURL: Joi.alternatives([
    Joi.string()
      .uri()
      .when(Joi.ref('authorizationParams.response_mode'), {
        is: 'form_post',
        then: Joi.string().pattern(isHttps).rule({
          warn: true,
          message: `Using 'form_post' for response_mode may cause issues for you logging in over http`,
        }),
      }),
    Joi.string().valid(BASE_URL_AUTODETECT),
  ]).required(),
  clientID: Joi.string().required(),
  clientSecret: Joi.string()
    .when(
      Joi.ref('clientAuthMethod', {
        adjust: (value) => value && value.includes('client_secret'),
      }),
      {
        is: true,
        then: Joi.string().required().messages({
          'any.required': `"clientSecret" is required for the "clientAuthMethod" "{{clientAuthMethod}}"`,
        }),
      }
    )
    .when(
      Joi.ref('idTokenSigningAlg', {
        adjust: (value) => value && value.startsWith('HS'),
      }),
      {
        is: true,
        then: Joi.string().required().messages({
          'any.required': '"clientSecret" is required for ID tokens with HMAC based algorithms',
        }),
      }
    ),
  clockTolerance: Joi.number().optional().default(60),
  errorOnRequiredAuth: Joi.boolean().optional().default(false),
  attemptSilentLogin: Joi.boolean().optional().default(false),
  getLoginState: Joi.function()
    .optional()
    .default(() => getLoginState),
  afterCallback: Joi.function().optional(),
  identityClaimFilter: Joi.array()
    .optional()
    .default(['aud', 'iss', 'iat', 'exp', 'nbf', 'nonce', 'azp', 'auth_time', 's_hash', 'at_hash', 'c_hash']),
  idpLogout: Joi.boolean().optional().default(false),
  idTokenSigningAlg: Joi.string().insensitive().not('none').optional().default('RS256'),
  verifyIdTokenSignature: Joi.boolean()
    .optional()
    .default(false)
    .when(Joi.ref('idTokenSigningAlg'), {
      is: Joi.string().pattern(/^HS/i).required(),
      then: Joi.boolean().valid(false).messages({
        'any.only': '"verifyIdTokenSignature" is not supported for ID tokens with HMAC based algorithms',
      }),
    }),
  issuerBaseURL: Joi.string().uri().required(),
  legacySameSiteCookie: Joi.boolean().optional().default(true),
  authRequired: Joi.boolean().optional().default(true),
  pushedAuthorizationRequests: Joi.boolean().optional().default(false),
  routes: Joi.object({
    login: Joi.alternatives([Joi.string().uri({ relativeOnly: true }), Joi.boolean().valid(false)]).default('/login'),
    logout: Joi.alternatives([Joi.string().uri({ relativeOnly: true }), Joi.boolean().valid(false)]).default('/logout'),
    callback: Joi.alternatives([Joi.string().uri({ relativeOnly: true }), Joi.boolean().valid(false)]).default('/callback'),
    postLogoutRedirect: Joi.string().uri({ allowRelative: true }).default(''),
    backchannelLogout: Joi.string().uri({ allowRelative: true }).default('/backchannel-logout'),
  })
    .default()
    .unknown(false),
  clientAuthMethod: Joi.string()
    .valid('client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt', 'none')
    .optional()
    .default((parent) => {
      if (parent.clientAssertionSigningKey) {
        return 'private_key_jwt';
      }
      if (parent.clientSecret) {
        return 'client_secret_basic';
      }
      return 'none';
    })
    .when(Joi.ref('pushedAuthorizationRequests'), {
      is: true,
      then: Joi.string().invalid('none').messages({
        'any.only': 'Public PAR clients are not supported.',
      }),
    }),
  clientAssertionSigningKey: Joi.any()
    .optional()
    .when(Joi.ref('clientAuthMethod'), {
      is: 'private_key_jwt',
      then: Joi.any().required().messages({
        'any.required': '"clientAssertionSigningKey" is required for a "clientAuthMethod" of "private_key_jwt"',
      }),
    }),
  clientAssertionSigningAlg: Joi.string().optional(),
  discoveryCacheMaxAge: Joi.number()
    .optional()
    .min(0)
    .default(10 * 60 * 1000),
  httpTimeout: Joi.number().optional().min(500).default(5000),
  httpUserAgent: Joi.string().optional(),
  allowInsecureRequests: Joi.boolean().optional().default(false),
  customFetch: Joi.function().optional().description('custom fetch method'),
});

/**
 * Get normalized configuration
 * @param {Partial<import('types').ConfigParams>} config
 * @returns {import('types').ConfigParams}
 */
export function getConfig(config) {
  const { value, error, warning } = paramsSchema.validate(config);
  if (error) {
    throw new TypeError(error.details[0].message);
  }

  // the schema does not validate defaults
  if (value.pushedAuthorizationRequests && value.clientAuthMethod === 'none') {
    throw new TypeError('Public PAR clients are not supported.');
  }

  if (warning) {
    debug(warning.message);
  }

  if (value.session?.store) {
    value.session.store = promisifyStore(value.session.store);
  }
  if (typeof value.backchannelLogout === 'boolean') {
    value.backchannelLogout = value.backchannelLogout ? {} : undefined;
  }
  if (value.backchannelLogout?.store) {
    value.backchannelLogout.store = promisifyStore(value.backchannelLogout.store);
  }

  return value;
}

/**
 * Schema of a secret, a string of at least `min` characters or bytes of at least `min` bytes,
 * with a warning when it is shorter than `recommended`
 * @param {number} min
 * @param {number} [recommended]
 */
function secretSchema(min, recommended) {
  /** @type {Joi.CustomValidator} */
  const warnShort = (value, { warn }) => {
    if (value.length < recommended) warn('secret.short', { recommended });
    return value;
  };
  const messages = {
    'secret.short':
      '{{#label}} is shorter than {{#recommended}} characters or bytes, which will be required in the next major version. Generate one with `openssl rand -hex 32`',
  };
  return Joi.alternatives().conditional(Joi.string(), {
    then: Joi.string().min(min).custom(warnShort).messages(messages),
    otherwise: BytesJoi.binary().min(min).custom(warnShort).messages(messages),
  });
}
