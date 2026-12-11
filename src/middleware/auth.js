import express from 'express';

import { getConfig } from '../config.js';
import { SESSION } from '../constants.js';
import { RequestContext, ResponseContext } from '../context.js';
import { Debug } from '../debug.js';
import { isLoggedOut } from '../hooks/backchannelLogout/isLoggedOut.js';
import { Store } from '../store.js';
import { TransientCookieHandler } from '../transientHandler.js';

import { appSession } from './appSession.js';
import { attemptSilentLogin } from './attemptSilentLogin.js';
import { requiresAuth } from './requiresAuth.js';

const debug = Debug('');

/**
 * OpenID Connect authentication router: manages the session, handles login, logout and callback,
 * and protects the routes mounted after it unless `authRequired` is `false`
 *
 * @param {Partial<import('types').ConfigParams>} [params] configuration
 *
 * @returns {express.Router} the router
 */
export function auth(params) {
  const config = getConfig(params);
  debug('configuration object processed, resulting configuration: %O', redact(config));
  const router = express.Router();
  const transient = new TransientCookieHandler(config);

  router.use(appSession(config));

  router.use((req, res, next) => {
    req.oidc = new RequestContext(config, req, res);
    res.oidc = new ResponseContext(config, req, res, next, transient);
    next();
  });

  if (config.routes.login) {
    const path = enforceLeadingSlash(config.routes.login);
    debug(`adding GET ${path} route`);
    router.get(path, express.urlencoded({ extended: false }), (_req, res) => res.oidc.login({ returnTo: '/' }));
  } else {
    debug('login handling route not applied');
  }

  if (config.routes.logout) {
    const path = enforceLeadingSlash(config.routes.logout);
    debug(`adding GET ${path} route`);
    router.get(path, (_req, res) => res.oidc.logout());
  } else {
    debug('logout handling route not applied');
  }

  if (config.routes.callback) {
    const path = enforceLeadingSlash(config.routes.callback);
    debug(`adding GET ${path} route`);
    router.get(path, (_req, res) => res.oidc.callback());
    debug(`adding POST ${path} route`);
    router.post(path, express.urlencoded({ extended: false }), (_req, res) => res.oidc.callback());
  } else {
    debug('callback handling route not applied');
  }

  if (config.backchannelLogout) {
    backchannelLogoutRoute(config, router);
  }

  if (config.authRequired) {
    debug('authentication is required for all routes this middleware is applied to');
    router.use(requiresAuth());
  } else {
    debug(
      'authentication is not required for any of the routes this middleware is applied to ' +
        'see and apply `requiresAuth` middlewares to your protected resources'
    );
  }
  if (config.attemptSilentLogin) {
    debug("silent login will be attempted on end-user's initial HTML request");
    router.use(attemptSilentLogin());
  }

  return router;
}

/**
 * Mount the Back-Channel Logout route
 * @param {import('types').ConfigParams} config
 * @param {import('express').Router} router
 */
function backchannelLogoutRoute(config, router) {
  const path = enforceLeadingSlash(config.routes.backchannelLogout);
  debug(`adding POST ${path} route`);
  router.post(path, express.urlencoded({ extended: false }), (_req, res) => res.oidc.backchannelLogout());

  // @ts-ignore
  if (config.backchannelLogout.isLoggedOut !== false) {
    backchannelIsLoggedOutMiddleware(config, router);
  }
}

/**
 * End sessions that were logged out via Back-Channel Logout
 * @param {import('types').ConfigParams} config
 * @param {import('express').Router} router
 */
function backchannelIsLoggedOutMiddleware(config, router) {
  // @ts-ignore
  const isLoggedOutFn = config.backchannelLogout.isLoggedOut || isLoggedOut;
  router.use(async (req, _res, next) => {
    if (!req.oidc.isAuthenticated()) {
      return next();
    }

    try {
      const loggedOut = await isLoggedOutFn(req, config);

      if (loggedOut) {
        req[SESSION] = undefined;
      }
    } catch (err) {
      return next(err);
    }
    next();
  });
}

/**
 * Express-session compatible session store base class, for use with session store
 * factories that expect the express-session module. eg
 *
 * ```js
 * import { auth } from '@aller/openid-connect';
 * import memorystore from 'memorystore';
 *
 * const MemoryStore = memorystore(auth);
 * ```
 *
 * @constructor
 */
auth.Store = Store;

/**
 * Get a copy of the configuration that is safe to log
 * @param {import('types').ConfigParams} config
 */
function redact(config) {
  const copy = /** @type {Record<string, any>} */ ({ ...config });
  for (const name of ['secret', 'clientSecret', 'clientAssertionSigningKey']) {
    if (copy[name]) copy[name] = '[redacted]';
  }
  // a store may hold the credentials of its database client
  for (const name of ['session', 'backchannelLogout']) {
    if (copy[name]?.store) copy[name] = { ...copy[name], store: '[redacted]' };
  }
  return copy;
}

/**
 * Ensure a route path starts with a slash
 * @param {string} path endpoint path
 * @returns {string} endpoint path with leading slash
 */
function enforceLeadingSlash(path) {
  return path.split('')[0] === '/' ? path : '/' + path;
}
