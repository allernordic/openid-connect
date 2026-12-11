export class OpenIDConnectError extends Error {
  /**
   * Raised when the issuer answers the login with an OAuth error, e.g. `access_denied`
   * @param {string} error
   * @param {string} [errorDescription]
   * @param {string} [errorUri]
   */
  constructor(error, errorDescription, errorUri) {
    super(errorDescription || error);
    this.error = error;
    this.error_description = errorDescription;
    this.error_uri = errorUri;
    /** @type {Record<string, any> | undefined} verified login state, as returned by `getLoginState` */
    this.state = undefined;
    this.statusCode = 400;
  }
}

export class OpenIDConnectBadRequest extends Error {
  /**
   * Raised when a request cannot be completed, e.g. a callback without a matching login transaction or a refresh without a refresh token
   * @param {string} message
   */
  constructor(message) {
    super(message);
    this.statusCode = 400;
  }
}

export class UnauthorizedError extends Error {
  /**
   * @param {string} msg
   * @param {Record<string, string>} [headers] response headers the error handler should apply, e.g. a `WWW-Authenticate` challenge
   */
  constructor(msg, headers) {
    super(msg);
    this.statusCode = 401;
    this.headers = headers || {};
  }
}

export class ForbiddenError extends Error {
  /**
   * Raised by the claim check middlewares when an authenticated request fails the claim check
   * @param {string} msg
   * @param {import('types').ForbiddenReason} [reason] what failed, e.g. `{ claim, expected, actual }`
   */
  constructor(msg, reason) {
    super(msg);
    this.statusCode = 403;
    this.reason = reason;
  }
}

export class ServiceUnavailableError extends Error {
  /**
   * Raised when a request cannot be verified since the issuer is unavailable
   * @param {string} msg
   * @param {ErrorOptions} [options] e.g. the error that made the issuer unavailable as `cause`
   */
  constructor(msg, options) {
    super(msg, options);
    this.statusCode = 503;
  }
}
