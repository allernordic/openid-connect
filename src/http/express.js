/**
 * Per-request HTTP exchange for Express, the interface that the framework neutral login, logout and callback handling works against
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 * @returns {import('types').HttpExchange}
 */
export function expressExchange(req, res, next) {
  return {
    req,
    res,
    get method() {
      return req.method;
    },
    get originalUrl() {
      return req.originalUrl;
    },
    get query() {
      return req.query;
    },
    form() {
      return Promise.resolve(req.body);
    },
    origin() {
      return `${req.protocol}://${getHost(req)}`;
    },
    acceptsHtml() {
      return !!req.accepts('html');
    },
    setHeader(name, value) {
      res.set(name, value);
    },
    redirect(url) {
      res.redirect(url);
    },
    reply(status, body) {
      if (body) res.status(status).json(body);
      else res.status(status).send();
    },
    next,
  };
}

/**
 * Get the host and port that the client requested. Express 4 has no equivalent, its `req.host` lacks the port
 * @param {import('express').Request} req
 * @returns {string}
 */
function getHost(req) {
  const forwardedHost = req.get('x-forwarded-host');
  if (forwardedHost && req.app.get('trust proxy fn')(req.socket.remoteAddress, 0)) {
    return forwardedHost.split(',')[0].trim();
  }
  return req.get('host');
}
