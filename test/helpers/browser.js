import { parseSetCookie } from 'cookie';

/**
 * Sends requests to a Fetch API app, e.g. a Hono app, and keeps the cookies it sets by name and path, like a browser
 */
export class Browser {
  /** @type {Map<string, {name: string, value: string, path: string}>} */
  #jar = new Map();

  /**
   * Cookie values by name, whatever their path
   * @returns {Map<string, string>}
   */
  get cookies() {
    return new Map([...this.#jar.values()].map((entry) => [entry.name, entry.value]));
  }

  /**
   * @param {{fetch: (request: Request) => Response | Promise<Response>}} app
   * @param {string} [origin]
   */
  constructor(app, origin = 'http://example.local') {
    this.app = app;
    this.origin = origin;
  }

  /**
   * @param {string} path
   * @param {Record<string, string>} [headers]
   */
  get(path, headers) {
    return this.#request(path, { headers: { accept: 'text/html', ...headers } });
  }

  /**
   * @param {string} path
   * @param {URLSearchParams | string} body
   * @param {string} [contentType]
   */
  post(path, body, contentType = 'application/x-www-form-urlencoded') {
    return this.#request(path, { method: 'POST', body: String(body), headers: { 'content-type': contentType } });
  }

  /**
   * @param {string} path
   * @param {RequestInit & {headers: Record<string, string>}} init
   */
  async #request(path, init) {
    const { pathname } = new URL(path, this.origin);
    const cookie = [...this.#jar.values()]
      .filter((entry) => pathMatches(pathname, entry.path))
      .sort((a, b) => b.path.length - a.path.length)
      .map((entry) => `${entry.name}=${entry.value}`)
      .join('; ');
    const response = await this.app.fetch(
      new Request(`${this.origin}${path}`, { ...init, headers: { ...init.headers, ...(cookie && { cookie }) } })
    );
    for (const setCookie of response.headers.getSetCookie()) {
      const { name, value, expires, maxAge, path: cookiePath } = parseSetCookie(setCookie);
      const entryPath = cookiePath?.startsWith('/') ? cookiePath : defaultPath(pathname);
      const key = `${name};${entryPath}`;
      if ((expires && expires.getTime() <= Date.now()) || (maxAge !== undefined && maxAge <= 0)) this.#jar.delete(key);
      else this.#jar.set(key, { name, value: encodeURIComponent(value), path: entryPath });
    }
    return response;
  }
}

/**
 * Cookie path that a browser gives a cookie set without a `Path` attribute, RFC 6265 section 5.1.4
 * @param {string} requestPath
 */
function defaultPath(requestPath) {
  const index = requestPath.lastIndexOf('/');
  return index > 0 ? requestPath.slice(0, index) : '/';
}

/**
 * Whether a browser sends a cookie with a path on a request for a path, RFC 6265 section 5.1.4
 * @param {string} requestPath
 * @param {string} cookiePath
 */
function pathMatches(requestPath, cookiePath) {
  if (requestPath === cookiePath) return true;
  if (!requestPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith('/') || requestPath[cookiePath.length] === '/';
}
