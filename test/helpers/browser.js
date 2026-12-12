import { parseSetCookie } from 'cookie';

/**
 * Sends requests to a Fetch API app, e.g. a Hono app, and keeps the cookies it sets, like a browser
 */
export class Browser {
  /** @type {Map<string, string>} */
  cookies = new Map();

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
    const cookie = [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; ');
    const response = await this.app.fetch(
      new Request(`${this.origin}${path}`, { ...init, headers: { ...init.headers, ...(cookie && { cookie }) } })
    );
    for (const setCookie of response.headers.getSetCookie()) {
      const { name, value, expires } = parseSetCookie(setCookie);
      if (expires && expires.getTime() <= Date.now()) this.cookies.delete(name);
      else this.cookies.set(name, encodeURIComponent(value));
    }
    return response;
  }
}
