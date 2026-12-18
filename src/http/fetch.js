import { stringifySetCookie } from 'cookie';

/**
 * Response headers and cookies collected while a Fetch API request is handled, to be applied to the response
 * that the app returns. Hooks receive it in place of the Express response
 */
export class FetchResponseState {
  /** Headers for the responses that login, logout and callback return */
  headers = new Headers();
  /**
   * `Set-Cookie` header values, in the order they were set
   * @type {string[]}
   */
  cookies = [];

  /**
   * Set a cookie
   * @param {string} name
   * @param {unknown} value
   * @param {Omit<import('cookie').SetCookie, 'name' | 'value'>} [options]
   */
  cookie(name, value, options) {
    this.cookies.push(stringifySetCookie({ ...options, path: options?.path || '/', name, value: String(value) }));
  }

  /**
   * Clear a cookie
   * @param {string} name
   * @param {Omit<import('cookie').SetCookie, 'name' | 'value'>} options
   */
  clearCookie(name, options) {
    const { maxAge, ...attributes } = options;
    this.cookies.push(stringifySetCookie({ ...attributes, path: attributes.path || '/', name, value: '', expires: new Date(1) }));
  }
}

/**
 * Per-request HTTP exchange for a Fetch API request. Login, logout and callback answer with a `Response`,
 * failures are thrown and passing the request on to the app resolves to `undefined`
 * @param {import('types').OidcRequest} request
 * @param {FetchResponseState} state
 * @returns {import('types').HttpExchange}
 */
export function fetchExchange(request, state) {
  const url = new URL(request.url);
  return {
    req: request,
    res: state,
    method: request.method,
    originalUrl: url.pathname + url.search,
    query: Object.fromEntries(url.searchParams),
    async form() {
      if (!/^application\/x-www-form-urlencoded\b/i.test(request.headers.get('content-type') || '')) return undefined;
      return Object.fromEntries(new URLSearchParams(await request.text()));
    },
    origin() {
      return url.origin;
    },
    acceptsHtml() {
      return acceptsHtml(request.headers.get('accept'));
    },
    setHeader(name, value) {
      state.headers.set(name, value);
    },
    redirect(location) {
      const headers = new Headers(state.headers);
      headers.set('location', location);
      return new Response(null, { status: 302, headers });
    },
    reply(status, body) {
      if (body) return Response.json(body, { status, headers: state.headers });
      return new Response(null, { status, headers: state.headers });
    },
    next(err) {
      if (err) throw err;
    },
  };
}

/**
 * Whether an `Accept` header admits an HTML response
 * @param {string | null} accept
 */
function acceptsHtml(accept) {
  if (!accept) return true;
  return accept.split(',').some((range) => {
    const [type, ...params] = range.split(';').map((part) => part.trim().toLowerCase());
    if (params.some((param) => /^q=0(?:\.0*)?$/.test(param))) return false;
    return type === 'text/html' || type === 'text/*' || type === '*/*';
  });
}
