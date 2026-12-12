/**
 * The response of `NextResponse.next({ request: { headers } })`: continue to the page or Route Handler with these
 * request headers. Built here since bundlers resolve `next/server` from a dependency differently
 * @param {Headers} headers request headers for the page or Route Handler
 * @returns {Response}
 */
export function continueWith(headers) {
  const response = new Response(null, { headers: { 'x-middleware-next': '1' } });
  for (const [name, value] of headers) response.headers.set(`x-middleware-request-${name}`, value);
  response.headers.set('x-middleware-override-headers', [...headers.keys()].join(','));
  return response;
}
