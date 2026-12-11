import * as api from '@aller/openid-connect';

import * as errors from '../../src/errors.js';
import { ForbiddenError, OpenIDConnectError, UnauthorizedError } from '../../src/errors.js';

describe('errors', () => {
  it('are all exported from the package', () => {
    expect(api).to.include({ ...errors });
  });

  it('OpenIDConnectError uses error description as message when provided', () => {
    const err = new OpenIDConnectError('access_denied', 'user said no', 'https://example.com/error');

    expect(err.message).to.equal('user said no');
    expect(err.error).to.equal('access_denied');
    expect(err.error_uri).to.equal('https://example.com/error');
    expect(err.statusCode).to.equal(400);
  });

  it('OpenIDConnectError falls back to error code as message', () => {
    const err = new OpenIDConnectError('access_denied');

    expect(err.message).to.equal('access_denied');
    expect(err.error_description).to.be.undefined;
  });

  it('ForbiddenError has status 403 and carries an optional reason', () => {
    const err = new ForbiddenError('Insufficient claims', { claim: 'roles', expected: ['Admin'], actual: ['User'] });

    expect(err.message).to.equal('Insufficient claims');
    expect(err.statusCode).to.equal(403);
    expect(err.reason).to.deep.equal({ claim: 'roles', expected: ['Admin'], actual: ['User'] });
    expect(new ForbiddenError('nope').reason).to.be.undefined;
  });

  it('ServiceUnavailableError has status 503 and carries the cause', () => {
    const cause = new Error('fetch failed');
    const err = new errors.ServiceUnavailableError('Issuer is unavailable.', { cause });

    expect(err.statusCode).to.equal(503);
    expect(err.cause).to.equal(cause);
  });

  it('UnauthorizedError has status 401 and defaults headers to an empty object', () => {
    const err = new UnauthorizedError('Authentication is required for this route.');

    expect(err.statusCode).to.equal(401);
    expect(err.headers).to.deep.equal({});
  });
});
