import { NextResponse } from 'next/server.js';

import { continueWith } from '../../src/http/next.js';

describe('next', () => {
  it('continueWith(headers) answers like NextResponse.next({ request: { headers } })', () => {
    const headers = new Headers({ cookie: 'appSession=abc', accept: 'text/html', 'x-custom': '1' });

    const expected = NextResponse.next({ request: { headers } });
    const actual = continueWith(headers);

    expect(actual.status).to.equal(expected.status);
    expect(Object.fromEntries(actual.headers)).to.deep.equal(Object.fromEntries(expected.headers));
  });
});
