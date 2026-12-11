import { mock } from 'node:test';

/**
 * Let `mock.timers.tick` decide when `AbortSignal.timeout` fires
 * @returns {() => void} restore timers
 */
export function mockAbortTimeout() {
  mock.timers.enable({ apis: ['setTimeout'] });
  // mock.timers in Node 22 does not cover AbortSignal.timeout
  const timeout = mock.method(AbortSignal, 'timeout', (ms) => {
    const controller = new AbortController();
    setTimeout(() => controller.abort(new DOMException('The operation was aborted due to timeout', 'TimeoutError')), ms);
    return controller.signal;
  });

  return () => {
    // a request still pending after a failed test would keep mocha from exiting
    mock.timers.runAll();
    timeout.mock.restore();
    mock.timers.reset();
  };
}

/**
 * Fetch that never responds, only rejects when aborted
 */
export function createStalledFetch() {
  /** @type {(value?: any) => void} */
  let onCalled;
  /** @type {Promise<void>} resolved when a request is pending */
  const called = new Promise((resolve) => {
    onCalled = resolve;
  });

  return {
    called,
    /**
     * @param {any} _url
     * @param {RequestInit} options
     * @returns {Promise<Response>}
     */
    fetch(_url, { signal }) {
      return new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason));
        onCalled();
      });
    },
  };
}
