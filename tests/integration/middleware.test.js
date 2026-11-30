import express from 'express';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { authenticate } from '../../src/middleware/authenticate.js';
import { authorize } from '../../src/middleware/authorize.js';
import { errorHandler } from '../../src/middleware/errorHandler.js';
import { createRateLimiter } from '../../src/middleware/rateLimit.js';
import { requestId } from '../../src/middleware/requestId.js';
import { ApiResponse } from '../../src/utils/ApiResponse.js';

afterEach(() => {
  vi.restoreAllMocks();
});

function createTestApp(...middleware) {
  const app = express();
  app.use(requestId);
  app.get('/protected', ...middleware, (req, res) =>
    ApiResponse.success(res, { accountId: req.auth.accountId })
  );
  app.use(errorHandler);
  return app;
}

describe('authentication and authorization middleware contracts', () => {
  it('rejects requests without an identity', async () => {
    const app = createTestApp(authenticate(async () => null));
    const response = await request(app).get('/protected');

    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('UNAUTHENTICATED');
  });

  it('allows an injected identity resolver and authorized role', async () => {
    const app = createTestApp(
      authenticate(async () => ({ accountId: 'customer-1', role: 'customer' })),
      authorize('customer')
    );
    const response = await request(app).get('/protected');

    expect(response.status).toBe(200);
    expect(response.body.data.accountId).toBe('customer-1');
  });

  it('rejects authenticated identities with an unapproved role', async () => {
    const app = createTestApp(
      authenticate(async () => ({ accountId: 'customer-1', role: 'customer' })),
      authorize('admin')
    );
    const response = await request(app).get('/protected');

    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('FORBIDDEN');
  });
});

describe('request IDs and configurable rate limiting', () => {
  it('returns a request ID header and applies rate limits only when mounted', async () => {
    const app = express();
    app.use(requestId);
    app.get('/request-id', (req, res) =>
      ApiResponse.success(res, {
        requestId: req.id,
        clientRequestId: req.clientRequestId || null,
      })
    );
    app.get(
      '/limited',
      createRateLimiter({ windowMs: 60_000, limit: 1 }),
      (_req, res) => ApiResponse.success(res, { accepted: true })
    );
    app.use(errorHandler);

    const firstResponse = await request(app).get('/limited');
    const secondResponse = await request(app).get('/limited');
    const requestIdResponse = await request(app)
      .get('/request-id')
      .set('X-Client-Request-ID', 'df2a5526-cc79-408f-9f35-5fae7fc5e1fc');

    expect(firstResponse.status).toBe(200);
    expect(firstResponse.body.requestId).toBe(firstResponse.headers['x-request-id']);
    expect(secondResponse.status).toBe(429);
    expect(secondResponse.body.error.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(secondResponse.body.requestId).toBe(secondResponse.headers['x-request-id']);
    expect(requestIdResponse.body.data.clientRequestId).toBe(
      'df2a5526-cc79-408f-9f35-5fae7fc5e1fc'
    );
    expect(requestIdResponse.body.data.requestId).toBe(requestIdResponse.headers['x-request-id']);
  });
});
