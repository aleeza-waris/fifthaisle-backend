import express from 'express';
import request from 'supertest';
import { z } from 'zod';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../../src/utils/ApiError.js';
import { ApiResponse } from '../../src/utils/ApiResponse.js';
import { createUtcDateRange, toUtcIsoString } from '../../src/utils/date.js';
import { isValidObjectId, requireObjectId } from '../../src/utils/id.js';
import { createPaginationMetadata, parsePagination } from '../../src/utils/pagination.js';
import { errorHandler } from '../../src/middleware/errorHandler.js';
import { requestId } from '../../src/middleware/requestId.js';
import { validateRequest } from '../../src/middleware/validate.js';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('ApiError', () => {
  it('keeps safe client text separate from internal error messages', () => {
    const error = new ApiError(503, 'provider connection contains internal data', null, 'PROVIDER_DOWN');

    expect(error.isOperational).toBe(true);
    expect(error.safeMessage).toBe('Service temporarily unavailable.');
  });
});

describe('ApiResponse', () => {
  it('returns data, pagination metadata, and the request ID envelope', () => {
    const response = {
      status: vi.fn().mockReturnThis(),
      json: vi.fn(),
      getHeader: vi.fn().mockReturnValue('req-test'),
    };

    ApiResponse.success(response, ['row'], 200, {
      pagination: createPaginationMetadata(2, 10, 11),
    });

    expect(response.status).toHaveBeenCalledWith(200);
    expect(response.json).toHaveBeenCalledWith({
      data: ['row'],
      pagination: { page: 2, limit: 10, total: 11 },
      requestId: 'req-test',
    });
  });
});

describe('request validation and centralized errors', () => {
  it('provides parsed body, query, and params to downstream handlers', async () => {
    const app = express();
    app.use(express.json());
    app.use(requestId);
    app.post(
      '/items/:id',
      validateRequest({
        body: z.object({ quantity: z.coerce.number().int().positive() }),
        query: z.object({ page: z.coerce.number().int().positive() }),
        params: z.object({ id: z.string().min(1) }),
      }),
      (req, res) => ApiResponse.success(res, res.locals.validated)
    );
    app.use(errorHandler);

    const response = await request(app)
      .post('/items/item-1?page=3')
      .send({ quantity: '2' });

    expect(response.status).toBe(200);
    expect(response.body.data).toEqual({
      body: { quantity: 2 },
      query: { page: 3 },
      params: { id: 'item-1' },
    });
    expect(response.body.requestId).toBe(response.headers['x-request-id']);
  });

  it('returns a safe validation envelope for invalid requests', async () => {
    const app = express();
    app.use(express.json());
    app.use(requestId);
    app.post(
      '/items',
      validateRequest({ body: z.object({ quantity: z.coerce.number().int().positive() }) }),
      (_req, res) => ApiResponse.success(res, { accepted: true })
    );
    app.use(errorHandler);

    const response = await request(app).post('/items').send({ quantity: 'invalid' });

    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('VALIDATION_FAILED');
    expect(response.body.error.details[0]).toMatchObject({ field: 'quantity' });
    expect(response.body.requestId).toBe(response.headers['x-request-id']);
  });

  it('hides unexpected error messages from API responses', async () => {
    const app = express();
    app.use(requestId);
    app.get('/failure', () => {
      throw new Error('private connection information');
    });
    app.use(errorHandler);

    const response = await request(app).get('/failure');

    expect(response.status).toBe(500);
    expect(response.body.error).toEqual({
      code: 'INTERNAL_SERVER_ERROR',
      message: 'Internal server error',
    });
    expect(JSON.stringify(response.body)).not.toContain('private connection information');
  });
});

describe('pagination, dates, and IDs', () => {
  it('applies safe pagination defaults and maximum limits', () => {
    expect(parsePagination({})).toEqual({ page: 1, limit: 20, skip: 0 });
    expect(parsePagination({ page: '3', limit: '100' })).toEqual({
      page: 3,
      limit: 100,
      skip: 200,
    });
    expect(() => parsePagination({ limit: '101' })).toThrow(ApiError);
  });

  it('normalizes dates and rejects invalid or reversed ranges', () => {
    expect(toUtcIsoString('2026-01-02T03:04:05Z')).toBe('2026-01-02T03:04:05.000Z');
    expect(createUtcDateRange('2026-01-01', '2026-01-02').start).toBeInstanceOf(Date);
    expect(() => createUtcDateRange('2026-01-03', '2026-01-02')).toThrow(ApiError);
  });

  it('accepts only string MongoDB ObjectIds', () => {
    const id = '507f1f77bcf86cd799439011';

    expect(isValidObjectId(id)).toBe(true);
    expect(isValidObjectId(1)).toBe(false);
    expect(() => requireObjectId('not-an-id')).toThrow(ApiError);
    expect(requireObjectId(id)).toBe(id);
  });
});
