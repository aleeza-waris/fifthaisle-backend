import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';

import app from '../../src/app.js';
import * as database from '../../src/database/connection.js';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('GET /api/health', () => {
  it('returns 200 when MongoDB is connected', async () => {
    vi.spyOn(database, 'getMongoConnectionState').mockReturnValue({
      connected: true,
      state: 1,
      name: 'fifthaisle-test',
      host: 'localhost',
    });

    const response = await request(app).get('/api/health');

    expect(response.status).toBe(200);
    expect(response.body.data.database.connected).toBe(true);
    expect(response.body.requestId).toBe(response.headers['x-request-id']);
  });

  it('returns 503 when MongoDB is disconnected', async () => {
    vi.spyOn(database, 'getMongoConnectionState').mockReturnValue({
      connected: false,
      state: 0,
      name: 'fifthaisle-test',
      host: null,
    });

    const response = await request(app).get('/api/health');

    expect(response.status).toBe(503);
    expect(response.body.error.code).toBe('DATABASE_UNAVAILABLE');
    expect(response.body.error.message).toBe('Database is temporarily unavailable');
    expect(response.body.requestId).toBe(response.headers['x-request-id']);
  });
});
