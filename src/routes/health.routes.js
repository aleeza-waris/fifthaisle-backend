import { Router } from 'express';

import { getMongoConnectionState } from '../database/connection.js';
import { ApiError } from '../utils/ApiError.js';
import { ApiResponse } from '../utils/ApiResponse.js';

const router = Router();

router.get('/', async (_req, res, next) => {
  const dbState = getMongoConnectionState();

  if (!dbState.connected) {
    return next(
      new ApiError(
        503,
        'Database unavailable. API is running but database connectivity is down.',
        { database: { connected: false, status: 'disconnected' } },
        'DATABASE_UNAVAILABLE',
        { safeMessage: 'Database is temporarily unavailable' }
      )
    );
  }

  return ApiResponse.success(
    res,
    {
      api: {
        name: 'FifthAisle API',
        status: 'online',
      },
      database: {
        connected: true,
        status: 'connected',
        name: dbState.name,
      },
      timestamp: new Date().toISOString(),
    },
    200,
    { requestId: _req.id }
  );
});

export default router;
