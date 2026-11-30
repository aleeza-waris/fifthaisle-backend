import { rateLimit } from 'express-rate-limit';

import { ApiError } from '../utils/ApiError.js';

export function createRateLimiter(options = {}) {
  const { windowMs = 60_000, limit = 20, ...customOptions } = options;

  return rateLimit({
    windowMs,
    limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    ...customOptions,
    handler(req, _res, next) {
      return next(
        new ApiError(429, 'Too many requests. Please try again later.', null, 'RATE_LIMIT_EXCEEDED')
      );
    },
  });
}
