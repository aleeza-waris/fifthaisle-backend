import { env } from '../config/env.js';
import { logger } from '../utils/logger.js';

export function requestLogger(req, res, next) {
  if (env.NODE_ENV === 'test') {
    return next();
  }

  const startedAt = process.hrtime.bigint();

  res.once('finish', () => {
    const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;

    logger.info('http.request', {
      requestId: req.id,
      clientRequestId: req.clientRequestId,
      method: req.method,
      path: req.path,
      statusCode: res.statusCode,
      durationMs: Math.round(durationMs * 100) / 100,
    });
  });

  return next();
}
