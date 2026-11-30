import cors from 'cors';
import cookieParser from 'cookie-parser';
import express from 'express';

import { env } from './config/env.js';
import { errorHandler } from './middleware/errorHandler.js';
import { notFound } from './middleware/notFound.js';
import { requestId } from './middleware/requestId.js';
import { requestLogger } from './middleware/requestLogger.js';
import routes from './routes/index.js';

export function createApp() {
  const app = express();

  app.use(requestId);
  app.use(requestLogger);

  app.use(
    cors({
      origin: env.FRONTEND_URL,
      credentials: true,
    })
  );

  app.use(cookieParser());
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true }));

  app.get('/', (_req, res) => {
    return res.status(200).json({
      data: {
        name: 'FifthAisle API',
        status: 'running',
        timestamp: new Date().toISOString(),
      },
      requestId: res.getHeader('X-Request-ID'),
    });
  });

  app.use('/api', routes);
  app.use(notFound);
  app.use(errorHandler);

  return app;
}

const app = createApp();

export default app;
