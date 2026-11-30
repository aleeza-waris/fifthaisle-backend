import app from './app.js';
import { env } from './config/env.js';
import { connectDatabase } from './database/connection.js';
import { startNotificationProcessor } from './modules/notifications/notification.service.js';
import { logger } from './utils/logger.js';

async function bootstrap() {
  try {
    await connectDatabase();
    startNotificationProcessor();
    app.listen(env.PORT, () => {
      logger.info('server.started', {
        port: env.PORT,
        url: `http://localhost:${env.PORT}`,
      });
    });
  } catch (error) {
    logger.error('server.startup.failed', { errorName: error?.name || 'Error' });
    process.exit(1);
  }
}

bootstrap();
