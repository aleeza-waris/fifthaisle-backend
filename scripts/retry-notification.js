import { env } from '../src/config/env.js';
import { connectDatabase, disconnectDatabase } from '../src/database/connection.js';
import { retryFailedNotification } from '../src/modules/notifications/notification.service.js';

const [notificationId, authorizationFlag, ...extraArguments] = process.argv.slice(2);

try {
  if (!notificationId || authorizationFlag !== '--authorize' || extraArguments.length > 0) {
    throw new Error('usage');
  }
  if (env.NODE_ENV === 'production') {
    throw new Error('production_disabled');
  }

  await connectDatabase();
  const result = await retryFailedNotification(notificationId);
  console.log(JSON.stringify(result));
} catch (error) {
  const knownCategories = {
    production_disabled: 'production_disabled',
    'Manual notification retry is disabled in production': 'production_disabled',
    'Notification is not eligible for a manual retry': 'notification_not_eligible',
    'Notification delivery is paused pending encryption verification':
      'delivery_paused_pending_encryption_verification',
    'A valid notification ID is required': 'invalid_notification_id',
    usage: 'usage: provide one notification ID and --authorize',
  };
  const category = knownCategories[error?.message] || 'notification_retry_failed';
  console.error(`Manual notification retry stopped: ${category}`);
  process.exitCode = 1;
} finally {
  await disconnectDatabase();
}
