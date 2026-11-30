
const allowedFields = new Set([
  'requestId',
  'clientRequestId',
  'method',
  'path',
  'statusCode',
  'port',
  'url',
  'durationMs',
  'errorName',
  'errorCode',
  'errorMessage',
  'errorStack',
  'notificationId',
  'notificationType',
  'attemptCount',
  'errorCategory',
  'retryable',
  'retryScheduled',
  'providerStatus',
  'providerCode',
  'providerRequestId',
]);

function writeLog(level, event, fields = {}) {
  const safeFields = Object.fromEntries(
    Object.entries(fields).filter(([key]) => allowedFields.has(key))
  );

  const entry = {
    timestamp: new Date().toISOString(),
    level,
    event,
    ...safeFields,
  };

  const output = `${JSON.stringify(entry)}\n`;

  if (level === 'error') {
    process.stderr.write(output);
    return;
  }

  process.stdout.write(output);
}

export const logger = {
  info(event, fields) {
    writeLog('info', event, fields);
  },
  warn(event, fields) {
    writeLog('warn', event, fields);
  },
  error(event, fields) {
    writeLog('error', event, fields);
  },
};
