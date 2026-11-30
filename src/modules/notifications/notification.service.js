import { randomUUID } from 'node:crypto';

import mongoose from 'mongoose';
import { EMAIL_REQUEST_TIMEOUT_MS } from '../../config/email.js';
import { env } from '../../config/env.js';
import { withTransaction } from '../../database/transaction.js';
import { sendEmail, EmailDeliveryError } from '../../services/email.service.js';
import { logger } from '../../utils/logger.js';
import { AuthIdentity } from '../auth/authIdentity.model.js';
import { hashOpaqueToken } from '../auth/auth.crypto.js';
import {
  CURRENT_ENCRYPTION_KEY_VERSION,
  decryptNotificationPayload,
  encryptNotificationPayload,
} from './notification.crypto.js';
import { Notification } from './notification.model.js';

const maximumAutomaticAttempts = 5;
const maximumManualAttempts = 2;
const baseRetryDelayMs = 60_000;
const maximumRetryDelayMs = 60 * 60_000;
const leaseDurationMs = EMAIL_REQUEST_TIMEOUT_MS + 15_000;
const authNotificationStatuses = ['pending', 'processing', 'failed'];
const encryptedPayloadSelection =
  '+encryptedPayload.ciphertext +encryptedPayload.iv +encryptedPayload.authTag +encryptionKeyVersion +claimToken +authTokenHash +manualRetryInProgress';

function retryDelayMs(attempt) {
  const exponentialDelay = Math.min(
    maximumRetryDelayMs,
    baseRetryDelayMs * 2 ** Math.max(0, attempt - 1)
  );
  return Math.floor(exponentialDelay * (0.5 + Math.random()));
}

function leaseValues(now, claimToken) {
  return {
    claimToken,
    leaseExpiresAt: new Date(now.getTime() + leaseDurationMs),
  };
}

function safeNotificationMetadata(notification) {
  return {
    id: String(notification._id),
    status: notification.status,
    attempts: notification.attempts,
    manualRetryAttempts: notification.manualRetryAttempts,
    lastErrorCategory: notification.lastErrorCategory || null,
  };
}

export function prepareEmailNotification({
  type,
  to,
  subject,
  text,
  notificationId,
  operationId,
  authIdentityId = null,
  authPurpose = null,
  authTokenHash = null,
  authChallengeId = null,
}) {
  const stableOperationId = operationId || randomUUID();
  return {
    _id: notificationId || new mongoose.Types.ObjectId(),
    type,
    recipient: to,
    authIdentityId,
    authPurpose,
    authChallengeId,
    authTokenHash,
    operationId: stableOperationId,
    deduplicationKey: stableOperationId,
    ...encryptNotificationPayload({ to, subject, text }),
  };
}

export async function enqueueEmail({ notification, session }) {
  const [createdNotification] = await Notification.create(
    [notification],
    session ? { session } : {}
  );
  return createdNotification;
}

export async function supersedeAuthNotifications({  //superseded means "this notification has been replaced by a newer one, so don't use or process it as the current one."
  authIdentityId,
  authPurpose,
  session,
}) {
  return Notification.updateMany(
    {
      authIdentityId,
      authPurpose,
      status: { $in: authNotificationStatuses },
    },
    {
      $set: { status: 'superseded', supersededAt: new Date() },
      $unset: {
        claimToken: 1,
        leaseExpiresAt: 1,
        manualRetryInProgress: 1,
      },
    },
    session ? { session } : undefined
  );
}

export async function supersedeChallengeNotifications({
  authChallengeId,
  authPurpose,
  session,
}) {
  return Notification.updateMany(
    {
      authChallengeId,
      authPurpose,
      status: { $in: authNotificationStatuses },
    },
    {
      $set: { status: 'superseded', supersededAt: new Date() },
      $unset: {
        claimToken: 1,
        leaseExpiresAt: 1,
        manualRetryInProgress: 1,
      },
    },
    session ? { session } : undefined
  );
}

async function recoverExpiredLeases(now = new Date()) {
  const expired = {
    status: 'processing',
    $or: [
      { leaseExpiresAt: { $lte: now } },
      { leaseExpiresAt: null },
      { leaseExpiresAt: { $exists: false } },
    ],
  };
  const unsetLease = {
    claimToken: 1,
    leaseExpiresAt: 1,
    deliveryStartedAt: 1,
    manualRetryInProgress: 1,
  };

  await Notification.updateMany(
    { ...expired, manualRetryInProgress: true },
    {
      $set: { status: 'failed', lastErrorCategory: 'manual_attempt_result_unknown' },
      $unset: unsetLease,
    }
  );
  await Notification.updateMany(
    {
      ...expired,
      manualRetryInProgress: { $ne: true },
      attempts: { $gte: maximumAutomaticAttempts },
    },
    {
      $set: { status: 'failed', lastErrorCategory: 'delivery_result_unknown' },
      $unset: unsetLease,
    }
  );
  await Notification.updateMany(
    {
      ...expired,
      manualRetryInProgress: { $ne: true },
      attempts: { $lt: maximumAutomaticAttempts },
    },
    {
      $set: {
        status: 'pending',
        nextAttemptAt: new Date(now.getTime() + retryDelayMs(1)),
        lastErrorCategory: 'delivery_result_unknown',
      },
      $unset: unsetLease,
    }
  );
}

async function claimAutomaticNotification(now = new Date()) {
  const candidate = await Notification.findOne({
    status: 'pending',
    attempts: { $lt: maximumAutomaticAttempts },
    nextAttemptAt: { $lte: now },
    encryptionKeyVersion: CURRENT_ENCRYPTION_KEY_VERSION,
  })
    .sort({ nextAttemptAt: 1, createdAt: 1 })
    .select('_id');

  if (!candidate) {
    return null;
  }

  const claimToken = randomUUID();
  return Notification.findOneAndUpdate(
    {
      _id: candidate._id,
      status: 'pending',
      attempts: { $lt: maximumAutomaticAttempts },
      nextAttemptAt: { $lte: now },
      encryptionKeyVersion: CURRENT_ENCRYPTION_KEY_VERSION,
    },
    {
      $set: {
        status: 'processing',
        ...leaseValues(now, claimToken),
        lastErrorCategory: null,
        manualRetryInProgress: false,
      },
      $inc: { attempts: 1 },
    },
    { new: true }
  ).select(encryptedPayloadSelection);
}

async function claimManualNotification(notificationId, now = new Date()) {
  if (env.NODE_ENV === 'production') {
    throw new Error('Manual notification retry is disabled in production');
  }

  if (!mongoose.isValidObjectId(notificationId)) {
    throw new Error('A valid notification ID is required');
  }

  const claimToken = randomUUID();
  return Notification.findOneAndUpdate(
    {
      _id: notificationId,
      status: 'failed',
      $or: [
        { manualRetryAttempts: { $lt: maximumManualAttempts } },
        { manualRetryAttempts: { $exists: false } },
      ],
      'encryptedPayload.ciphertext': { $exists: true },
      encryptionKeyVersion: CURRENT_ENCRYPTION_KEY_VERSION,
    },
    {
      $set: {
        status: 'processing',
        ...leaseValues(now, claimToken),
        manualRetryInProgress: true,
        lastErrorCategory: null,
      },
      $inc: { manualRetryAttempts: 1 },
    },
    { new: true }
  ).select(encryptedPayloadSelection);
}

function purposeFromNotificationType(type) {
  if (type === 'customer-email-verification') {
    return 'verification';
  }
  if (type === 'customer-password-reset') {
    return 'password-reset';
  }
  if (type === 'admin-registration-otp') {
    return 'admin-registration-otp';
  }
  if (type === 'admin-login-otp') {
    return 'admin-login-otp';
  }
  return null;
}

function tokenFromEmail(email) {
  const tokenMatch = /#token=([^\s]+)/.exec(email.text || '');
  if (!tokenMatch) {
    return null;
  }

  try {
    return decodeURIComponent(tokenMatch[1]);
  } catch {
    return null;
  }
}

async function beginDelivery(notification, email, now = new Date()) {
  const notificationFilter = {
    _id: notification._id,
    status: 'processing',
    claimToken: notification.claimToken,
    leaseExpiresAt: { $gt: now },
    deliveryStartedAt: null,
  };

  let authIdentityId = notification.authIdentityId;
  let authPurpose = notification.authPurpose;
  let authTokenHash = notification.authTokenHash;

  if (!authIdentityId || !authPurpose) {
    authPurpose = purposeFromNotificationType(notification.type);
    if (!authPurpose) {
      const result = await Notification.updateOne(notificationFilter, {
        $set: { deliveryStartedAt: now },
      });
      return result.matchedCount === 1;
    }

    if (
      authPurpose === 'admin-registration-otp' ||
      authPurpose === 'admin-login-otp'
    ) {
      const result = await Notification.updateOne(notificationFilter, {
        $set: { deliveryStartedAt: now, authPurpose },
      });
      return result.matchedCount === 1;
    }

    const token = tokenFromEmail(email);
    if (!token) {
      return false;
    }
    authTokenHash = hashOpaqueToken(token);
    const tokenField =
      authPurpose === 'verification'
        ? 'verificationTokenHash'
        : 'passwordResetTokenHash';
    const expiryField =
      authPurpose === 'verification'
        ? 'verificationTokenExpiresAt'
        : 'passwordResetTokenExpiresAt';
    const identity = await AuthIdentity.findOne({
      provider: 'password',
      [tokenField]: authTokenHash,
      [expiryField]: { $gt: now },
    }).select('_id');
    if (!identity) {
      return false;
    }
    authIdentityId = identity._id;
  }

  if (!authIdentityId || !authPurpose || !authTokenHash) {
    if (purposeFromNotificationType(notification.type)) {
      return false;
    }

    const result = await Notification.updateOne(notificationFilter, {
      $set: { deliveryStartedAt: now },
    });
    return result.matchedCount === 1;
  }

  const tokenField =
    authPurpose === 'verification'
      ? 'verificationTokenHash'
      : 'passwordResetTokenHash';
  const expiryField =
    authPurpose === 'verification'
      ? 'verificationTokenExpiresAt'
      : 'passwordResetTokenExpiresAt';

  return withTransaction(async (session) => {
    const identityUpdate = await AuthIdentity.updateOne(
      {
        _id: authIdentityId,
        provider: 'password',
        [tokenField]: authTokenHash,
        [expiryField]: { $gt: now },
      },
      { $inc: { notificationDispatchVersion: 1 } },
      { session }
    );
    if (identityUpdate.matchedCount !== 1) {
      return false;
    }

    const notificationUpdate = await Notification.updateOne(
      notificationFilter,
      {
        $set: {
          deliveryStartedAt: now,
          authIdentityId,
          authPurpose,
          authTokenHash,
        },
      },
      { session }
    );
    return notificationUpdate.matchedCount === 1;
  });
}

async function updateClaimedNotification(notification, update) {
  return Notification.updateOne(
    {
      _id: notification._id,
      status: 'processing',
      claimToken: notification.claimToken,
      leaseExpiresAt: { $gt: new Date() },
    },
    update
  );
}

async function deliverClaimedNotification(notification) {
  let email;
  try {
    email = decryptNotificationPayload(
      notification.encryptedPayload,
      notification.encryptionKeyVersion
    );
  } catch (error) {
    await recordDeliveryFailure(notification, error);
    return;
  }

  const began = await beginDelivery(notification, email);
  if (!began) {
    await updateClaimedNotification(notification, {
      $set: {
        status: 'superseded',
        supersededAt: new Date(),
        lastErrorCategory: 'superseded_before_delivery',
      },
      $unset: {
        claimToken: 1,
        leaseExpiresAt: 1,
        deliveryStartedAt: 1,
        manualRetryInProgress: 1,
      },
    });
    return;
  }

  try {
    const providerMessageId = await sendEmail(email);
    const result = await updateClaimedNotification(notification, {
      $set: {
        status: 'sent',
        sentAt: new Date(),
        providerMessageId,
        lastErrorCategory: null,
      },
      $unset: {
        encryptedPayload: 1,
        claimToken: 1,
        leaseExpiresAt: 1,
        deliveryStartedAt: 1,
        manualRetryInProgress: 1,
      },
    });

    if (result.matchedCount !== 1) {
      logger.warn('notification.delivery-result-fenced');
    }
  } catch (error) {
    await recordDeliveryFailure(notification, error);
  }
}

async function recordDeliveryFailure(notification, error) {
  const retryable = error instanceof EmailDeliveryError && error.retryable;
  const errorCategory =
    error instanceof EmailDeliveryError ? error.category : 'payload_or_delivery_error';
  const manualAttempt = notification.manualRetryInProgress === true;
  const shouldRetry =
    !manualAttempt &&
    retryable &&
    notification.attempts < maximumAutomaticAttempts;
  const retryAt = new Date(Date.now() + retryDelayMs(notification.attempts || 1));
  const result = await updateClaimedNotification(notification, {
    $set: {
      status: shouldRetry ? 'pending' : 'failed',
      nextAttemptAt: retryAt,
      lastErrorCategory: errorCategory,
    },
    $unset: {
      claimToken: 1,
      leaseExpiresAt: 1,
      deliveryStartedAt: 1,
      manualRetryInProgress: 1,
    },
  });

  if (result.matchedCount !== 1) {
    logger.warn('notification.failure-result-fenced');
  }
  logger.warn('notification.email.delivery-failed', {
    notificationId: String(notification._id),
    notificationType: notification.type,
    attemptCount: (notification.attempts || 0) + (notification.manualRetryAttempts || 0),
    errorCategory,
    retryable,
    ...(result.matchedCount === 1 ? { retryScheduled: shouldRetry } : {}),
    ...(error instanceof EmailDeliveryError && error.providerStatus !== undefined
      ? { providerStatus: error.providerStatus }
      : {}),
    ...(error instanceof EmailDeliveryError && error.providerCode !== undefined
      ? { providerCode: error.providerCode }
      : {}),
    ...(error instanceof EmailDeliveryError && error.providerRequestId !== undefined
      ? { providerRequestId: error.providerRequestId }
      : {}),
  });
}

export async function processPendingNotifications() {
  await recoverExpiredLeases();
  let processed = 0;

  for (let index = 0; index < 10; index += 1) {
    const notification = await claimAutomaticNotification(new Date());
    if (!notification) {
      break;
    }
    processed += 1;
    await deliverClaimedNotification(notification);
  }

  return { processed };
}

export async function retryFailedNotification(notificationId) {
  if (env.NODE_ENV === 'production') {
    throw new Error('Manual notification retry is disabled in production');
  }

  const notification = await claimManualNotification(notificationId);
  if (!notification) {
    throw new Error('Notification is not eligible for a manual retry');
  }

  await deliverClaimedNotification(notification);
  const updated = await Notification.findById(notification._id).select(
    'status attempts manualRetryAttempts lastErrorCategory'
  );
  return safeNotificationMetadata(updated);
}

export function startNotificationProcessor() {
  const run = () => {
    processPendingNotifications().catch((error) => {
      logger.error('notification.processor.failed', {
        errorName: error?.name || 'Error',
      });
    });
  };

  run();
  const timer = setInterval(run, 15_000);
  timer.unref();
}
