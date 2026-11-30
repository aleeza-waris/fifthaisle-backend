import mongoose from 'mongoose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  authIdentity: { findOne: vi.fn(), updateOne: vi.fn() },
  notification: {
    findById: vi.fn(),
    findOne: vi.fn(),
    findOneAndUpdate: vi.fn(),
    updateMany: vi.fn(),
    updateOne: vi.fn(),
    create: vi.fn(),
  },
  sendEmail: vi.fn(),
  withTransaction: vi.fn(),
}));

vi.mock('../../src/modules/auth/authIdentity.model.js', () => ({
  AuthIdentity: mocks.authIdentity,
}));
vi.mock('../../src/modules/notifications/notification.model.js', () => ({
  Notification: mocks.notification,
}));
vi.mock('../../src/services/email.service.js', () => ({
  EmailDeliveryError: class EmailDeliveryError extends Error {
    constructor(category, retryable) {
      super(category);
      this.category = category;
      this.retryable = retryable;
    }
  },
  sendEmail: mocks.sendEmail,
}));
vi.mock('../../src/database/transaction.js', () => ({
  withTransaction: mocks.withTransaction,
}));

import { env } from '../../src/config/env.js';
import {
  encryptNotificationPayload,
} from '../../src/modules/notifications/notification.crypto.js';
import {
  enqueueEmail,
  prepareEmailNotification,
  processPendingNotifications,
  retryFailedNotification,
  supersedeAuthNotifications,
} from '../../src/modules/notifications/notification.service.js';
import { EmailDeliveryError } from '../../src/services/email.service.js';

function query(value) {
  const result = Promise.resolve(value);
  result.sort = vi.fn(() => result);
  result.select = vi.fn(() => result);
  return result;
}

function claimedNotification(overrides = {}) {
  const encrypted = encryptNotificationPayload({
    to: 'private@example.com',
    subject: 'Secret subject',
    text: 'Sensitive content',
  });
  return {
    _id: new mongoose.Types.ObjectId(),
    type: 'test-email',
    recipient: 'private@example.com',
    status: 'processing',
    attempts: 1,
    manualRetryAttempts: 0,
    manualRetryInProgress: false,
    claimToken: 'claim-token',
    leaseExpiresAt: new Date(Date.now() + 30_000),
    authIdentityId: null,
    authPurpose: null,
    authTokenHash: null,
    ...encrypted,
    ...overrides,
  };
}

function mockOneAutomaticCandidate(notification) {
  mocks.notification.findOne
    .mockReturnValueOnce(query({ _id: notification._id }))
    .mockReturnValue(query(null));
  mocks.notification.findOneAndUpdate
    .mockReturnValueOnce(query(notification))
    .mockReturnValue(query(null));
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.notification.updateMany.mockResolvedValue({ modifiedCount: 0 });
  mocks.notification.updateOne.mockResolvedValue({ matchedCount: 1 });
  mocks.authIdentity.updateOne.mockResolvedValue({ matchedCount: 1 });
  mocks.withTransaction.mockImplementation((callback) => callback({ id: 'transaction' }));
  mocks.sendEmail.mockResolvedValue('provider-message-id');
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('notification persistence and delivery', () => {
  it('encrypts the email and only persists it without sending inside enqueue', async () => {
    mocks.notification.create.mockResolvedValue([{ _id: 'notification-id' }]);
    const operationId = 'stable-operation-id';
    const notification = prepareEmailNotification({
      type: 'customer-email-verification',
      to: 'private@example.com',
      subject: 'Secret subject',
      text: 'Sensitive content',
      operationId,
    });

    await enqueueEmail({
      notification,
      session: { id: 'transaction' },
    });

    const [documents, options] = mocks.notification.create.mock.calls[0];
    expect(documents[0].encryptionKeyVersion).toBe(2);
    expect(documents[0].encryptedPayload.ciphertext).not.toContain('Sensitive content');
    expect(documents[0].deduplicationKey).toBe(operationId);
    expect(options.session).toEqual({ id: 'transaction' });
    expect(mocks.sendEmail).not.toHaveBeenCalled();
  });

  it('recovers expired leases and terminally fails expired manual attempts', async () => {
    mocks.notification.findOne.mockReturnValue(query(null));
    await processPendingNotifications();

    expect(mocks.notification.updateMany.mock.calls[0][0]).toMatchObject({
      status: 'processing',
      manualRetryInProgress: true,
      $or: expect.arrayContaining([
        { leaseExpiresAt: { $lte: expect.any(Date) } },
        { leaseExpiresAt: null },
        { leaseExpiresAt: { $exists: false } },
      ]),
    });
    expect(mocks.notification.updateMany.mock.calls[0][1].$set).toMatchObject({
      status: 'failed',
      lastErrorCategory: 'manual_attempt_result_unknown',
    });
    expect(mocks.notification.updateMany.mock.calls[1][0].attempts).toEqual({
      $gte: 5,
    });
    expect(mocks.notification.updateMany.mock.calls[2][1].$set.status).toBe(
      'pending'
    );
  });

  it('processes an eligible notification without migration state', async () => {
    const notification = claimedNotification();
    mockOneAutomaticCandidate(notification);

    await expect(processPendingNotifications()).resolves.toEqual({ processed: 1 });

    expect(mocks.notification.findOneAndUpdate.mock.calls[0][0]).toMatchObject({
      _id: notification._id,
      status: 'pending',
      attempts: { $lt: 5 },
      encryptionKeyVersion: 2,
    });
    expect(mocks.notification.findOneAndUpdate.mock.calls[0][1].$inc).toEqual({
      attempts: 1,
    });
    expect(mocks.sendEmail).toHaveBeenCalledWith({
      to: 'private@example.com',
      subject: 'Secret subject',
      text: 'Sensitive content',
    });
    expect(mocks.notification.updateOne.mock.calls[1][0]).toMatchObject({
      status: 'processing',
      claimToken: 'claim-token',
    });
    expect(mocks.notification.updateOne.mock.calls[1][1].$set).toMatchObject({
      status: 'sent',
      providerMessageId: 'provider-message-id',
    });
  });

  it('schedules bounded automatic retry only for transient provider errors', async () => {
    const notification = claimedNotification({ attempts: 2 });
    mockOneAutomaticCandidate(notification);
    mocks.sendEmail.mockRejectedValue(new EmailDeliveryError('network_error', true));

    await processPendingNotifications();

    const failureUpdate = mocks.notification.updateOne.mock.calls[1];
    expect(failureUpdate[0]).toMatchObject({
      status: 'processing',
      claimToken: 'claim-token',
    });
    expect(failureUpdate[1].$set.status).toBe('pending');
    expect(failureUpdate[1].$set.nextAttemptAt.getTime()).toBeGreaterThan(Date.now());
  });

  it('terminally fails non-retryable delivery errors', async () => {
    const notification = claimedNotification({ attempts: 1 });
    mockOneAutomaticCandidate(notification);
    mocks.sendEmail.mockRejectedValue(
      new EmailDeliveryError('provider_authorization', false)
    );

    await processPendingNotifications();

    expect(mocks.notification.updateOne.mock.calls[1][1].$set.status).toBe('failed');
  });

  it('supersedes only outstanding notifications for the replaced auth purpose', async () => {
    await supersedeAuthNotifications({
      authIdentityId: 'identity-id',
      authPurpose: 'password-reset',
      session: { id: 'transaction' },
    });

    expect(mocks.notification.updateMany).toHaveBeenCalledWith(
      {
        authIdentityId: 'identity-id',
        authPurpose: 'password-reset',
        status: { $in: ['pending', 'processing', 'failed'] },
      },
      expect.objectContaining({
        $set: { status: 'superseded', supersededAt: expect.any(Date) },
      }),
      { session: { id: 'transaction' } }
    );
  });

  it('does not send an auth notification after its token has been superseded', async () => {
    const notification = claimedNotification({
      authIdentityId: new mongoose.Types.ObjectId(),
      authPurpose: 'verification',
      authTokenHash: 'old-token-hash',
    });
    mockOneAutomaticCandidate(notification);
    mocks.authIdentity.updateOne.mockResolvedValue({ matchedCount: 0 });

    await processPendingNotifications();

    expect(mocks.sendEmail).not.toHaveBeenCalled();
    expect(mocks.notification.updateOne.mock.calls.at(-1)[1].$set.status).toBe(
      'superseded'
    );
  });

  it('does not send historical unlinked auth notices whose token is no longer current', async () => {
    const token = 'obsolete-verification-token-value';
    const legacyStyleNotification = claimedNotification({
      type: 'customer-email-verification',
      authIdentityId: null,
      authPurpose: null,
      authTokenHash: null,
      ...encryptNotificationPayload({
        to: 'private@example.com',
        subject: 'Verify email',
        text: `Open https://example.test/verify-email#token=${token}`,
      }),
    });
    mockOneAutomaticCandidate(legacyStyleNotification);
    mocks.authIdentity.findOne.mockReturnValue(query(null));

    await processPendingNotifications();

    expect(mocks.authIdentity.findOne).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: 'password',
        verificationTokenHash: expect.any(String),
      })
    );
    expect(mocks.sendEmail).not.toHaveBeenCalled();
    expect(mocks.notification.updateOne.mock.calls.at(-1)[1].$set.status).toBe(
      'superseded'
    );
  });
});

describe('restricted local manual retry', () => {
  it('claims exactly one selected failed notification and counts a separate attempt', async () => {
    const notification = claimedNotification({
      status: 'processing',
      attempts: 5,
      manualRetryAttempts: 1,
      manualRetryInProgress: true,
    });
    mocks.notification.findOneAndUpdate.mockReturnValue(query(notification));
    mocks.notification.findById.mockReturnValue(
      query({
        _id: notification._id,
        status: 'sent',
        attempts: 5,
        manualRetryAttempts: 1,
        lastErrorCategory: null,
      })
    );

    const result = await retryFailedNotification(notification._id);

    expect(mocks.notification.findOneAndUpdate.mock.calls[0][0]).toMatchObject({
      _id: notification._id,
      status: 'failed',
      $or: [
        { manualRetryAttempts: { $lt: 2 } },
        { manualRetryAttempts: { $exists: false } },
      ],
      encryptionKeyVersion: 2,
    });
    expect(mocks.notification.findOneAndUpdate.mock.calls[0][1].$inc).toEqual({
      manualRetryAttempts: 1,
    });
    expect(result).toEqual({
      id: String(notification._id),
      status: 'sent',
      attempts: 5,
      manualRetryAttempts: 1,
      lastErrorCategory: null,
    });
  });

  it('does not automatically retry a failed manual attempt', async () => {
    const notification = claimedNotification({
      status: 'processing',
      attempts: 5,
      manualRetryAttempts: 2,
      manualRetryInProgress: true,
    });
    mocks.notification.findOneAndUpdate.mockReturnValue(query(notification));
    mocks.notification.findById.mockReturnValue(
      query({
        _id: notification._id,
        status: 'failed',
        attempts: 5,
        manualRetryAttempts: 2,
        lastErrorCategory: 'network_error',
      })
    );
    mocks.sendEmail.mockRejectedValue(new EmailDeliveryError('network_error', true));

    const result = await retryFailedNotification(notification._id);

    expect(mocks.notification.updateOne.mock.calls[1][1].$set.status).toBe('failed');
    expect(result.attempts).toBe(5);
    expect(result.manualRetryAttempts).toBe(2);
  });

  it('refuses production execution before accessing the selected record', async () => {
    const originalEnvironment = env.NODE_ENV;
    env.NODE_ENV = 'production';
    try {
      await expect(
        retryFailedNotification(new mongoose.Types.ObjectId())
      ).rejects.toThrow('Manual notification retry is disabled in production');
      expect(mocks.notification.findOneAndUpdate).not.toHaveBeenCalled();
    } finally {
      env.NODE_ENV = originalEnvironment;
    }
  });

  it('does not authorize an exhausted manual retry or expose payload data', async () => {
    const id = new mongoose.Types.ObjectId();
    mocks.notification.findOneAndUpdate.mockReturnValue(query(null));

    await expect(retryFailedNotification(id)).rejects.toThrow(
      'Notification is not eligible for a manual retry'
    );
    expect(mocks.notification.findOneAndUpdate.mock.calls[0][0]).toMatchObject({
      _id: id,
      $or: [
        { manualRetryAttempts: { $lt: 2 } },
        { manualRetryAttempts: { $exists: false } },
      ],
    });
    expect(mocks.sendEmail).not.toHaveBeenCalled();
  });
});
