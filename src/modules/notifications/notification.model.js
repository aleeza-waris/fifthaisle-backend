import mongoose from 'mongoose';

const notificationSchema = new mongoose.Schema(
  {
    type: { type: String, required: true },
    recipient: { type: String, required: true },
    authIdentityId: { type: mongoose.Schema.Types.ObjectId, default: null, index: true },
    authPurpose: {
      type: String,
      enum: [
        'verification',
        'password-reset',
        'admin-registration-otp',
        'admin-login-otp',
        null,
      ],
      default: null,
    },
    authChallengeId: { type: mongoose.Schema.Types.ObjectId, default: null, index: true },
    authTokenHash: { type: String, default: null, select: false },
    operationId: { type: String, default: null },
    deduplicationKey: { type: String, default: null },
    encryptedPayload: {
      ciphertext: { type: String, select: false },
      iv: { type: String, select: false },
      authTag: { type: String, select: false },
    },
    encryptionKeyVersion: { type: Number, select: false },
    status: {
      type: String,
      enum: ['pending', 'processing', 'sent', 'failed', 'superseded'],
      default: 'pending',
      index: true,
    },
    attempts: { type: Number, default: 0 },
    manualRetryAttempts: { type: Number, default: 0 },
    manualRetryInProgress: { type: Boolean, default: false, select: false },
    claimToken: { type: String, default: null, select: false },
    leaseExpiresAt: { type: Date, default: null, index: true, select: false },
    deliveryStartedAt: { type: Date, default: null, select: false },
    nextAttemptAt: { type: Date, default: Date.now, index: true },
    sentAt: { type: Date, default: null },
    supersededAt: { type: Date, default: null },
    lastErrorCategory: { type: String, default: null },
    providerMessageId: { type: String, default: null },
  },
  { timestamps: true }
);

notificationSchema.index({ status: 1, nextAttemptAt: 1, createdAt: 1 });
notificationSchema.index(
  { deduplicationKey: 1 },
  { unique: true, partialFilterExpression: { deduplicationKey: { $type: 'string' } } }
);
notificationSchema.index({ status: 1, leaseExpiresAt: 1 });
notificationSchema.index({ authIdentityId: 1, authPurpose: 1, status: 1 });

export const Notification = mongoose.model('Notification', notificationSchema);
