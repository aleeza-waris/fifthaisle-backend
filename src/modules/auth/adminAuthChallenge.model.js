
import mongoose from 'mongoose';

const adminAuthChallengeSchema = new mongoose.Schema(
  {
    accountId: { type: mongoose.Schema.Types.ObjectId, ref: 'AdminAccount', default: null, index: true },
    identityId: { type: mongoose.Schema.Types.ObjectId, ref: 'AdminAuthIdentity', default: null },
    tokenHash: { type: String, required: true, unique: true, select: false },
    purpose: { type: String, enum: ['registration', 'login'], required: true, index: true },
    otpHash: { type: String, required: true, select: false },
    pendingFullName: { type: String, trim: true, select: false },
    pendingEmail: { type: String, lowercase: true, trim: true, select: false },
    pendingNormalizedEmail: { type: String, lowercase: true, trim: true, select: false },
    pendingPasswordHash: { type: String, select: false },
    failedAttempts: { type: Number, default: 0 },
    resendCount: { type: Number, default: 0 },
    resendAvailableAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
    consumedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

adminAuthChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const AdminAuthChallenge = mongoose.model('AdminAuthChallenge', adminAuthChallengeSchema);
