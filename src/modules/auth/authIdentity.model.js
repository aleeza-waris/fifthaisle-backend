import mongoose from 'mongoose';

const authIdentitySchema = new mongoose.Schema(
  {
    accountId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Customer',
      required: true,
      index: true,
    },
    provider: { type: String, enum: ['password', 'google'], required: true },
    providerSubject: { type: String },
    normalizedEmail: { type: String, required: true, lowercase: true, trim: true },
    emailVerifiedAt: { type: Date, default: null },
    passwordHash: { type: String, select: false },
    failedLoginAttempts: { type: Number, default: 0 },
    lockedUntil: { type: Date, default: null },
    verificationTokenHash: { type: String, select: false },
    verificationTokenExpiresAt: { type: Date, select: false },
    passwordResetTokenHash: { type: String, select: false },
    passwordResetTokenExpiresAt: { type: Date, select: false },
    notificationDispatchVersion: { type: Number, default: 0, select: false },
  },
  { timestamps: true }
);

authIdentitySchema.index(
  { normalizedEmail: 1 },
  { unique: true, partialFilterExpression: { provider: 'password' } }
);
authIdentitySchema.index(
  { provider: 1, providerSubject: 1 },
  { unique: true, partialFilterExpression: { provider: 'google' } }
);
authIdentitySchema.index({ verificationTokenHash: 1 }, { sparse: true });
authIdentitySchema.index({ passwordResetTokenHash: 1 }, { sparse: true });

export const AuthIdentity =
  mongoose.models.AuthIdentity || mongoose.model('AuthIdentity', authIdentitySchema);
