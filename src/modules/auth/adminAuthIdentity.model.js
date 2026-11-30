import mongoose from 'mongoose';

const adminAuthIdentitySchema = new mongoose.Schema(
  {
    accountId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'AdminAccount',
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
  },
  { timestamps: true }
);

adminAuthIdentitySchema.index(
  { normalizedEmail: 1 },
  { unique: true, partialFilterExpression: { provider: 'password' } }
);
adminAuthIdentitySchema.index(
  { provider: 1, providerSubject: 1 },
  { unique: true, partialFilterExpression: { provider: 'google' } }
);
adminAuthIdentitySchema.index({ accountId: 1, provider: 1 }, { unique: true });

export const AdminAuthIdentity = mongoose.model('AdminAuthIdentity', adminAuthIdentitySchema);
