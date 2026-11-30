import mongoose from 'mongoose';

const adminAuthSessionSchema = new mongoose.Schema(
  {
    accountId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'AdminAccount',
      required: true,
      index: true,
    },
    refreshTokenHash: { type: String, required: true, unique: true, select: false },
    createdAt: { type: Date, required: true, default: Date.now },
    lastActivityAt: { type: Date, required: true, default: Date.now },
    expiresAt: { type: Date, required: true, index: true },
    revokedAt: { type: Date, default: null },
  },
  { timestamps: false }
);

adminAuthSessionSchema.index({ accountId: 1, revokedAt: 1 });

export const AdminAuthSession = mongoose.model('AdminAuthSession', adminAuthSessionSchema);
