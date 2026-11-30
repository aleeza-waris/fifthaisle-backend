import mongoose from 'mongoose';

const authSessionSchema = new mongoose.Schema(
  {
    accountId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Customer',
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

authSessionSchema.index({ accountId: 1, revokedAt: 1 });

export const AuthSession = mongoose.model('AuthSession', authSessionSchema);
