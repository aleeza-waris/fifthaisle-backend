import mongoose from 'mongoose';

import { ApiError } from '../../utils/ApiError.js';

const googleIdentityOwnershipSchema = new mongoose.Schema(
  {
    providerSubject: { type: String, required: true },
    accountType: { type: String, enum: ['customer', 'admin'], required: true },
    accountId: { type: mongoose.Schema.Types.ObjectId, required: true },
    identityId: { type: mongoose.Schema.Types.ObjectId, required: true },
  },
  { timestamps: true }
);

googleIdentityOwnershipSchema.index({ providerSubject: 1 }, { unique: true });

export const GoogleIdentityOwnership = mongoose.model('GoogleIdentityOwnership',  googleIdentityOwnershipSchema);

export async function claimGoogleIdentityOwnership({
  providerSubject,
  accountType,
  accountId,
  identityId,
  session,
  diagnostics = null,
}) {
  const ownership = await (diagnostics
    ? diagnostics(
        'ownership-lookup-inside-transaction',
        () => GoogleIdentityOwnership.findOne({ providerSubject }).session(session),
        (result) => (result ? 'found' : 'not-found')
      )
    : GoogleIdentityOwnership.findOne({ providerSubject }).session(session));
  if (ownership) {
    if (
      ownership.accountType !== accountType ||
      String(ownership.accountId) !== String(accountId) ||
      String(ownership.identityId) !== String(identityId)
    ) {
      throw new ApiError(
        409,
        'This Google identity is associated with another account.',
        null,
        'IDENTITY_CONFLICT'
      );
    }
    return ownership;
  }

  const createOwnership = () =>
    GoogleIdentityOwnership.create(
      [{ providerSubject, accountType, accountId, identityId }],
      { session }
    );
  const [createdOwnership] = await (diagnostics
    ? diagnostics('ownership-creation-inside-transaction', createOwnership)
    : createOwnership());
  return createdOwnership;
}

export function isGoogleIdentityOwner(
  ownership,
  { accountType, accountId, identityId }
) {
  return Boolean(
    ownership &&
      ownership.accountType === accountType &&
      String(ownership.accountId) === String(accountId) &&
      String(ownership.identityId) === String(identityId)
  );
}