import bcrypt from 'bcryptjs';
import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';

import { env } from '../../config/env.js';
import { withTransaction } from '../../database/transaction.js';
import { ApiError } from '../../utils/ApiError.js';
import {
  enqueueEmail,
  prepareEmailNotification,
  supersedeAuthNotifications,
} from '../notifications/notification.service.js';
import {
  createCustomerProfile,
  findCustomerProfileByEmail,
  getCustomerProfile,
} from '../users/user.service.js';
import { AdminAuthIdentity } from './adminAuthIdentity.model.js';
import {
  claimGoogleIdentityOwnership,
  isGoogleIdentityOwner,
  GoogleIdentityOwnership,
} from './googleIdentityOwnership.model.js';
import { AuthIdentity } from './authIdentity.model.js';
import { AuthSession } from './authSession.model.js';
import {
  createAccessToken,
  createCsrfToken,
  createOpaqueToken,
  csrfTokensMatch,
  hashOpaqueToken,
  verifyAccessToken,
} from './auth.crypto.js';
import {
  hasAuthoritativeGoogleEmail,
  verifyGoogleIdentity,
} from './googleIdentity.service.js';

const bcryptCost = 12;
const failedLoginLimit = 10;
const lockoutDurationMs = 15 * 60_000;
const sessionAbsoluteLifetimeDays = 30;
const sessionInactivityLimitDays = 7;
const genericLoginFailure = 'Email or password is incorrect.';
const genericRecoveryMessage =
  'If an eligible account exists, instructions will be sent to the email address.';

function createGoogleSignInDiagnostics() {
  if (env.NODE_ENV !== 'development') {
    return null;
  }

  const correlationId = randomUUID();
  return async (operation, callback, summarizeResult) => {
    const writeLog = (status, extra = {}) => {
      const entry = {
        timestamp: new Date().toISOString(),
        event: 'auth.google.database-operation',
        correlationId,
        operation,
        status,
        ...extra,
      };
      const output = `${JSON.stringify(entry)}\n`;
      (status === 'failed' ? process.stderr : process.stdout).write(output);
    };

    writeLog('started');
    try {
      const result = await callback();
      const outcome = summarizeResult?.(result);
      writeLog('completed', outcome ? { outcome } : {});
      return result;
    } catch (error) {
      const errorMessage = String(error?.message || error).replace(
        /mongodb(?:\+srv)?:\/\/[^\s"'<>]+/gi,
        '[redacted-mongodb-uri]'
      );
      writeLog('failed', {
        errorName: error?.name || 'Error',
        errorMessage,
      });
      throw error;
    }
  };
}

function runGoogleSignInDatabaseOperation(
  diagnostics,
  operation,
  callback,
  summarizeResult
) {
  return diagnostics
    ? diagnostics(operation, callback, summarizeResult)
    : callback();
}

function summarizeLookup(result) {
  return result ? 'found' : 'not-found';
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function expiresAfterMinutes(minutes) {
  return new Date(Date.now() + minutes * 60_000);
}

function expiresAfterDays(days) {
  return new Date(Date.now() + days * 24 * 60 * 60_000);
}

function verificationEmail(email, token) {
  const link = `${env.FRONTEND_URL.replace(/\/$/, '')}/verify-email#token=${encodeURIComponent(token)}`;
  return {
    type: 'customer-email-verification',
    to: email,
    subject: 'Verify your FifthAisle email address',
    text: `Verify your email address by opening this link:\n\n${link}\n\nThis link can only be used once and will expire.`,
  };
}

function passwordResetEmail(email, token) {
  const link = `${env.FRONTEND_URL.replace(/\/$/, '')}/reset-password#token=${encodeURIComponent(token)}`;
  return {
    type: 'customer-password-reset',
    to: email,
    subject: 'Reset your FifthAisle password',
    text: `Reset your password by opening this link:\n\n${link}\n\nIf you did not request this, you can ignore this email.`,
  };
}

function prepareEmailVerification() {
  const token = createOpaqueToken();
  return {
    token,
    tokenHash: hashOpaqueToken(token),
    expiresAt: expiresAfterMinutes(env.AUTH_VERIFICATION_TOKEN_TTL_MINUTES),
  };
}

function publicCustomer(profile) {
  return {
    id: String(profile._id),
    fullName: profile.fullName,
    email: profile.email,
  };
}

function prepareSession(accountId) {
  const now = new Date();
  const expiresAt = expiresAfterDays(sessionAbsoluteLifetimeDays);
  const refreshToken = createOpaqueToken();
  const sessionId = new mongoose.Types.ObjectId();
  return {
    sessionId,
    refreshToken,
    expiresAt,
    document: {
      _id: sessionId,
      accountId,
      refreshTokenHash: hashOpaqueToken(refreshToken),
      createdAt: now,
      lastActivityAt: now,
      expiresAt,
    },
  };
}

function createSessionResponse(accountId, profile, credentials) {
  const sessionId = credentials.sessionId;

  return {
    accessToken: createAccessToken(accountId, sessionId),
    refreshToken: credentials.refreshToken,
    csrfToken: createCsrfToken(sessionId, credentials.refreshToken),
    refreshExpiresAt: credentials.expiresAt,
    customer: publicCustomer(profile),
  };
}

async function persistSession(credentials, session, diagnostics = null) {
  if (session) {
    const [createdSession] = await runGoogleSignInDatabaseOperation(
      diagnostics,
      'authentication-session-persistence',
      () => AuthSession.create([credentials.document], { session })
    );
    return createdSession;
  }
  return runGoogleSignInDatabaseOperation(
    diagnostics,
    'authentication-session-persistence',
    () => AuthSession.create(credentials.document)
  );
}

async function createSession(
  accountId,
  profile,
  { session, prepared, diagnostics } = {}
) {
  const credentials = prepared || prepareSession(accountId);
  const persistedSession = await persistSession(credentials, session, diagnostics);
  const responseCredentials = prepared
    ? credentials
    : { ...credentials, sessionId: persistedSession._id };

  return createSessionResponse(accountId, profile, responseCredentials);
}

function tokenObservation(field, value) {
  return value === undefined ? { [field]: { $exists: false } } : { [field]: value };
}

async function requireActiveCustomer(accountId, diagnostics = null) {
  const profile = await runGoogleSignInDatabaseOperation(
    diagnostics,
    'customer-profile-lookup',
    () => getCustomerProfile(accountId),
    summarizeLookup
  );
  if (!profile || profile.status !== 'active') {
    throw new ApiError(401, genericLoginFailure, null, 'AUTHENTICATION_FAILED');
  }
  return profile;
}

async function findPasswordIdentity(normalizedEmail) {
  return AuthIdentity.findOne({ provider: 'password', normalizedEmail }).select(
    '+passwordHash +verificationTokenHash +verificationTokenExpiresAt +passwordResetTokenHash +passwordResetTokenExpiresAt'
  );
}

async function recordFailedPasswordAttempt(identity) {
  const updated = await AuthIdentity.findByIdAndUpdate(
    identity._id,
    { $inc: { failedLoginAttempts: 1 } },
    { new: true }
  );

  if (updated?.failedLoginAttempts >= failedLoginLimit) { // failedLoginLimit -> 10
    await AuthIdentity.updateOne(
      { _id: identity._id },
      { $set: { lockedUntil: new Date(Date.now() + lockoutDurationMs) } }
    );
  }
}

export async function registerCustomer({ fullName, email, password }) {
  const normalizedEmail = normalizeEmail(email);
  const [existingIdentity, existingProfile] = await Promise.all([
    AuthIdentity.findOne({ provider: 'password', normalizedEmail }),
    findCustomerProfileByEmail(normalizedEmail),
  ]);

  if (existingIdentity || existingProfile) {
    return { accepted: true, message: genericRecoveryMessage };
  }

  const passwordHash = await bcrypt.hash(password, bcryptCost);
  const accountId = new mongoose.Types.ObjectId();
  const identityId = new mongoose.Types.ObjectId();
  const notificationId = new mongoose.Types.ObjectId();
  const operationId = randomUUID();
  const verification = prepareEmailVerification();
  const preparedProfile = {
    _id: accountId,
    fullName: fullName.trim(),
    email: normalizedEmail,
    normalizedEmail,
  };
  const notification = prepareEmailNotification({
    ...verificationEmail(normalizedEmail, verification.token),
    notificationId,
    operationId,
    authIdentityId: identityId,
    authPurpose: 'verification',
    authTokenHash: verification.tokenHash,
  });

  try {
    await withTransaction(async (session) => {
      await createCustomerProfile({ ...preparedProfile, session });
      await AuthIdentity.create(
        [
          {
            _id: identityId,
            accountId,
            provider: 'password',
            normalizedEmail,
            passwordHash,
            verificationTokenHash: verification.tokenHash,
            verificationTokenExpiresAt: verification.expiresAt,
          },
        ],
        { session }
      );
      await enqueueEmail({ notification, session });
    });
  } catch (error) {
    if (error?.code === 11000) {
      return { accepted: true, message: genericRecoveryMessage };
    }
    throw error;
  }

  return { accepted: true, message: genericRecoveryMessage };
}

export async function loginCustomer({ email, password }) {
  const identity = await findPasswordIdentity(normalizeEmail(email));
  if (!identity) {
    throw new ApiError(401, genericLoginFailure, null, 'AUTHENTICATION_FAILED');
  }

  if (identity.lockedUntil && identity.lockedUntil > new Date()) {
    throw new ApiError(401, genericLoginFailure, null, 'AUTHENTICATION_FAILED');
  }

  const passwordMatches = await bcrypt.compare(password, identity.passwordHash);
  if (!passwordMatches) {
    await recordFailedPasswordAttempt(identity);
    throw new ApiError(401, genericLoginFailure, null, 'AUTHENTICATION_FAILED');
  }

  if (!identity.emailVerifiedAt) {
    throw new ApiError(
      403,
      'Verify your email address before signing in.',
      null,
      'EMAIL_NOT_VERIFIED'
    );
  }

  const profile = await requireActiveCustomer(identity.accountId);
  await AuthIdentity.updateOne(
    { _id: identity._id },
    { $set: { failedLoginAttempts: 0, lockedUntil: null } }
  );
  return createSession(identity.accountId, profile);
}

export async function verifyEmail(token) {
  const tokenHash = hashOpaqueToken(token);
  const now = new Date();
  const identity = await withTransaction(async (session) => {
    const updatedIdentity = await AuthIdentity.findOneAndUpdate(
      {
        provider: 'password',
        verificationTokenHash: tokenHash,
        verificationTokenExpiresAt: { $gt: now },
      },
      {
        $set: { emailVerifiedAt: now },
        $unset: { verificationTokenHash: 1, verificationTokenExpiresAt: 1 },
      },
      { new: true, session }
    );

    if (updatedIdentity) {
      await supersedeAuthNotifications({
        authIdentityId: updatedIdentity._id,
        authPurpose: 'verification',
        session,
      });
    }

    return updatedIdentity;
  });

  if (!identity) {
    throw new ApiError(
      400,
      'This verification link is invalid, expired, or already used.',
      null,
      'VERIFICATION_TOKEN_INVALID'
    );
  }

  return { verified: true };
}

export async function resendVerification({ email }) {
  const identity = await findPasswordIdentity(normalizeEmail(email));
  if (identity && !identity.emailVerifiedAt) {
    const verification = prepareEmailVerification();
    const notificationId = new mongoose.Types.ObjectId();
    const operationId = randomUUID();
    const notification = prepareEmailNotification({
      ...verificationEmail(identity.normalizedEmail, verification.token),
      notificationId,
      operationId,
      authIdentityId: identity._id,
      authPurpose: 'verification',
      authTokenHash: verification.tokenHash,
    });

    await withTransaction(async (session) => {
      const updated = await AuthIdentity.updateOne(
        {
          _id: identity._id,
          provider: 'password',
          emailVerifiedAt: null,
          ...tokenObservation('verificationTokenHash', identity.verificationTokenHash),
        },
        {
          $set: {
            verificationTokenHash: verification.tokenHash,
            verificationTokenExpiresAt: verification.expiresAt,
          },
        },
        { session }
      );

      if (updated.matchedCount !== 1) {
        return;
      }

      await supersedeAuthNotifications({
        authIdentityId: identity._id,
        authPurpose: 'verification',
        session,
      });
      await enqueueEmail({ notification, session });
    });
  }

  return { accepted: true, message: genericRecoveryMessage };
}

export async function authenticateWithGoogle({ idToken }) {
  const googleIdentity = await verifyGoogleIdentity(idToken);
  const normalizedEmail = normalizeEmail(googleIdentity.email);
  const diagnostics = createGoogleSignInDiagnostics();
  const [existingGoogleIdentity, existingAdminIdentity] = await Promise.all([
    runGoogleSignInDatabaseOperation(
      diagnostics,
      'initial-customer-google-identity-lookup',
      () =>
        AuthIdentity.findOne({
          provider: 'google',
          providerSubject: googleIdentity.subject,
        }),
      summarizeLookup
    ),
    runGoogleSignInDatabaseOperation(
      diagnostics,
      'initial-administrator-google-identity-lookup',
      () =>
        AdminAuthIdentity.findOne({
          provider: 'google',
          providerSubject: googleIdentity.subject,
        }),
      summarizeLookup
    ),
  ]);

  if (existingGoogleIdentity && existingAdminIdentity) {
    throw new ApiError(
      409,
      'This Google identity is associated with another account.',
      null,
      'IDENTITY_CONFLICT'
    );
  }

  if (existingAdminIdentity) {
    throw new ApiError(
      409,
      'This Google identity is associated with another account.',
      null,
      'IDENTITY_CONFLICT'
    );
  }

  if (existingGoogleIdentity) {
    const profile = await requireActiveCustomer(existingGoogleIdentity.accountId, diagnostics);
    const preparedSession = prepareSession(existingGoogleIdentity.accountId);
    try {
      await runGoogleSignInDatabaseOperation(
        diagnostics,
        'existing-customer-google-identity-transaction',
        () =>
          withTransaction(async (session) => {
            await claimGoogleIdentityOwnership({
              providerSubject: googleIdentity.subject,
              accountType: 'customer',
              accountId: existingGoogleIdentity.accountId,
              identityId: existingGoogleIdentity._id,
              session,
              diagnostics,
            });
            await persistSession(preparedSession, session, diagnostics);
          })
      );
    } catch (error) {
      if (error?.code !== 11000) {
        throw error;
      }

      const ownership = await runGoogleSignInDatabaseOperation(
        diagnostics,
        'duplicate-key-recovery-ownership-lookup',
        () =>
          GoogleIdentityOwnership.findOne({
            providerSubject: googleIdentity.subject,
          }),
        summarizeLookup
      );
      if (
        !isGoogleIdentityOwner(ownership, {
          accountType: 'customer',
          accountId: existingGoogleIdentity.accountId,
          identityId: existingGoogleIdentity._id,
        })
      ) {
        throw new ApiError(
          409,
          'This Google identity is associated with another account.',
          null,
          'IDENTITY_CONFLICT'
        );
      }
      return createSession(existingGoogleIdentity.accountId, profile, { diagnostics });
    }

    return createSessionResponse(existingGoogleIdentity.accountId, profile, preparedSession);
  }

  const [passwordIdentity, existingProfile] = await Promise.all([
    runGoogleSignInDatabaseOperation(
      diagnostics,
      'password-identity-by-email-lookup',
      () => AuthIdentity.findOne({ provider: 'password', normalizedEmail }),
      summarizeLookup
    ),
    runGoogleSignInDatabaseOperation(
      diagnostics,
      'customer-profile-by-email-lookup',
      () => findCustomerProfileByEmail(normalizedEmail),
      summarizeLookup
    ),
  ]);

  if (passwordIdentity || existingProfile) {
    if (
      !hasAuthoritativeGoogleEmail(googleIdentity) ||
      !passwordIdentity?.emailVerifiedAt ||
      !existingProfile ||
      existingProfile.status !== 'active' ||
      String(passwordIdentity.accountId) !== String(existingProfile._id) ||
      passwordIdentity.normalizedEmail !== normalizedEmail ||
      existingProfile.normalizedEmail !== normalizedEmail
    ) {
      throw new ApiError(
        403,
        'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
        null,
        'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
      );
    }

    const preparedSession = prepareSession(existingProfile._id);
    try {
      const profile = await runGoogleSignInDatabaseOperation(
        diagnostics,
        'existing-customer-account-resolution-transaction',
        () =>
          withTransaction(async (session) => {
            const currentGoogleIdentity = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-customer-google-identity-lookup',
              () =>
                AuthIdentity.findOne({
                  provider: 'google',
                  providerSubject: googleIdentity.subject,
                }).session(session),
              summarizeLookup
            );
            const currentAdminIdentity = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-administrator-google-identity-lookup',
              () =>
                AdminAuthIdentity.findOne({
                  provider: 'google',
                  providerSubject: googleIdentity.subject,
                }).session(session),
              summarizeLookup
            );
            const currentPasswordIdentity = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-password-identity-lookup',
              () =>
                AuthIdentity.findOne({
                  provider: 'password',
                  normalizedEmail,
                }).session(session),
              summarizeLookup
            );
            const currentProfile = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-customer-profile-by-email-lookup',
              () => findCustomerProfileByEmail(normalizedEmail, session),
              summarizeLookup
            );

        if (currentAdminIdentity) {
          throw new ApiError(
            409,
            'This Google identity is associated with another account.',
            null,
            'IDENTITY_CONFLICT'
          );
        }

        if (currentGoogleIdentity) {
          if (String(currentGoogleIdentity.accountId) !== String(existingProfile._id)) {
            throw new ApiError(
              409,
              'This Google identity is associated with another account.',
              null,
              'IDENTITY_CONFLICT'
            );
          }
          if (!currentProfile || currentProfile.status !== 'active') {
            throw new ApiError(
              403,
              'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
              null,
              'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
            );
          }
          await claimGoogleIdentityOwnership({
            providerSubject: googleIdentity.subject,
            accountType: 'customer',
            accountId: currentProfile._id,
            identityId: currentGoogleIdentity._id,
            session,
            diagnostics,
          });
          await persistSession(preparedSession, session, diagnostics);
          return currentProfile;
        }

        if (
          !currentPasswordIdentity?.emailVerifiedAt ||
          !currentProfile ||
          currentProfile.status !== 'active' ||
          String(currentPasswordIdentity.accountId) !== String(currentProfile._id) ||
          currentPasswordIdentity.normalizedEmail !== normalizedEmail ||
          currentProfile.normalizedEmail !== normalizedEmail
        ) {
          throw new ApiError(
            403,
            'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
            null,
            'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
          );
        }

        const identityId = new mongoose.Types.ObjectId();
        await runGoogleSignInDatabaseOperation(
          diagnostics,
          'customer-google-identity-creation',
          () =>
            AuthIdentity.create(
              [
                {
                  _id: identityId,
                  accountId: currentProfile._id,
                  provider: 'google',
                  providerSubject: googleIdentity.subject,
                  normalizedEmail,
                  emailVerifiedAt: new Date(),
                },
              ],
              { session }
            )
        );
        await claimGoogleIdentityOwnership({
          providerSubject: googleIdentity.subject,
          accountType: 'customer',
          accountId: currentProfile._id,
          identityId,
          session,
          diagnostics,
        });
        await persistSession(preparedSession, session, diagnostics);
        return currentProfile;
          })
      );

      return createSessionResponse(existingProfile._id, profile, preparedSession);
    } catch (error) {
      if (error?.code !== 11000) {
        throw error;
      }

      const [linkedIdentity, linkedAdminIdentity, ownership] = await Promise.all([
        runGoogleSignInDatabaseOperation(
          diagnostics,
          'duplicate-key-recovery-customer-google-identity-lookup',
          () =>
            AuthIdentity.findOne({
              provider: 'google',
              providerSubject: googleIdentity.subject,
            }),
          summarizeLookup
        ),
        runGoogleSignInDatabaseOperation(
          diagnostics,
          'duplicate-key-recovery-administrator-google-identity-lookup',
          () =>
            AdminAuthIdentity.findOne({
              provider: 'google',
              providerSubject: googleIdentity.subject,
            }),
          summarizeLookup
        ),
        runGoogleSignInDatabaseOperation(
          diagnostics,
          'duplicate-key-recovery-ownership-lookup',
          () => GoogleIdentityOwnership.findOne({ providerSubject: googleIdentity.subject }),
          summarizeLookup
        ),
      ]);
      if (linkedAdminIdentity || (ownership && ownership.accountType !== 'customer')) {
        throw new ApiError(
          409,
          'This Google identity is associated with another account.',
          null,
          'IDENTITY_CONFLICT'
        );
      }
      if (
        linkedIdentity &&
        String(linkedIdentity.accountId) === String(existingProfile._id) &&
        isGoogleIdentityOwner(ownership, {
          accountType: 'customer',
          accountId: linkedIdentity.accountId,
          identityId: linkedIdentity._id,
        })
      ) {
        const profile = await requireActiveCustomer(linkedIdentity.accountId, diagnostics);
        return createSession(linkedIdentity.accountId, profile, { diagnostics });
      }
      if (linkedIdentity) {
        throw new ApiError(
          409,
          'This Google identity is associated with another account.',
          null,
          'IDENTITY_CONFLICT'
        );
      }
      throw new ApiError(
        403,
        'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
        null,
        'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
      );
    }
  }

  if (!passwordIdentity && !existingProfile) {
    const accountId = new mongoose.Types.ObjectId();
    const identityId = new mongoose.Types.ObjectId();
    const preparedSession = prepareSession(accountId);
    const createdAt = new Date();

    try {
      const resolved = await runGoogleSignInDatabaseOperation(
        diagnostics,
        'new-customer-google-resolution-transaction',
        () =>
          withTransaction(async (session) => {
            const currentGoogleIdentity = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-customer-google-identity-lookup',
              () =>
                AuthIdentity.findOne({
                  provider: 'google',
                  providerSubject: googleIdentity.subject,
                }).session(session),
              summarizeLookup
            );
            const currentAdminIdentity = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-administrator-google-identity-lookup',
              () =>
                AdminAuthIdentity.findOne({
                  provider: 'google',
                  providerSubject: googleIdentity.subject,
                }).session(session),
              summarizeLookup
            );
            const currentPasswordIdentity = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-password-identity-lookup',
              () =>
                AuthIdentity.findOne({ provider: 'password', normalizedEmail }).session(
                  session
                ),
              summarizeLookup
            );
            const currentProfile = await runGoogleSignInDatabaseOperation(
              diagnostics,
              'transaction-customer-profile-by-email-lookup',
              () => findCustomerProfileByEmail(normalizedEmail, session),
              summarizeLookup
            );

        if (currentAdminIdentity) {
          throw new ApiError(
            409,
            'This Google identity is associated with another account.',
            null,
            'IDENTITY_CONFLICT'
          );
        }
        if (currentGoogleIdentity) {
          const currentGoogleProfile = await runGoogleSignInDatabaseOperation(
            diagnostics,
            'transaction-customer-profile-by-account-id-lookup',
            () => getCustomerProfile(currentGoogleIdentity.accountId, session),
            summarizeLookup
          );
          if (!currentGoogleProfile || currentGoogleProfile.status !== 'active') {
            throw new ApiError(
              401,
              'Google authentication failed.',
              null,
              'AUTHENTICATION_FAILED'
            );
          }
          preparedSession.document.accountId = currentGoogleProfile._id;
          await claimGoogleIdentityOwnership({
            providerSubject: googleIdentity.subject,
            accountType: 'customer',
            accountId: currentGoogleProfile._id,
            identityId: currentGoogleIdentity._id,
            session,
            diagnostics,
          });
          await persistSession(preparedSession, session, diagnostics);
          return { accountId: currentGoogleProfile._id, profile: currentGoogleProfile };
        }
        if (currentPasswordIdentity || currentProfile) {
          throw new ApiError(
            403,
            'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
            null,
            'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
          );
        }

        const customer = await runGoogleSignInDatabaseOperation(
          diagnostics,
          'customer-profile-creation',
          () =>
            createCustomerProfile({
              _id: accountId,
              fullName: googleIdentity.name,
              email: normalizedEmail,
              normalizedEmail,
              session,
            })
        );
        await runGoogleSignInDatabaseOperation(
          diagnostics,
          'customer-google-identity-creation',
          () =>
            AuthIdentity.create(
              [
                {
                  _id: identityId,
                  accountId,
                  provider: 'google',
                  providerSubject: googleIdentity.subject,
                  normalizedEmail,
                  emailVerifiedAt: createdAt,
                },
              ],
              { session }
            )
        );
        await claimGoogleIdentityOwnership({
          providerSubject: googleIdentity.subject,
          accountType: 'customer',
          accountId,
          identityId,
          session,
          diagnostics,
        });
        await persistSession(preparedSession, session, diagnostics);
        return { accountId, profile: customer };
          })
      );
      return createSessionResponse(resolved.accountId, resolved.profile, preparedSession);
    } catch (error) {
      if (error?.code !== 11000) {
        throw error;
      }

      const [linkedIdentity, linkedAdminIdentity, accountByEmail, ownership] =
        await Promise.all([
          runGoogleSignInDatabaseOperation(
            diagnostics,
            'duplicate-key-recovery-customer-google-identity-lookup',
            () =>
              AuthIdentity.findOne({
                provider: 'google',
                providerSubject: googleIdentity.subject,
              }),
            summarizeLookup
          ),
          runGoogleSignInDatabaseOperation(
            diagnostics,
            'duplicate-key-recovery-administrator-google-identity-lookup',
            () =>
              AdminAuthIdentity.findOne({
                provider: 'google',
                providerSubject: googleIdentity.subject,
              }),
            summarizeLookup
          ),
          runGoogleSignInDatabaseOperation(
            diagnostics,
            'duplicate-key-recovery-customer-profile-by-email-lookup',
            () => findCustomerProfileByEmail(normalizedEmail),
            summarizeLookup
          ),
          runGoogleSignInDatabaseOperation(
            diagnostics,
            'duplicate-key-recovery-ownership-lookup',
            () => GoogleIdentityOwnership.findOne({ providerSubject: googleIdentity.subject }),
            summarizeLookup
          ),
        ]);

      if (linkedAdminIdentity) {
        throw new ApiError(
          409,
          'This Google identity is associated with another account.',
          null,
          'IDENTITY_CONFLICT'
        );
      }
      if (
        linkedIdentity &&
        isGoogleIdentityOwner(ownership, {
          accountType: 'customer',
          accountId: linkedIdentity.accountId,
          identityId: linkedIdentity._id,
        })
      ) {
        const profile = await requireActiveCustomer(linkedIdentity.accountId, diagnostics);
        return createSession(linkedIdentity.accountId, profile, { diagnostics });
      }
      if (accountByEmail) {
        throw new ApiError(
          403,
          'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
          null,
          'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
        );
      }
      throw new ApiError(
        409,
        'This Google identity is associated with another account.',
        null,
        'IDENTITY_CONFLICT'
      );
    }
  }

  throw new ApiError(
    403,
    'Google sign-in could not safely resolve this account. Sign in using an existing account method or use account recovery.',
    null,
    'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED'
  );
}

export async function linkGoogleIdentity({ accountId, idToken, password }) {
  const googleIdentity = await verifyGoogleIdentity(idToken);
  const passwordIdentity = await AuthIdentity.findOne({
    provider: 'password',
    accountId,
  }).select('+passwordHash');

  if (
    !passwordIdentity ||
    !passwordIdentity.emailVerifiedAt ||
    !(await bcrypt.compare(password, passwordIdentity.passwordHash))
  ) {
    throw new ApiError(401, genericLoginFailure, null, 'AUTHENTICATION_FAILED');
  }

  if (passwordIdentity.normalizedEmail !== normalizeEmail(googleIdentity.email)) {
    throw new ApiError(
      409,
      'The Google identity must have the verified email address on this account.',
      null,
      'IDENTITY_CONFLICT'
    );
  }

  const identityId = new mongoose.Types.ObjectId();
  try {
    await withTransaction(async (session) => {
      const existingGoogleIdentity = await AuthIdentity.findOne({
        provider: 'google',
        providerSubject: googleIdentity.subject,
      }).session(session);
      const existingAdminIdentity = await AdminAuthIdentity.findOne({
        provider: 'google',
        providerSubject: googleIdentity.subject,
      }).session(session);
      const ownership = await GoogleIdentityOwnership.findOne({
        providerSubject: googleIdentity.subject,
      }).session(session);
      if (existingGoogleIdentity || existingAdminIdentity || ownership) {
        throw new ApiError(
          409,
          'This Google identity is already associated with an account.',
          null,
          'IDENTITY_CONFLICT'
        );
      }

      await AuthIdentity.create(
        [
          {
            _id: identityId,
            accountId,
            provider: 'google',
            providerSubject: googleIdentity.subject,
            normalizedEmail: normalizeEmail(googleIdentity.email),
            emailVerifiedAt: new Date(),
          },
        ],
        { session }
      );
      await claimGoogleIdentityOwnership({
        providerSubject: googleIdentity.subject,
        accountType: 'customer',
        accountId,
        identityId,
        session,
      });
    });
  } catch (error) {
    if (error?.code === 11000) {
      throw new ApiError(
        409,
        'This Google identity is already associated with an account.',
        null,
        'IDENTITY_CONFLICT'
      );
    }
    throw error;
  }

  return { linked: true };
}

export async function requestPasswordReset({ email }) {
  const identity = await findPasswordIdentity(normalizeEmail(email));
  if (identity) {
    const token = createOpaqueToken();
    const tokenHash = hashOpaqueToken(token);
    const expiresAt = expiresAfterMinutes(env.AUTH_PASSWORD_RESET_TOKEN_TTL_MINUTES);
    const notificationId = new mongoose.Types.ObjectId();
    const operationId = randomUUID();
    const notification = prepareEmailNotification({
      ...passwordResetEmail(identity.normalizedEmail, token),
      notificationId,
      operationId,
      authIdentityId: identity._id,
      authPurpose: 'password-reset',
      authTokenHash: tokenHash,
    });

    await withTransaction(async (session) => {
      const updated = await AuthIdentity.updateOne(
        {
          _id: identity._id,
          provider: 'password',
          ...tokenObservation(
            'passwordResetTokenHash',
            identity.passwordResetTokenHash
          ),
        },
        {
          $set: {
            passwordResetTokenHash: tokenHash,
            passwordResetTokenExpiresAt: expiresAt,
          },
        },
        { session }
      );

      if (updated.matchedCount !== 1) {
        return;
      }

      await supersedeAuthNotifications({
        authIdentityId: identity._id,
        authPurpose: 'password-reset',
        session,
      });
      await enqueueEmail({ notification, session });
    });
  }

  return { accepted: true, message: genericRecoveryMessage };
}

export async function resetCustomerPassword({ token, password }) {
  const passwordHash = await bcrypt.hash(password, bcryptCost);
  const tokenHash = hashOpaqueToken(token);
  const now = new Date();
  const observedIdentity = await AuthIdentity.findOne({
    provider: 'password',
    passwordResetTokenHash: tokenHash,
    passwordResetTokenExpiresAt: { $gt: now },
  }).select('normalizedEmail');

  if (!observedIdentity) {
    throw new ApiError(
      400,
      'This password reset link is invalid, expired, or already used.',
      null,
      'PASSWORD_RESET_TOKEN_INVALID'
    );
  }

  const notificationId = new mongoose.Types.ObjectId();
  const operationId = randomUUID();
  const notification = prepareEmailNotification({
    type: 'customer-password-changed',
    to: observedIdentity.normalizedEmail,
    subject: 'Your FifthAisle password was changed',
    text: 'Your FifthAisle password was changed. If you did not make this change, contact support.',
    notificationId,
    operationId,
  });
  const identity = await withTransaction(async (session) => {
    const updatedIdentity = await AuthIdentity.findOneAndUpdate(
      {
        _id: observedIdentity._id,
        provider: 'password',
        passwordResetTokenHash: tokenHash,
        passwordResetTokenExpiresAt: { $gt: now },
      },
      {
        $set: { passwordHash, failedLoginAttempts: 0, lockedUntil: null },
        $unset: { passwordResetTokenHash: 1, passwordResetTokenExpiresAt: 1 },
      },
      { new: true, session }
    );

    if (!updatedIdentity) {
      return null;
    }

    await AuthSession.updateMany(
      { accountId: updatedIdentity.accountId, revokedAt: null },
      { $set: { revokedAt: now } },
      { session }
    );
    await supersedeAuthNotifications({
      authIdentityId: updatedIdentity._id,
      authPurpose: 'password-reset',
      session,
    });
    await enqueueEmail({ notification, session });

    return updatedIdentity;
  });

  if (!identity) {
    throw new ApiError(
      400,
      'This password reset link is invalid, expired, or already used.',
      null,
      'PASSWORD_RESET_TOKEN_INVALID'
    );
  }

  return { changed: true };
}

export async function restoreCsrfToken(refreshToken) {
  if (!refreshToken) {
    return { csrfToken: null };
  }

  const session = await AuthSession.findOne({
    refreshTokenHash: hashOpaqueToken(refreshToken),
    revokedAt: null,
    expiresAt: { $gt: new Date() },
    lastActivityAt: {
      $gt: new Date(Date.now() - sessionInactivityLimitDays * 24 * 60 * 60_000),
    },
  });

  if (!session) {
    return { csrfToken: null };
  }

  return { csrfToken: createCsrfToken(session._id, refreshToken) };
}

function assertCsrfToken(session, refreshToken, csrfToken) {
  if (!csrfTokensMatch(csrfToken, createCsrfToken(session._id, refreshToken))) {
    throw new ApiError(403, 'The request could not be verified.', null, 'CSRF_VALIDATION_FAILED');
  }
}

export async function refreshCustomerSession({ refreshToken, csrfToken }) {
  if (!refreshToken) {
    throw new ApiError(401, 'Your session has expired. Please sign in again.', null, 'SESSION_EXPIRED');
  }

  const now = new Date();
  const session = await AuthSession.findOne({
    refreshTokenHash: hashOpaqueToken(refreshToken),
    revokedAt: null,
  });

  if (!session) {
    throw new ApiError(401, 'Your session has expired. Please sign in again.', null, 'SESSION_EXPIRED');
  }
  assertCsrfToken(session, refreshToken, csrfToken);

  const inactivityCutoff = new Date(
    now.getTime() - sessionInactivityLimitDays * 24 * 60 * 60_000
  );
  if (session.expiresAt <= now || session.lastActivityAt <= inactivityCutoff) {
    session.revokedAt = now;
    await session.save();
    throw new ApiError(401, 'Your session has expired. Please sign in again.', null, 'SESSION_EXPIRED');
  }

  const profile = await requireActiveCustomer(session.accountId);
  const newRefreshToken = createOpaqueToken();
  const newCsrfToken = createCsrfToken(session._id, newRefreshToken);
  const rotatedSession = await AuthSession.findOneAndUpdate(
    {
      _id: session._id,
      refreshTokenHash: hashOpaqueToken(refreshToken),
      revokedAt: null,
      expiresAt: { $gt: now },
      lastActivityAt: { $gt: inactivityCutoff },
    },
    {
      $set: {
        refreshTokenHash: hashOpaqueToken(newRefreshToken),
        lastActivityAt: now,
      },
    },
    { new: true }
  );

  if (!rotatedSession) {
    throw new ApiError(401, 'Your session has expired. Please sign in again.', null, 'SESSION_EXPIRED');
  }

  return {
    accessToken: createAccessToken(session.accountId, session._id),
    refreshToken: newRefreshToken,
    csrfToken: newCsrfToken,
    refreshExpiresAt: rotatedSession.expiresAt,
    customer: publicCustomer(profile),
  };
}

export async function logoutCustomerSession({ refreshToken, csrfToken }) {
  if (!refreshToken) {
    return { loggedOut: true };
  }

  const session = await AuthSession.findOne({
    refreshTokenHash: hashOpaqueToken(refreshToken),
    revokedAt: null,
  });

  if (session) {
    assertCsrfToken(session, refreshToken, csrfToken);
    session.revokedAt = new Date();
    await session.save();
  }

  return { loggedOut: true };
}

export async function resolveCustomerAccessToken(token) {
  let claims;
  try {
    claims = verifyAccessToken(token);
  } catch {
    return null;
  }

  if (
    claims?.accountType !== 'customer' ||
    !claims.sub ||
    !claims.sid
  ) {
    return null;
  }

  const now = new Date();
  const inactivityCutoff = new Date(
    now.getTime() - sessionInactivityLimitDays * 24 * 60 * 60_000
  );
  const session = await AuthSession.findOne({
    _id: claims.sid,
    accountId: claims.sub,
    revokedAt: null,
    expiresAt: { $gt: now },
    lastActivityAt: { $gt: inactivityCutoff },
  });

  if (!session) {
    return null;
  }

  const profile = await getCustomerProfile(claims.sub);
  if (!profile || profile.status !== 'active') {
    return null;
  }

  const updated = await AuthSession.updateOne(
    {
      _id: session._id,
      revokedAt: null,
      expiresAt: { $gt: now },
      lastActivityAt: { $gt: inactivityCutoff },
    },
    { $set: { lastActivityAt: now } }
  );
  if (!updated.matchedCount) {
    return null;
  }

  return {
    accountId: String(profile._id),
    sessionId: String(session._id),
    customer: publicCustomer(profile),
  };
}
