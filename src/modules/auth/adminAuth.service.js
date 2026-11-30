import bcrypt from 'bcryptjs';
import { randomBytes } from 'node:crypto';
import mongoose from 'mongoose';

import { withTransaction } from '../../database/transaction.js';
import { ApiError } from '../../utils/ApiError.js';
import { ADMIN_PERMISSIONS } from '../admin/admin.model.js';
import { createAdminAccount, findAdminAccountByEmail, getAdminAccount } from '../admin/admin.service.js';
import { findCustomerProfileByEmail } from '../users/user.service.js';
import { AuthIdentity } from './authIdentity.model.js';
import { AdminAuthChallenge } from './adminAuthChallenge.model.js';
import { AdminAuthIdentity } from './adminAuthIdentity.model.js';
import { AdminAuthSession } from './adminAuthSession.model.js';
import { claimGoogleIdentityOwnership } from './googleIdentityOwnership.model.js';
import { hasAuthoritativeGoogleEmail, verifyGoogleIdentity } from './googleIdentity.service.js';
import {
  createAccessToken,
  createCsrfToken,
  createOpaqueToken,
  csrfTokensMatch,
  hashOpaqueToken,
  verifyAccessToken,
} from './auth.crypto.js';
import {
  enqueueEmail,
  prepareEmailNotification,
  supersedeChallengeNotifications,
} from '../notifications/notification.service.js';

const bcryptCost = 12;
const failedLoginLimit = 10;
const loginLockDurationMs = 15 * 60 * 1000;
const otpLifetimeMs = 10 * 60 * 1000;
const otpAttemptLimit = 5;
const otpResendCooldownMs = 60 * 1000;
const otpResendLimit = 5;
const sessionAbsoluteLifetimeDays = 30;
const sessionInactivityLimitMs = 30 * 60 * 1000;
const genericAdminLoginFailure = 'Administrator authentication could not be completed.';
const invalidChallengeMessage = 'The administrator verification could not be completed. Sign in again.';

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function publicAdmin(account) {
  return {
    id: String(account._id),
    fullName: account.fullName,
    email: account.email,
    role: account.role,
    permissions: account.permissions,
  };
}

function isEligibleAdmin(account) {
  return Boolean(
    account &&
      account.status === 'active' &&
      account.role === 'administrator' &&
      account.emailVerifiedAt
  );
}

function generateOtp() {
  const value = randomBytes(4).readUInt32BE(0) % 1000000;
  return String(value).padStart(6, '0');
}

function challengeQuery(challengeToken, purpose) {
  return {
    tokenHash: hashOpaqueToken(challengeToken),
    purpose,
    consumedAt: null,
    expiresAt: { $gt: new Date() },
    failedAttempts: { $lt: otpAttemptLimit },
  };
}

async function findPasswordIdentity(normalizedEmail) {
  return AdminAuthIdentity.findOne({ provider: 'password', normalizedEmail }).select('+passwordHash');
}

async function recordFailedPasswordAttempt(identity) {
  const updated = await AdminAuthIdentity.findByIdAndUpdate(
    identity._id,
    { $inc: { failedLoginAttempts: 1 } },
    { new: true }
  );
  if (updated?.failedLoginAttempts >= failedLoginLimit) {
    await AdminAuthIdentity.updateOne(
      { _id: identity._id },
      { $set: { lockedUntil: new Date(Date.now() + loginLockDurationMs) } }
    );
  }
}

async function enqueueOtpChallenge({
  purpose,
  accountId = null,
  identityId = null,
  pending = null,
  session,
}) {
  const challengeToken = createOpaqueToken();
  const otp = generateOtp();
  const now = new Date();
  const [challenge] = await AdminAuthChallenge.create(
    [{
      accountId,
      identityId,
      tokenHash: hashOpaqueToken(challengeToken),
      purpose,
      otpHash: hashOpaqueToken(otp),
      pendingFullName: pending?.fullName,
      pendingEmail: pending?.email,
      pendingNormalizedEmail: pending?.normalizedEmail,
      pendingPasswordHash: pending?.passwordHash,
      resendAvailableAt: new Date(now.getTime() + otpResendCooldownMs),
      expiresAt: new Date(now.getTime() + otpLifetimeMs),
    }],
    session ? { session } : undefined
  );

  const notificationId = new mongoose.Types.ObjectId();
  const operationId = `${purpose}:${challenge._id}`;
  const subject =
    purpose === 'registration'
      ? 'Verify your FifthAisle administrator registration'
      : 'Your FifthAisle administrator login code';
  const notification = prepareEmailNotification({
    type: purpose === 'registration' ? 'admin-registration-otp' : 'admin-login-otp',
    to: pending?.email || pending?.registeredEmail,
    subject,
    text:
      `Your FifthAisle administrator verification code is ${otp}. ` +
      'It expires in 10 minutes and can only be used once.',
    notificationId,
    operationId,
    authPurpose: purpose === 'registration' ? 'admin-registration-otp' : 'admin-login-otp',
    authTokenHash: hashOpaqueToken(otp),
    authChallengeId: challenge._id,
  });

  await enqueueEmail({ notification, session });

  return {
    challengeToken,
    purpose,
    email: pending?.email || pending?.registeredEmail,
  };
}

async function incrementChallengeFailure(challengeId) {
  await AdminAuthChallenge.updateOne(
    { _id: challengeId, consumedAt: null, failedAttempts: { $lt: otpAttemptLimit } },
    { $inc: { failedAttempts: 1 } }
  );
}

function prepareAdminSession(accountId) {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + sessionAbsoluteLifetimeDays * 24 * 60 * 60 * 1000);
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

async function createAdminSession(account, prepared, session) {
  await AdminAuthSession.create([prepared.document], session ? { session } : undefined);
  return {
    accessToken: createAccessToken(account._id, prepared.sessionId, 'admin'),
    refreshToken: prepared.refreshToken,
    csrfToken: createCsrfToken(prepared.sessionId, prepared.refreshToken),
    refreshExpiresAt: prepared.expiresAt,
    administrator: publicAdmin(account),
  };
}

export async function registerAdministrator({ fullName, email, password, confirmPassword }) {
  const normalizedEmail = normalizeEmail(email);
  if (password !== confirmPassword) {
    throw new ApiError(400, 'Passwords do not match.', null, 'ADMIN_PASSWORD_MISMATCH');
  }
  const [adminAccount, adminIdentity, customerIdentity, customerProfile] = await Promise.all([
    findAdminAccountByEmail(normalizedEmail),
    AdminAuthIdentity.findOne({ normalizedEmail }),
    AuthIdentity.findOne({ normalizedEmail }),
    findCustomerProfileByEmail(normalizedEmail),
  ]);
  if (adminAccount || adminIdentity || customerIdentity || customerProfile) {
    throw new ApiError(409, 'An account with this email already exists.', null, 'ADMIN_EMAIL_CONFLICT');
  }

  const passwordHash = await bcrypt.hash(password, bcryptCost);
  return withTransaction(async (session) => {
    await AdminAuthChallenge.updateMany(
      { purpose: 'registration', pendingNormalizedEmail: normalizedEmail, consumedAt: null },
      { $set: { consumedAt: new Date() } },
      { session }
    );
    return enqueueOtpChallenge({
      purpose: 'registration',
      pending: {
        fullName: fullName.trim(),
        email,
        normalizedEmail,
        passwordHash,
      },
      session,
    });
  });
}

export async function authenticateAdminWithPassword({ email, password }) {
  const identity = await findPasswordIdentity(normalizeEmail(email));
  if (!identity || (identity.lockedUntil && identity.lockedUntil > new Date())) {
    throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
  }
  if (!(await bcrypt.compare(password, identity.passwordHash))) {
    await recordFailedPasswordAttempt(identity);
    throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
  }
  const account = await getAdminAccount(identity.accountId);
  if (!isEligibleAdmin(account) || !identity.emailVerifiedAt || identity.normalizedEmail !== account.normalizedEmail) {
    throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
  }
  await AdminAuthIdentity.updateOne(
    { _id: identity._id },
    { $set: { failedLoginAttempts: 0, lockedUntil: null } }
  );
  return withTransaction(async (session) => {
    const challenge = await enqueueOtpChallenge({
      purpose: 'login',
      accountId: account._id,
      identityId: identity._id,
      pending: { registeredEmail: account.email },
      session,
    });
    return { ...challenge, administrator: publicAdmin(account) };
  });
}

export async function authenticateAdminWithGoogle({ idToken }) {
  const googleIdentity = await verifyGoogleIdentity(idToken);
  if (!hasAuthoritativeGoogleEmail(googleIdentity)) {
    throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
  }

  const normalizedEmail = normalizeEmail(googleIdentity.email);
  const customerIdentity = await AuthIdentity.findOne({
    provider: 'google',
    providerSubject: googleIdentity.subject,
  });
  if (customerIdentity) {
    throw new ApiError(409, 'This Google identity is associated with another account.', null, 'IDENTITY_CONFLICT');
  }

  let identity = await AdminAuthIdentity.findOne({
    provider: 'google',
    providerSubject: googleIdentity.subject,
  });
  let account = identity ? await getAdminAccount(identity.accountId) : await findAdminAccountByEmail(normalizedEmail);

  if (!isEligibleAdmin(account)) {
    throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
  }
  if (identity && identity.normalizedEmail !== account.normalizedEmail) {
    throw new ApiError(409, 'This Google identity is associated with another account.', null, 'IDENTITY_CONFLICT');
  }

  return withTransaction(async (session) => {
    if (!identity) {
      identity = await AdminAuthIdentity.findOne({
        provider: 'password',
        accountId: account._id,
      }).session(session);
      if (!identity || identity.normalizedEmail !== normalizedEmail) {
        throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
      }
      identity = await AdminAuthIdentity.create(
        [{
          accountId: account._id,
          provider: 'google',
          providerSubject: googleIdentity.subject,
          normalizedEmail,
          emailVerifiedAt: new Date(),
        }],
        { session }
      ).then(([created]) => created);
    }
    await claimGoogleIdentityOwnership({
      providerSubject: googleIdentity.subject,
      accountType: 'admin',
      accountId: account._id,
      identityId: identity._id,
      session,
    });
    return enqueueOtpChallenge({
      purpose: 'login',
      accountId: account._id,
      identityId: identity._id,
      pending: { registeredEmail: account.email },
      session,
    }).then((challenge) => ({ ...challenge, administrator: publicAdmin(account) }));
  });
}

export async function verifyAdminOtp({ challengeToken, otp }) {
  for (const purpose of ['registration', 'login']) {
    const challenge = await AdminAuthChallenge.findOne(challengeQuery(challengeToken, purpose)).select(
      '+otpHash +pendingFullName +pendingEmail +pendingNormalizedEmail +pendingPasswordHash'
    );
    if (!challenge) continue;

    let matches = false;
    if (typeof otp === 'string' && /^\d{6}$/.test(otp)) {
      const actual = Buffer.from(hashOpaqueToken(otp), 'hex');
      const expected = Buffer.from(challenge.otpHash, 'hex');
      matches = actual.length === expected.length && actual.equals(expected);
    }
    if (!matches) {
      await incrementChallengeFailure(challenge._id);
      throw new ApiError(401, 'The verification code is invalid or expired.', null, 'ADMIN_OTP_INVALID');
    }

    if (purpose === 'registration') {
      if (!challenge.pendingFullName || !challenge.pendingNormalizedEmail || !challenge.pendingPasswordHash) {
        throw new ApiError(401, invalidChallengeMessage, null, 'ADMIN_CHALLENGE_INVALID');
      }
      try {
        return await withTransaction(async (session) => {
          const consumed = await AdminAuthChallenge.findOneAndUpdate(
            {
              _id: challenge._id,
              purpose: 'registration',
              consumedAt: null,
              expiresAt: { $gt: new Date() },
              failedAttempts: { $lt: otpAttemptLimit },
              otpHash: challenge.otpHash,
            },
            { $set: { consumedAt: new Date() } },
            { new: true, session }
          );
          if (!consumed) {
            throw new ApiError(401, invalidChallengeMessage, null, 'ADMIN_CHALLENGE_INVALID');
          }
          const now = new Date();
          const accountId = new mongoose.Types.ObjectId();
          const identityId = new mongoose.Types.ObjectId();
          const account = await createAdminAccount(
            {
              _id: accountId,
              fullName: challenge.pendingFullName,
              email: challenge.pendingNormalizedEmail,
              normalizedEmail: challenge.pendingNormalizedEmail,
              status: 'active',
              role: 'administrator',
              permissions: [...ADMIN_PERMISSIONS],
              emailVerifiedAt: now,
            },
            session
          );
          await AdminAuthIdentity.create(
            [{
              _id: identityId,
              accountId,
              provider: 'password',
              normalizedEmail: challenge.pendingNormalizedEmail,
              passwordHash: challenge.pendingPasswordHash,
              emailVerifiedAt: now,
            }],
            { session }
          );
          await supersedeChallengeNotifications({
            authChallengeId: challenge._id,
            authPurpose: 'admin-registration-otp',
            session,
          });
          return { verified: true, purpose: 'registration', administrator: publicAdmin(account) };
        });
      } catch (error) {
        if (error?.code === 11000) {
          throw new ApiError(409, 'An account with this email already exists.', null, 'ADMIN_EMAIL_CONFLICT');
        }
        throw error;
      }
    }

    const account = await getAdminAccount(challenge.accountId);
    if (!isEligibleAdmin(account)) {
      throw new ApiError(401, genericAdminLoginFailure, null, 'ADMIN_AUTHENTICATION_FAILED');
    }
    const prepared = prepareAdminSession(account._id);
    return withTransaction(async (session) => {
      const consumed = await AdminAuthChallenge.findOneAndUpdate(
        {
          _id: challenge._id,
          purpose: 'login',
          consumedAt: null,
          expiresAt: { $gt: new Date() },
          failedAttempts: { $lt: otpAttemptLimit },
          otpHash: challenge.otpHash,
        },
        { $set: { consumedAt: new Date() } },
        { new: true, session }
      );
      if (!consumed) {
        throw new ApiError(401, invalidChallengeMessage, null, 'ADMIN_CHALLENGE_INVALID');
      }
      await supersedeChallengeNotifications({
        authChallengeId: challenge._id,
        authPurpose: 'admin-login-otp',
        session,
      });
      return createAdminSession(account, prepared, session);
    });
  }
  throw new ApiError(401, invalidChallengeMessage, null, 'ADMIN_CHALLENGE_INVALID');
}

export async function resendAdminOtp({ challengeToken, purpose }) {
  if (!['registration', 'login'].includes(purpose)) {
    throw new ApiError(400, 'The verification purpose is invalid.', null, 'ADMIN_OTP_PURPOSE_INVALID');
  }
  const challenge = await AdminAuthChallenge.findOne(challengeQuery(challengeToken, purpose)).select(
    '+pendingEmail'
  );
  if (!challenge) {
    throw new ApiError(401, invalidChallengeMessage, null, 'ADMIN_CHALLENGE_INVALID');
  }
  if (challenge.resendAvailableAt > new Date()) {
    throw new ApiError(429, 'Please wait before requesting another code.', null, 'ADMIN_OTP_RESEND_COOLDOWN');
  }
  if (challenge.resendCount >= otpResendLimit) {
    throw new ApiError(429, 'The verification code resend limit has been reached.', null, 'ADMIN_OTP_RESEND_LIMIT');
  }

  const otp = generateOtp();
  challenge.otpHash = hashOpaqueToken(otp);
  challenge.resendCount += 1;
  challenge.resendAvailableAt = new Date(Date.now() + otpResendCooldownMs);
  challenge.expiresAt = new Date(Date.now() + otpLifetimeMs);
  await challenge.save();
  await supersedeChallengeNotifications({
    authChallengeId: challenge._id,
    authPurpose: purpose === 'registration' ? 'admin-registration-otp' : 'admin-login-otp',
  });

  const email =
    purpose === 'registration'
      ? challenge.pendingEmail
      : (await getAdminAccount(challenge.accountId))?.email;
  if (!email) {
    throw new ApiError(401, invalidChallengeMessage, null, 'ADMIN_CHALLENGE_INVALID');
  }
  const notification = prepareEmailNotification({
    type: purpose === 'registration' ? 'admin-registration-otp' : 'admin-login-otp',
    to: email,
    subject: purpose === 'registration' ? 'Your FifthAisle registration code' : 'Your FifthAisle login code',
    text: `Your FifthAisle administrator verification code is ${otp}. It expires in 10 minutes and can only be used once.`,
    operationId: `${purpose}:${challenge._id}:${challenge.resendCount}`,
    authPurpose: purpose === 'registration' ? 'admin-registration-otp' : 'admin-login-otp',
    authTokenHash: hashOpaqueToken(otp),
    authChallengeId: challenge._id,
  });
  await enqueueEmail({ notification });
  return { resent: true };
}

async function requireActiveAdminSession(refreshToken) {
  if (!refreshToken) {
    throw new ApiError(401, 'Your administrator session has expired. Sign in again.', null, 'SESSION_EXPIRED');
  }
  const now = new Date();
  const session = await AdminAuthSession.findOne({ refreshTokenHash: hashOpaqueToken(refreshToken), revokedAt: null });
  if (!session) {
    throw new ApiError(401, 'Your administrator session has expired. Sign in again.', null, 'SESSION_EXPIRED');
  }
  const inactivityCutoff = new Date(now.getTime() - sessionInactivityLimitMs);
  if (session.expiresAt <= now || session.lastActivityAt <= inactivityCutoff) {
    await AdminAuthSession.updateOne({ _id: session._id, revokedAt: null }, { $set: { revokedAt: now } });
    throw new ApiError(401, 'Your administrator session has expired. Sign in again.', null, 'SESSION_EXPIRED');
  }
  const account = await getAdminAccount(session.accountId);
  if (!isEligibleAdmin(account)) {
    throw new ApiError(401, 'Your administrator session is no longer valid.', null, 'SESSION_EXPIRED');
  }
  return { session, account, now, inactivityCutoff };
}

function assertAdminCsrf(session, refreshToken, csrfToken) {
  if (!csrfTokensMatch(csrfToken, createCsrfToken(session._id, refreshToken))) {
    throw new ApiError(403, 'The request could not be verified.', null, 'CSRF_VALIDATION_FAILED');
  }
}

export async function restoreAdminCsrfToken(refreshToken) {
  if (!refreshToken) return { csrfToken: null };
  const now = new Date();
  const session = await AdminAuthSession.findOne({
    refreshTokenHash: hashOpaqueToken(refreshToken),
    revokedAt: null,
    expiresAt: { $gt: now },
    lastActivityAt: { $gt: new Date(now.getTime() - sessionInactivityLimitMs) },
  });
  return session ? { csrfToken: createCsrfToken(session._id, refreshToken) } : { csrfToken: null };
}

export async function refreshAdminSession({ refreshToken, csrfToken }) {
  const { session, account, now, inactivityCutoff } = await requireActiveAdminSession(refreshToken);
  assertAdminCsrf(session, refreshToken, csrfToken);
  const nextRefreshToken = createOpaqueToken();
  const rotated = await AdminAuthSession.findOneAndUpdate(
    {
      _id: session._id,
      refreshTokenHash: hashOpaqueToken(refreshToken),
      revokedAt: null,
      expiresAt: { $gt: now },
      lastActivityAt: { $gt: inactivityCutoff },
    },
    { $set: { refreshTokenHash: hashOpaqueToken(nextRefreshToken), lastActivityAt: now } },
    { new: true }
  );
  if (!rotated) {
    throw new ApiError(401, 'Your administrator session has expired. Sign in again.', null, 'SESSION_EXPIRED');
  }
  return {
    accessToken: createAccessToken(account._id, session._id, 'admin'),
    refreshToken: nextRefreshToken,
    csrfToken: createCsrfToken(session._id, nextRefreshToken),
    refreshExpiresAt: rotated.expiresAt,
    administrator: publicAdmin(account),
  };
}

export async function logoutAdminSession({ refreshToken, csrfToken }) {
  if (!refreshToken) return { loggedOut: true };
  const session = await AdminAuthSession.findOne({ refreshTokenHash: hashOpaqueToken(refreshToken), revokedAt: null });
  if (session) {
    assertAdminCsrf(session, refreshToken, csrfToken);
    session.revokedAt = new Date();
    await session.save();
  }
  return { loggedOut: true };
}

export async function resolveAdminAccessToken(token) {
  let claims;
  try {
    claims = verifyAccessToken(token);
  } catch {
    return null;
  }
  if (claims?.accountType !== 'admin' || !claims.sub || !claims.sid) return null;
  const now = new Date();
  const inactivityCutoff = new Date(now.getTime() - sessionInactivityLimitMs);
  const session = await AdminAuthSession.findOne({
    _id: claims.sid,
    accountId: claims.sub,
    revokedAt: null,
    expiresAt: { $gt: now },
    lastActivityAt: { $gt: inactivityCutoff },
  });
  if (!session) return null;
  const account = await getAdminAccount(claims.sub);
  if (!isEligibleAdmin(account)) return null;
  const updated = await AdminAuthSession.updateOne(
    { _id: session._id, revokedAt: null, expiresAt: { $gt: now }, lastActivityAt: { $gt: inactivityCutoff } },
    { $set: { lastActivityAt: now } }
  );
  if (!updated.matchedCount) return null;
  return {
    accountId: String(account._id),
    accountType: 'admin',
    role: account.role,
    permissions: account.permissions,
  };
}

export async function getAuthenticatedAdmin(accountId) {
  const account = await getAdminAccount(accountId);
  if (!isEligibleAdmin(account)) {
    throw new ApiError(401, 'Authentication is required.', null, 'UNAUTHENTICATED');
  }
  return publicAdmin(account);
}
