import bcrypt from 'bcryptjs';
import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  authIdentity: {
    create: vi.fn(),
    deleteOne: vi.fn(),
    findByIdAndUpdate: vi.fn(),
    findOne: vi.fn(),
    findOneAndUpdate: vi.fn(),
    updateOne: vi.fn(),
  },
  authSession: {
    create: vi.fn(),
    findOne: vi.fn(),
    findOneAndUpdate: vi.fn(),
    updateMany: vi.fn(),
    updateOne: vi.fn(),
  },
  adminAuthIdentity: {
    findOne: vi.fn(),
  },
  googleIdentityOwnership: {
    findOne: vi.fn(),
  },
  users: {
    createCustomerProfile: vi.fn(),
    findCustomerProfileByEmail: vi.fn(),
    getCustomerProfile: vi.fn(),
  },
  enqueueEmail: vi.fn(),
  prepareEmailNotification: vi.fn((notification) => ({
    ...notification,
    _id: notification.notificationId,
  })),
  supersedeAuthNotifications: vi.fn(),
  withTransaction: vi.fn(),
  verifyGoogleIdentity: vi.fn(),
  hasAuthoritativeGoogleEmail: vi.fn(),
  claimGoogleIdentityOwnership: vi.fn(),
  isGoogleIdentityOwner: vi.fn(),
}));

vi.mock('../../src/modules/auth/authIdentity.model.js', () => ({
  AuthIdentity: mocks.authIdentity,
}));
vi.mock('../../src/modules/auth/authSession.model.js', () => ({
  AuthSession: mocks.authSession,
}));
vi.mock('../../src/modules/auth/adminAuthIdentity.model.js', () => ({
  AdminAuthIdentity: mocks.adminAuthIdentity,
}));
vi.mock('../../src/modules/auth/googleIdentityOwnership.model.js', () => ({
  GoogleIdentityOwnership: mocks.googleIdentityOwnership,
  claimGoogleIdentityOwnership: mocks.claimGoogleIdentityOwnership,
  isGoogleIdentityOwner: mocks.isGoogleIdentityOwner,
}));
vi.mock('../../src/modules/users/user.service.js', () => mocks.users);
vi.mock('../../src/modules/notifications/notification.service.js', () => ({
  enqueueEmail: mocks.enqueueEmail,
  prepareEmailNotification: mocks.prepareEmailNotification,
  supersedeAuthNotifications: mocks.supersedeAuthNotifications,
}));
vi.mock('../../src/database/transaction.js', () => ({
  withTransaction: mocks.withTransaction,
}));
vi.mock('../../src/modules/auth/googleIdentity.service.js', () => ({
  verifyGoogleIdentity: mocks.verifyGoogleIdentity,
  hasAuthoritativeGoogleEmail: mocks.hasAuthoritativeGoogleEmail,
}));

import {
  authenticateWithGoogle,
  linkGoogleIdentity,
  loginCustomer,
  logoutCustomerSession,
  refreshCustomerSession,
  registerCustomer,
  requestPasswordReset,
  resendVerification,
  resetCustomerPassword,
  resolveCustomerAccessToken,
  verifyEmail,
} from '../../src/modules/auth/auth.service.js';
import { ApiError } from '../../src/utils/ApiError.js';
import {
  createAccessToken,
  createCsrfToken,
  hashOpaqueToken,
  verifyAccessToken,
} from '../../src/modules/auth/auth.crypto.js';

function queryResult(value) {
  const result = Promise.resolve(value);
  result.select = vi.fn(() => result);
  result.session = vi.fn(() => result);
  return result;
}

function createIdentity(overrides = {}) {
  return {
    _id: 'identity-1',
    accountId: 'customer-1',
    normalizedEmail: 'customer@example.com',
    passwordHash: '$2a$04$test-hash',
    failedLoginAttempts: 0,
    lockedUntil: null,
    emailVerifiedAt: new Date(),
    save: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

function activeProfile() {
  return {
    _id: 'customer-1',
    fullName: 'Customer Example',
    email: 'customer@example.com',
    normalizedEmail: 'customer@example.com',
    status: 'active',
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.withTransaction.mockImplementation((callback) => callback({ id: 'transaction' }));
  mocks.users.findCustomerProfileByEmail.mockResolvedValue(null);
  mocks.authIdentity.updateOne.mockResolvedValue({ matchedCount: 1 });
  mocks.enqueueEmail.mockResolvedValue({ _id: 'notification-1' });
  mocks.authSession.create.mockResolvedValue({ _id: 'session-1' });
  mocks.authSession.updateMany.mockResolvedValue({ modifiedCount: 1 });
  mocks.adminAuthIdentity.findOne.mockReturnValue(queryResult(null));
  mocks.googleIdentityOwnership.findOne.mockReturnValue(queryResult(null));
  mocks.claimGoogleIdentityOwnership.mockResolvedValue({});
  mocks.isGoogleIdentityOwner.mockImplementation((ownership, expected) =>
    Boolean(
      ownership &&
        ownership.accountType === expected.accountType &&
        String(ownership.accountId) === String(expected.accountId) &&
        String(ownership.identityId) === String(expected.identityId)
    )
  );
  mocks.hasAuthoritativeGoogleEmail.mockReturnValue(true);
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('customer registration and login', () => {
  it('hashes the password, normalizes email, and sends a hashed single-use verification token', async () => {
    const profile = activeProfile();
    const identity = createIdentity();
    mocks.authIdentity.findOne.mockReturnValue(queryResult(null));
    mocks.users.createCustomerProfile.mockResolvedValue(profile);
    mocks.authIdentity.create.mockImplementation(async (documents) => {
      Object.assign(identity, documents[0]);
      return identity;
    });

    const result = await registerCustomer({
      fullName: ' Customer Example ',
      email: ' Customer@Example.com ',
      password: 'a-strong-password',
    });

    expect(result.accepted).toBe(true);
    expect(mocks.users.createCustomerProfile).toHaveBeenCalledWith({
      _id: expect.anything(),
      fullName: 'Customer Example',
      email: 'customer@example.com',
      normalizedEmail: 'customer@example.com',
      session: { id: 'transaction' },
    });
    expect(await bcrypt.compare('a-strong-password', identity.passwordHash)).toBe(true);
    expect(mocks.enqueueEmail).toHaveBeenCalledOnce();
    const email = mocks.enqueueEmail.mock.calls[0][0].notification;
    const token = email.text.match(/#token=([^\s]+)/)[1];
    const identityDocument = mocks.authIdentity.create.mock.calls[0][0][0];
    expect(identityDocument.verificationTokenHash).toBe(hashOpaqueToken(token));
    expect(identityDocument.verificationTokenHash).not.toBe(token);
    expect(mocks.authIdentity.create.mock.calls[0][1].session).toEqual({
      id: 'transaction',
    });
    expect(mocks.enqueueEmail.mock.calls[0][0].session).toEqual({
      id: 'transaction',
    });
  });

  it('returns the same registration response for an existing profile without creating another account', async () => {
    mocks.authIdentity.findOne.mockReturnValue(queryResult(null));
    mocks.users.findCustomerProfileByEmail.mockResolvedValue(activeProfile());

    const result = await registerCustomer({
      fullName: 'Another Name',
      email: 'customer@example.com',
      password: 'a-strong-password',
    });

    expect(result.accepted).toBe(true);
    expect(mocks.users.createCustomerProfile).not.toHaveBeenCalled();
    expect(mocks.authIdentity.create).not.toHaveBeenCalled();
    expect(mocks.enqueueEmail).not.toHaveBeenCalled();
  });

  it('does not report registration success when transactional notification persistence fails', async () => {
    mocks.authIdentity.findOne.mockReturnValue(queryResult(null));
    mocks.users.createCustomerProfile.mockResolvedValue(activeProfile());
    mocks.enqueueEmail.mockRejectedValue(new Error('notification-write-failed'));

    await expect(
      registerCustomer({
        fullName: 'Customer Example',
        email: 'customer@example.com',
        password: 'a-strong-password',
      })
    ).rejects.toThrow('notification-write-failed');
    expect(mocks.authIdentity.create.mock.calls[0][1].session).toEqual({
      id: 'transaction',
    });
    expect(mocks.enqueueEmail.mock.calls[0][0].session).toEqual({
      id: 'transaction',
    });
  });

  it('prepares stable IDs and encrypted notification material outside retryable callbacks', async () => {
    const profile = activeProfile();
    mocks.authIdentity.findOne.mockReturnValue(queryResult(null));
    mocks.users.createCustomerProfile.mockResolvedValue(profile);
    mocks.withTransaction.mockImplementation(async (callback) => {
      await callback({ id: 'first-attempt' });
      await callback({ id: 'retry-attempt' });
    });

    await registerCustomer({
      fullName: 'Customer Example',
      email: 'customer@example.com',
      password: 'a-strong-password',
    });

    const first = mocks.enqueueEmail.mock.calls[0][0].notification;
    const retry = mocks.enqueueEmail.mock.calls[1][0].notification;
    expect(retry._id).toBe(first._id);
    expect(retry.operationId).toBe(first.operationId);
    expect(retry.encryptedPayload).toEqual(first.encryptedPayload);
    expect(mocks.authIdentity.create.mock.calls[0][0][0]._id).toBe(
      mocks.authIdentity.create.mock.calls[1][0][0]._id
    );
  });

  it('uses a generic login failure and locks after ten consecutive bad passwords', async () => {
    const identity = createIdentity({
      passwordHash: await bcrypt.hash('correct-password', 4),
    });
    let failedAttempts = 0;
    mocks.authIdentity.findOne.mockReturnValue(queryResult(identity));
    mocks.authIdentity.findByIdAndUpdate.mockImplementation(async () => ({
      failedLoginAttempts: ++failedAttempts,
    }));

    for (let attempt = 0; attempt < 10; attempt += 1) {
      await expect(
        loginCustomer({ email: 'customer@example.com', password: 'wrong-password' })
      ).rejects.toMatchObject({
        statusCode: 401,
        code: 'AUTHENTICATION_FAILED',
        message: 'Email or password is incorrect.',
      });
    }

    expect(mocks.authIdentity.updateOne).toHaveBeenCalledTimes(1);
    const lockout = mocks.authIdentity.updateOne.mock.calls[0][1].$set.lockedUntil;
    expect(lockout.getTime()).toBeGreaterThan(Date.now() + 14 * 60_000);
    expect(lockout.getTime()).toBeLessThanOrEqual(Date.now() + 15 * 60_000);
  });

  it('does not create sessions for customers whose email is unverified', async () => {
    mocks.authIdentity.findOne.mockReturnValue(
      queryResult(
        createIdentity({
          emailVerifiedAt: null,
          passwordHash: await bcrypt.hash('correct-password', 4),
        })
      )
    );

    await expect(
      loginCustomer({ email: 'customer@example.com', password: 'correct-password' })
    ).rejects.toMatchObject({ statusCode: 403, code: 'EMAIL_NOT_VERIFIED' });
    expect(mocks.authSession.create).not.toHaveBeenCalled();
  });

  it('creates a 15-minute access token and a 30-day server-side session after successful login', async () => {
    const identity = createIdentity({
      passwordHash: await bcrypt.hash('correct-password', 4),
      failedLoginAttempts: 4,
    });
    const now = Date.now();
    mocks.authIdentity.findOne.mockReturnValue(queryResult(identity));
    mocks.users.getCustomerProfile.mockResolvedValue(activeProfile());
    mocks.authIdentity.updateOne.mockResolvedValue({ modifiedCount: 1 });
    mocks.authSession.create.mockImplementation(async (session) => ({
      ...session,
      _id: 'session-1',
    }));

    const result = await loginCustomer({
      email: 'customer@example.com',
      password: 'correct-password',
    });
    const claims = verifyAccessToken(result.accessToken);

    expect(claims.sub).toBe('customer-1');
    expect(claims.sid).toBe('session-1');
    expect(claims.exp - claims.iat).toBe(15 * 60);
    expect(mocks.authSession.create.mock.calls[0][0].expiresAt.getTime()).toBeGreaterThan(
      now + 29 * 24 * 60 * 60_000
    );
    expect(mocks.authIdentity.updateOne).toHaveBeenCalledWith(
      { _id: identity._id },
      { $set: { failedLoginAttempts: 0, lockedUntil: null } }
    );
  });
});

describe('email verification and password recovery', () => {
  it('atomically consumes an unexpired email verification token', async () => {
    mocks.authIdentity.findOneAndUpdate.mockResolvedValue(createIdentity());
    await expect(verifyEmail('single-use-token-value-123456789012')).resolves.toEqual({
      verified: true,
    });

    const [filter, update] = mocks.authIdentity.findOneAndUpdate.mock.calls[0];
    expect(filter.verificationTokenHash).toBe(
      createHash('sha256').update('single-use-token-value-123456789012').digest('hex')
    );
    expect(filter.verificationTokenExpiresAt.$gt).toBeInstanceOf(Date);
    expect(update.$unset).toEqual({
      verificationTokenHash: 1,
      verificationTokenExpiresAt: 1,
    });
  });

  it('rejects expired, reused, or unknown verification tokens', async () => {
    mocks.authIdentity.findOneAndUpdate.mockResolvedValue(null);
    await expect(verifyEmail('single-use-token-value-123456789012')).rejects.toBeInstanceOf(
      ApiError
    );
  });

  it('replaces an older verification token when resending and uses an enumeration-safe response', async () => {
    const identity = createIdentity({ emailVerifiedAt: null });
    mocks.authIdentity.findOne.mockReturnValue(queryResult(identity));

    const result = await resendVerification({ email: 'customer@example.com' });
    const email = mocks.enqueueEmail.mock.calls[0][0].notification;
    const token = email.text.match(/#token=([^\s]+)/)[1];

    expect(result.accepted).toBe(true);
    expect(mocks.authIdentity.updateOne.mock.calls[0][1].$set.verificationTokenHash).toBe(
      hashOpaqueToken(token)
    );
    expect(mocks.authIdentity.updateOne.mock.calls[0][0].verificationTokenHash).toEqual({
      $exists: false,
    });
    expect(email.authPurpose).toBe('verification');
    expect(email.authTokenHash).toBe(hashOpaqueToken(token));
    expect(mocks.supersedeAuthNotifications).toHaveBeenCalledOnce();
  });

  it('returns the same password-recovery response for a Google-only account', async () => {
    mocks.authIdentity.findOne.mockReturnValue(queryResult(null));
    const result = await requestPasswordReset({ email: 'google@example.com' });

    expect(result.accepted).toBe(true);
    expect(mocks.enqueueEmail).not.toHaveBeenCalled();
  });

  it('hashes a new password, atomically consumes the reset token, and revokes sessions', async () => {
    const identity = createIdentity();
    mocks.authIdentity.findOne.mockReturnValue(queryResult(identity));
    mocks.authIdentity.findOneAndUpdate.mockResolvedValue(identity);

    await expect(
      resetCustomerPassword({
        token: 'password-reset-token-value-123456789012',
        password: 'a-new-strong-password',
      })
    ).resolves.toEqual({ changed: true });

    const [filter, update] = mocks.authIdentity.findOneAndUpdate.mock.calls[0];
    expect(filter.passwordResetTokenExpiresAt.$gt).toBeInstanceOf(Date);
    expect(update.$unset.passwordResetTokenHash).toBe(1);
    expect(await bcrypt.compare('a-new-strong-password', update.$set.passwordHash)).toBe(true);
    expect(mocks.authSession.updateMany).toHaveBeenCalledWith(
      { accountId: identity.accountId, revokedAt: null },
      { $set: { revokedAt: expect.any(Date) } },
      { session: { id: 'transaction' } }
    );
    expect(mocks.enqueueEmail).toHaveBeenCalledOnce();
    expect(mocks.enqueueEmail.mock.calls[0][0].session).toEqual({
      id: 'transaction',
    });
  });

  it('rejects expired or already-used password reset tokens', async () => {
    mocks.authIdentity.findOne.mockReturnValue(queryResult(null));
    mocks.authIdentity.findOneAndUpdate.mockResolvedValue(null);
    await expect(
      resetCustomerPassword({
        token: 'password-reset-token-value-123456789012',
        password: 'a-new-strong-password',
      })
    ).rejects.toMatchObject({ statusCode: 400, code: 'PASSWORD_RESET_TOKEN_INVALID' });
  });

  it('does not report a password change when the transaction cannot persist its notification', async () => {
    const identity = createIdentity();
    mocks.authIdentity.findOne.mockReturnValue(queryResult(identity));
    mocks.authIdentity.findOneAndUpdate.mockResolvedValue(identity);
    mocks.enqueueEmail.mockRejectedValue(new Error('notification-write-failed'));

    await expect(
      resetCustomerPassword({
        token: 'password-reset-token-value-123456789012',
        password: 'a-new-strong-password',
      })
    ).rejects.toThrow('notification-write-failed');
    expect(mocks.authSession.updateMany.mock.calls[0][2].session).toEqual({
      id: 'transaction',
    });
  });

  it('rotates refresh credentials and returns a replacement access token', async () => {
    const refreshToken = 'old-refresh-token';
    const session = {
      _id: 'session-1',
      accountId: 'customer-1',
      expiresAt: new Date(Date.now() + 10 * 24 * 60 * 60_000),
      lastActivityAt: new Date(),
      revokedAt: null,
    };
    mocks.authSession.findOne.mockReturnValue(queryResult(session));
    mocks.authSession.findOneAndUpdate.mockResolvedValue({
      ...session,
      expiresAt: session.expiresAt,
    });
    mocks.users.getCustomerProfile.mockResolvedValue(activeProfile());

    const result = await refreshCustomerSession({
      refreshToken,
      csrfToken: createCsrfToken(session._id, refreshToken),
    });

    expect(result.refreshToken).not.toBe(refreshToken);
    expect(verifyAccessToken(result.accessToken).sid).toBe(session._id);
    expect(mocks.authSession.findOneAndUpdate.mock.calls[0][0].refreshTokenHash).toBe(
      hashOpaqueToken(refreshToken)
    );
    expect(
      mocks.authSession.findOneAndUpdate.mock.calls[0][1].$set.refreshTokenHash
    ).toBe(hashOpaqueToken(result.refreshToken));
  });

  it('rejects refresh after the seven-day inactivity limit and revokes the stale session', async () => {
    const refreshToken = 'inactive-refresh-token';
    const session = {
      _id: 'session-1',
      accountId: 'customer-1',
      expiresAt: new Date(Date.now() + 10 * 24 * 60 * 60_000),
      lastActivityAt: new Date(Date.now() - 8 * 24 * 60 * 60_000),
      revokedAt: null,
      save: vi.fn().mockResolvedValue(undefined),
    };
    mocks.authSession.findOne.mockReturnValue(queryResult(session));

    await expect(
      refreshCustomerSession({
        refreshToken,
        csrfToken: createCsrfToken(session._id, refreshToken),
      })
    ).rejects.toMatchObject({ statusCode: 401, code: 'SESSION_EXPIRED' });
    expect(session.revokedAt).toBeInstanceOf(Date);
    expect(session.save).toHaveBeenCalledOnce();
  });

  it('revokes the server session on logout after CSRF validation', async () => {
    const refreshToken = 'logout-refresh-token';
    const session = {
      _id: 'session-1',
      revokedAt: null,
      save: vi.fn().mockResolvedValue(undefined),
    };
    mocks.authSession.findOne.mockReturnValue(queryResult(session));

    await expect(
      logoutCustomerSession({
        refreshToken,
        csrfToken: createCsrfToken(session._id, refreshToken),
      })
    ).resolves.toEqual({ loggedOut: true });
    expect(session.revokedAt).toBeInstanceOf(Date);
    expect(session.save).toHaveBeenCalledOnce();
  });

  it('rejects an invalid CSRF token for refresh', async () => {
    const refreshToken = 'refresh-token';
    mocks.authSession.findOne.mockReturnValue(
      queryResult({
        _id: 'session-1',
        accountId: 'customer-1',
      })
    );

    await expect(
      refreshCustomerSession({ refreshToken, csrfToken: 'invalid-csrf-token' })
    ).rejects.toMatchObject({ statusCode: 403, code: 'CSRF_VALIDATION_FAILED' });
  });

  it('requires an active non-revoked session and account for protected requests', async () => {
    const accessToken = createAccessToken('customer-1', 'session-1');
    expect(verifyAccessToken(accessToken)).toMatchObject({
      sub: 'customer-1',
      sid: 'session-1',
    });
    mocks.authSession.findOne.mockResolvedValue({ _id: 'session-1' });
    mocks.users.getCustomerProfile.mockResolvedValue(activeProfile());
    mocks.authSession.updateOne.mockResolvedValue({ matchedCount: 1 });

    const resolved = await resolveCustomerAccessToken(accessToken);
    expect(mocks.authSession.findOne).toHaveBeenCalledOnce();
    expect(mocks.users.getCustomerProfile).toHaveBeenCalledOnce();
    expect(mocks.authSession.updateOne).toHaveBeenCalledOnce();
    expect(resolved).toMatchObject({
      accountId: 'customer-1',
      sessionId: 'session-1',
    });

    mocks.authSession.findOne.mockResolvedValue(null);
    await expect(resolveCustomerAccessToken(accessToken)).resolves.toBeNull();
  });
});

describe('Google identity conflicts', () => {
  it('creates a new Google customer, identity, and initial session in one transaction', async () => {
    const profile = activeProfile();
    mocks.verifyGoogleIdentity.mockResolvedValue({
      subject: 'new-google-subject',
      email: 'new-customer@example.com',
      name: 'New Customer',
      emailVerified: true,
    });
    mocks.authIdentity.findOne.mockImplementation(() => queryResult(null));
    mocks.users.createCustomerProfile.mockResolvedValue(profile);
    mocks.authIdentity.create.mockResolvedValue([]);
    mocks.authSession.create.mockResolvedValue([{ _id: 'transaction-session' }]);

    const result = await authenticateWithGoogle({ idToken: 'verified-google-token' });

    expect(result.customer).toEqual({
      id: 'customer-1',
      fullName: 'Customer Example',
      email: 'customer@example.com',
    });
    expect(mocks.verifyGoogleIdentity.mock.invocationCallOrder[0]).toBeLessThan(
      mocks.withTransaction.mock.invocationCallOrder[0]
    );
    expect(mocks.authIdentity.create.mock.calls[0][1].session).toEqual({
      id: 'transaction',
    });
    expect(mocks.authSession.create.mock.calls[0][1].session).toEqual({
      id: 'transaction',
    });
  });

  it('automatically links an eligible existing verified customer and persists the session atomically', async () => {
    const profile = activeProfile();
    const passwordIdentity = createIdentity();
    mocks.verifyGoogleIdentity.mockResolvedValue({
      subject: 'google-subject',
      email: 'customer@example.com',
      name: 'Customer Example',
      emailVerified: true,
    });
    mocks.authIdentity.findOne.mockImplementation((filter) =>
      filter.provider === 'password' ? queryResult(passwordIdentity) : queryResult(null)
    );
    mocks.users.findCustomerProfileByEmail.mockResolvedValue(profile);
    mocks.authIdentity.create.mockResolvedValue([]);
    mocks.authSession.create.mockResolvedValue([{ _id: 'transaction-session' }]);

    const result = await authenticateWithGoogle({ idToken: 'google-id-token' });

    expect(result.customer).toEqual({
      id: 'customer-1',
      fullName: 'Customer Example',
      email: 'customer@example.com',
    });
    expect(mocks.authIdentity.create).toHaveBeenCalledWith(
      [
        expect.objectContaining({
          accountId: profile._id,
          provider: 'google',
          providerSubject: 'google-subject',
        }),
      ],
      { session: { id: 'transaction' } }
    );
    expect(mocks.claimGoogleIdentityOwnership).toHaveBeenCalledWith(
      expect.objectContaining({
        providerSubject: 'google-subject',
        accountType: 'customer',
        accountId: profile._id,
        session: { id: 'transaction' },
      })
    );
    expect(mocks.authSession.create.mock.calls[0][1].session).toEqual({
      id: 'transaction',
    });
  });

  it('refuses automatic linking without authoritative Google email or a verified password identity', async () => {
    const profile = activeProfile();
    mocks.verifyGoogleIdentity.mockResolvedValue({
      subject: 'google-subject',
      email: 'customer@example.com',
      name: 'Customer Example',
      emailVerified: true,
    });
    mocks.hasAuthoritativeGoogleEmail.mockReturnValue(false);
    mocks.authIdentity.findOne.mockImplementation((filter) =>
      filter.provider === 'password'
        ? queryResult(createIdentity({ emailVerifiedAt: null }))
        : queryResult(null)
    );
    mocks.users.findCustomerProfileByEmail.mockResolvedValue(profile);

    await expect(authenticateWithGoogle({ idToken: 'google-id-token' })).rejects.toMatchObject({
      statusCode: 403,
      code: 'GOOGLE_ACCOUNT_OWNERSHIP_REQUIRED',
    });
    expect(mocks.authIdentity.create).not.toHaveBeenCalled();
    expect(mocks.authSession.create).not.toHaveBeenCalled();
  });

  it('links Google only after an authenticated account proves its password and email ownership', async () => {
    const passwordIdentity = createIdentity({
      passwordHash: await bcrypt.hash('correct-password', 4),
    });
    mocks.verifyGoogleIdentity.mockResolvedValue({
      subject: 'google-subject',
      email: 'customer@example.com',
      name: 'Customer Example',
      emailVerified: true,
    });
    mocks.authIdentity.findOne.mockImplementation((filter) =>
      filter.provider === 'password' ? queryResult(passwordIdentity) : queryResult(null)
    );
    mocks.authIdentity.create.mockResolvedValue({ _id: 'google-identity' });

    await expect(
      linkGoogleIdentity({
        accountId: 'customer-1',
        idToken: 'google-id-token',
        password: 'correct-password',
      })
    ).resolves.toEqual({ linked: true });
    expect(mocks.authIdentity.create).toHaveBeenCalledWith(
      [
        expect.objectContaining({
          accountId: 'customer-1',
          provider: 'google',
          providerSubject: 'google-subject',
        }),
      ],
      { session: { id: 'transaction' } }
    );
  });
});
