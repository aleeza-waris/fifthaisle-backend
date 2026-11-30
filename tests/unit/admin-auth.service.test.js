import { createHmac } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  adminIdentity: {
    create: vi.fn(),
    findOne: vi.fn(),
    updateOne: vi.fn(),
  },
  customerIdentity: {
    findOne: vi.fn(),
  },
  adminAccounts: {
    findAdminAccountByEmail: vi.fn(),
    getAdminAccount: vi.fn(),
    countAdminAccounts: vi.fn(),
    createAdminAccount: vi.fn(),
  },
  security: {
    findOne: vi.fn(),
    findOneAndUpdate: vi.fn(),
  },
  challenge: {
    create: vi.fn(),
  },
  ownership: {
    findOne: vi.fn(),
    create: vi.fn(),
  },
  claimGoogleIdentityOwnership: vi.fn(),
  verifyGoogleIdentity: vi.fn(),
  hasAuthoritativeGoogleEmail: vi.fn(),
  withTransaction: vi.fn(),
}));

vi.mock('../../src/modules/auth/adminAuthIdentity.model.js', () => ({
  AdminAuthIdentity: mocks.adminIdentity,
}));
vi.mock('../../src/modules/auth/authIdentity.model.js', () => ({
  AuthIdentity: mocks.customerIdentity,
}));
vi.mock('../../src/modules/admin/admin.service.js', () => mocks.adminAccounts);
vi.mock('../../src/modules/auth/adminSecurity.model.js', () => ({
  AdminSecurity: mocks.security,
}));
vi.mock('../../src/modules/auth/adminAuthChallenge.model.js', () => ({
  AdminAuthChallenge: mocks.challenge,
}));
vi.mock('../../src/modules/auth/googleIdentityOwnership.model.js', () => ({
  GoogleIdentityOwnership: mocks.ownership,
  claimGoogleIdentityOwnership: mocks.claimGoogleIdentityOwnership,
  isGoogleIdentityOwner: vi.fn(),
}));
vi.mock('../../src/modules/auth/googleIdentity.service.js', () => ({
  verifyGoogleIdentity: mocks.verifyGoogleIdentity,
  hasAuthoritativeGoogleEmail: mocks.hasAuthoritativeGoogleEmail,
}));
vi.mock('../../src/database/transaction.js', () => ({
  withTransaction: mocks.withTransaction,
}));

import { authenticateAdminWithGoogle } from '../../src/modules/auth/adminAuth.service.js';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  verifyTotpCode,
} from '../../src/modules/auth/adminMfa.crypto.js';

function queryResult(value) {
  const result = Promise.resolve(value);
  result.select = vi.fn(() => result);
  result.session = vi.fn(() => result);
  return result;
}

function activeAdmin() {
  return {
    _id: 'admin-1',
    fullName: 'Administrator',
    email: 'admin@company.example',
    normalizedEmail: 'admin@company.example',
    emailVerifiedAt: new Date(),
    status: 'active',
    role: 'administrator',
    permissions: [],
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.withTransaction.mockImplementation((callback) => callback({ id: 'transaction' }));
  mocks.verifyGoogleIdentity.mockResolvedValue({
    subject: 'google-subject',
    email: 'admin@company.example',
    emailVerified: true,
    hostedDomain: 'company.example',
  });
  mocks.hasAuthoritativeGoogleEmail.mockReturnValue(true);
  mocks.adminIdentity.findOne.mockReturnValue(queryResult(null));
  mocks.customerIdentity.findOne.mockReturnValue(queryResult(null));
  mocks.adminAccounts.findAdminAccountByEmail.mockResolvedValue(activeAdmin());
  mocks.adminAccounts.getAdminAccount.mockImplementation(() =>
    Promise.resolve(activeAdmin())
  );
  mocks.security.findOne.mockReturnValue(queryResult(null));
  mocks.challenge.create.mockResolvedValue([{ stage: 'enrollment' }]);
  mocks.adminIdentity.create.mockResolvedValue([]);
  mocks.claimGoogleIdentityOwnership.mockResolvedValue({});
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('administrator Google authentication', () => {
  it('associates an unclaimed authoritative identity and returns only a TOTP setup challenge', async () => {
    const challenge = await authenticateAdminWithGoogle({ idToken: 'google-id-token' });

    expect(challenge).toMatchObject({
      challengeToken: expect.any(String),
      requiresTotpSetup: true,
      administrator: { id: 'admin-1' },
    });
    expect(mocks.adminAccounts.findAdminAccountByEmail).toHaveBeenCalledWith(
      'admin@company.example'
    );
    expect(mocks.adminIdentity.create).toHaveBeenCalledWith(
      [
        expect.objectContaining({
          accountId: 'admin-1',
          provider: 'google',
          providerSubject: 'google-subject',
        }),
      ],
      { session: { id: 'transaction' } }
    );
    expect(mocks.claimGoogleIdentityOwnership).toHaveBeenCalledWith(
      expect.objectContaining({
        accountType: 'admin',
        providerSubject: 'google-subject',
        session: { id: 'transaction' },
      })
    );
  });

  it('does not resolve an administrator account when Google email authority is unavailable', async () => {
    mocks.hasAuthoritativeGoogleEmail.mockReturnValue(false);

    await expect(
      authenticateAdminWithGoogle({ idToken: 'google-id-token' })
    ).rejects.toMatchObject({
      statusCode: 401,
      code: 'ADMIN_AUTHENTICATION_FAILED',
    });
    expect(mocks.adminAccounts.findAdminAccountByEmail).not.toHaveBeenCalled();
    expect(mocks.adminIdentity.create).not.toHaveBeenCalled();
  });
});

describe('administrator TOTP cryptography', () => {
  it('encrypts the TOTP secret and rejects reuse of an accepted time step', () => {
    const secret = 'A'.repeat(32);
    const encrypted = encryptTotpSecret(secret);
    const now = 1_700_000_000_000;
    const counter = Math.floor(now / 1000 / 30);
    const counterBuffer = Buffer.alloc(8);
    counterBuffer.writeBigUInt64BE(BigInt(counter));
    const digest = createHmac('sha1', Buffer.alloc(20))
      .update(counterBuffer)
      .digest();
    const offset = digest[digest.length - 1] & 0x0f;
    const binary =
      ((digest[offset] & 0x7f) << 24) |
      ((digest[offset + 1] & 0xff) << 16) |
      ((digest[offset + 2] & 0xff) << 8) |
      (digest[offset + 3] & 0xff);
    const code = String(binary % 1_000_000).padStart(6, '0');

    expect(decryptTotpSecret(encrypted)).toBe(secret);
    expect(verifyTotpCode(secret, code, -1, now)).toBe(counter);
    expect(verifyTotpCode(secret, code, counter, now)).toBeNull();
  });
});
