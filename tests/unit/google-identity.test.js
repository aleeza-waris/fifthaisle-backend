import { afterEach, describe, expect, it, vi } from 'vitest';

const google = vi.hoisted(() => ({ verifyIdToken: vi.fn() }));

vi.mock('google-auth-library', () => ({
  OAuth2Client: class {
    verifyIdToken(options) {
      return google.verifyIdToken(options);
    }
  },
}));

import {
  hasAuthoritativeGoogleEmail,
  verifyGoogleIdentity,
} from '../../src/modules/auth/googleIdentity.service.js';

afterEach(() => {
  vi.clearAllMocks();
});

describe('Google identity verification', () => {
  it('requires Google to verify the configured audience and verified email', async () => {
    google.verifyIdToken.mockResolvedValue({
      getPayload: () => ({
        sub: 'google-subject',
        email: 'customer@example.com',
        email_verified: true,
        iss: 'https://accounts.google.com',
        aud: 'test-google-client-id.apps.googleusercontent.com',
        exp: Math.floor(Date.now() / 1000) + 60,
        name: 'Customer Example',
      }),
    });

    await expect(verifyGoogleIdentity('provider-token')).resolves.toEqual({
      subject: 'google-subject',
      email: 'customer@example.com',
      name: 'Customer Example',
      emailVerified: true,
      hostedDomain: null,
    });
    expect(google.verifyIdToken).toHaveBeenCalledWith({
      idToken: 'provider-token',
      audience: 'test-google-client-id.apps.googleusercontent.com',
    });
  });

  it('rejects unverified Google email identities', async () => {
    google.verifyIdToken.mockResolvedValue({
      getPayload: () => ({
        sub: 'google-subject',
        email: 'customer@example.com',
        email_verified: false,
        iss: 'https://accounts.google.com',
        aud: 'test-google-client-id.apps.googleusercontent.com',
        exp: Math.floor(Date.now() / 1000) + 60,
      }),
    });

    await expect(verifyGoogleIdentity('provider-token')).rejects.toMatchObject({
      statusCode: 401,
      code: 'GOOGLE_AUTHENTICATION_FAILED',
    });
  });

  it('only treats Gmail addresses or matching verified Workspace domains as authoritative', () => {
    expect(
      hasAuthoritativeGoogleEmail({
        email: 'buyer@gmail.com',
        emailVerified: true,
      })
    ).toBe(true);
    expect(
      hasAuthoritativeGoogleEmail({
        email: 'buyer@company.example',
        emailVerified: true,
        hostedDomain: 'company.example',
      })
    ).toBe(true);
    expect(
      hasAuthoritativeGoogleEmail({
        email: 'buyer@company.example',
        emailVerified: true,
      })
    ).toBe(false);
    expect(
      hasAuthoritativeGoogleEmail({
        email: 'buyer@company.example',
        emailVerified: true,
        hostedDomain: 'another.example',
      })
    ).toBe(false);
  });

  it('maps invalid signatures, audience, issuer, and expiry failures to generic auth errors', async () => {
    google.verifyIdToken.mockRejectedValue(new Error('private token verification detail'));

    await expect(verifyGoogleIdentity('invalid-token')).rejects.toMatchObject({
      statusCode: 401,
      code: 'GOOGLE_AUTHENTICATION_FAILED',
      message: 'Google authentication failed',
    });
  });
});
