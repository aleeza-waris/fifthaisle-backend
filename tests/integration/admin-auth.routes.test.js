import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  authenticateAdminWithPassword: vi.fn(),
  authenticateAdminWithGoogle: vi.fn(),
  beginAdminTotpEnrollment: vi.fn(),
  beginAdminTotpRecovery: vi.fn(),
  getAuthenticatedAdmin: vi.fn(),
  logoutAdminSession: vi.fn(),
  refreshAdminSession: vi.fn(),
  restoreAdminCsrfToken: vi.fn(),
  resolveAdminAccessToken: vi.fn(),
  verifyAdminTotp: vi.fn(),
}));

vi.mock('../../src/modules/auth/adminAuth.service.js', () => mocks);

import { createApp } from '../../src/app.js';

const app = createApp();

afterEach(() => {
  vi.clearAllMocks();
});

describe('administrator authentication routes', () => {
  it('mounts administrator login separately and returns a restricted challenge', async () => {
    mocks.authenticateAdminWithPassword.mockResolvedValue({
      challengeToken: 'challenge-token',
      requiresTotpSetup: true,
      administrator: { id: 'admin-1' },
    });

    const response = await request(app)
      .post('/api/v1/admin/auth/login')
      .set('Origin', 'http://localhost:3000')
      .send({ email: 'admin@example.com', password: 'a-strong-password' });

    expect(response.status).toBe(200);
    expect(response.body.data).toMatchObject({
      challengeToken: 'challenge-token',
      requiresTotpSetup: true,
      administrator: { id: 'admin-1' },
    });
    expect(response.body.data.accessToken).toBeUndefined();
  });
});
