import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';

const authService = vi.hoisted(() => ({
  authenticateWithGoogle: vi.fn(),
  linkGoogleIdentity: vi.fn(),
  loginCustomer: vi.fn(),
  logoutCustomerSession: vi.fn(),
  refreshCustomerSession: vi.fn(),
  registerCustomer: vi.fn(),
  requestPasswordReset: vi.fn(),
  resendVerification: vi.fn(),
  resetCustomerPassword: vi.fn(),
  restoreCsrfToken: vi.fn(),
  verifyEmail: vi.fn(),
  resolveCustomerAccessToken: vi.fn(),
}));

vi.mock('../../src/modules/auth/auth.service.js', () => authService);

import app from '../../src/app.js';

afterEach(() => {
  vi.clearAllMocks();
});

describe('customer authentication API contracts', () => {
  it('validates registration input and returns the standard accepted envelope', async () => {
    authService.registerCustomer.mockResolvedValue({
      accepted: true,
      message: 'If an eligible account exists, instructions will be sent to the email address.',
    });

    const response = await request(app)
      .post('/api/v1/auth/register')
      .send({
        fullName: 'Customer Example',
        email: ' CUSTOMER@example.com ',
        password: 'a-strong-password',
      });

    expect(response.status).toBe(202);
    expect(response.body.data.accepted).toBe(true);
    expect(response.body.requestId).toBe(response.headers['x-request-id']);
    expect(authService.registerCustomer).toHaveBeenCalledWith({
      fullName: 'Customer Example',
      email: 'customer@example.com',
      password: 'a-strong-password',
    });
  });

  it('sets the refresh token only as an HttpOnly cookie and returns access data in the envelope', async () => {
    authService.loginCustomer.mockResolvedValue({
      accessToken: 'short-lived-access-token',
      refreshToken: 'opaque-refresh-secret',
      csrfToken: 'csrf-token',
      refreshExpiresAt: new Date(Date.now() + 60_000),
      customer: { id: 'customer-1', fullName: 'Customer Example', email: 'customer@example.com' },
    });

    const response = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'customer@example.com', password: 'a-strong-password' });

    expect(response.status).toBe(200);
    expect(response.body.data.accessToken).toBe('short-lived-access-token');
    expect(response.body.data.csrfToken).toBe('csrf-token');
    expect(JSON.stringify(response.body)).not.toContain('opaque-refresh-secret');
    expect(response.headers['set-cookie'][0]).toContain('HttpOnly');
    expect(response.headers['set-cookie'][0]).toContain('SameSite=Lax');
    expect(response.headers['set-cookie'][0]).toContain('Path=/api/v1/auth');
  });

  it('requires the configured origin for cookie-session operations', async () => {
    const response = await request(app).post('/api/v1/auth/refresh').send({});

    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('ORIGIN_NOT_ALLOWED');
    expect(authService.refreshCustomerSession).not.toHaveBeenCalled();
  });

  it('rotates the cookie during refresh and sends the CSRF token to the service', async () => {
    authService.refreshCustomerSession.mockResolvedValue({
      accessToken: 'rotated-access-token',
      refreshToken: 'rotated-refresh-secret',
      csrfToken: 'rotated-csrf-token',
      refreshExpiresAt: new Date(Date.now() + 60_000),
      customer: { id: 'customer-1', fullName: 'Customer Example', email: 'customer@example.com' },
    });

    const response = await request(app)
      .post('/api/v1/auth/refresh')
      .set('Origin', 'http://localhost:3000')
      .set('Cookie', 'fifthaisle_refresh=old-refresh-secret')
      .set('X-CSRF-Token', 'old-csrf-token')
      .send({});

    expect(response.status).toBe(200);
    expect(authService.refreshCustomerSession).toHaveBeenCalledWith({
      refreshToken: 'old-refresh-secret',
      csrfToken: 'old-csrf-token',
    });
    expect(response.headers['set-cookie'][0]).toContain('rotated-refresh-secret');
    expect(JSON.stringify(response.body)).not.toContain('rotated-refresh-secret');
  });
});
