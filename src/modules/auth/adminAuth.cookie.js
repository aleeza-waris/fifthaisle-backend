import { env } from '../../config/env.js';

export const adminRefreshCookieName = 'fifthaisle_admin_refresh';
export const adminRefreshCookiePath = '/api/v1/admin/auth';

function cookieOptions() {
  return {
    httpOnly: true,
    secure: env.NODE_ENV === 'production' || env.AUTH_COOKIE_SAME_SITE === 'none',
    sameSite: env.AUTH_COOKIE_SAME_SITE,
    path: adminRefreshCookiePath,
  };
}

export function setAdminRefreshCookie(res, token, expiresAt) {
  res.cookie(adminRefreshCookieName, token, {
    ...cookieOptions(),
    expires: expiresAt,
  });
}

export function clearAdminRefreshCookie(res) {
  res.clearCookie(adminRefreshCookieName, cookieOptions());
}
