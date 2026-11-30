import { env } from '../../config/env.js';

export const refreshCookieName = 'fifthaisle_refresh';
export const refreshCookiePath = '/api/v1/auth';

function refreshCookieOptions() {
  return {
    httpOnly: true,
    secure: env.NODE_ENV === 'production' || env.AUTH_COOKIE_SAME_SITE === 'none',
    sameSite: env.AUTH_COOKIE_SAME_SITE,
    path: refreshCookiePath,
  };
}

export function setRefreshCookie(res, token, expiresAt) {
  res.cookie(refreshCookieName, token, {
    ...refreshCookieOptions(),
    expires: expiresAt,
  });
}

export function clearRefreshCookie(res) {
  res.clearCookie(refreshCookieName, refreshCookieOptions());
}
