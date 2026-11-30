import { ApiResponse } from '../../utils/ApiResponse.js';
import {
  registerAdministrator,
  authenticateAdminWithGoogle,
  authenticateAdminWithPassword,
  getAuthenticatedAdmin,
  logoutAdminSession,
  refreshAdminSession,
  restoreAdminCsrfToken,
  resendAdminOtp,
  verifyAdminOtp,
} from './adminAuth.service.js';
import {
  adminRefreshCookieName,
  clearAdminRefreshCookie,
  setAdminRefreshCookie,
} from './adminAuth.cookie.js';

function sendAdminSession(res, session) {
  const { refreshToken, refreshExpiresAt, ...response } = session;
  setAdminRefreshCookie(res, refreshToken, refreshExpiresAt);
  return ApiResponse.success(res, response);
}

export async function login(req, res) {
  return ApiResponse.success(
    res,
    await authenticateAdminWithPassword(res.locals.validated.body)
  );
}

export async function register(req, res) {
  return ApiResponse.success(
    res,
    await registerAdministrator(res.locals.validated.body),
    202
  );
}

export async function googleSignIn(req, res) {
  return ApiResponse.success(
    res,
    await authenticateAdminWithGoogle(res.locals.validated.body)
  );
}

export async function verifyOtp(req, res) {
  const result = await verifyAdminOtp(res.locals.validated.body);
  if (result.purpose === 'registration') {
    return ApiResponse.success(res, result);
  }
  return sendAdminSession(res, result);
}

export async function resendOtp(req, res) {
  return ApiResponse.success(res, await resendAdminOtp(res.locals.validated.body));
}

export async function csrfToken(req, res) {
  return ApiResponse.success(
    res,
    await restoreAdminCsrfToken(req.cookies?.[adminRefreshCookieName])
  );
}

export async function refresh(req, res) {
  const session = await refreshAdminSession({
    refreshToken: req.cookies?.[adminRefreshCookieName],
    csrfToken: req.get('X-CSRF-Token'),
  });
  return sendAdminSession(res, session);
}

export async function logout(req, res) {
  const result = await logoutAdminSession({
    refreshToken: req.cookies?.[adminRefreshCookieName],
    csrfToken: req.get('X-CSRF-Token'),
  });
  clearAdminRefreshCookie(res);
  return ApiResponse.success(res, result);
}

export async function currentAdmin(req, res) {
  return ApiResponse.success(res, {
    administrator: await getAuthenticatedAdmin(req.auth.accountId),
  });
}
