import { ApiResponse } from '../../utils/ApiResponse.js';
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
  restoreCsrfToken,
  verifyEmail,
} from './auth.service.js';
import { clearRefreshCookie, refreshCookieName, setRefreshCookie } from './auth.cookie.js';

function sendSession(res, session) {
  const { refreshToken, refreshExpiresAt, ...response } = session;
  setRefreshCookie(res, refreshToken, refreshExpiresAt);
  return ApiResponse.success(res, response);
}

export async function register(req, res) {
  const result = await registerCustomer(res.locals.validated.body);
  return ApiResponse.success(res, result, 202);
}

export async function login(req, res) {
  return sendSession(res, await loginCustomer(res.locals.validated.body));
}

export async function googleSignIn(req, res) {
  return sendSession(res, await authenticateWithGoogle(res.locals.validated.body));
}

export async function verifyEmailAddress(req, res) {
  const result = await verifyEmail(res.locals.validated.body.token);
  return ApiResponse.success(res, result);
}

export async function resendEmailVerification(req, res) {
  const result = await resendVerification(res.locals.validated.body);
  return ApiResponse.success(res, result, 202);
}

export async function forgotPassword(req, res) {
  const result = await requestPasswordReset(res.locals.validated.body);
  return ApiResponse.success(res, result, 202);
}

export async function resetPassword(req, res) {
  const result = await resetCustomerPassword(res.locals.validated.body);
  return ApiResponse.success(res, result);
}

export async function csrfToken(req, res) {
  const result = await restoreCsrfToken(req.cookies?.[refreshCookieName]);
  return ApiResponse.success(res, result);
}

export async function refresh(req, res) {
  const session = await refreshCustomerSession({
    refreshToken: req.cookies?.[refreshCookieName],
    csrfToken: req.get('X-CSRF-Token'),
  });
  return sendSession(res, session);
}

export async function logout(req, res) {
  const result = await logoutCustomerSession({
    refreshToken: req.cookies?.[refreshCookieName],
    csrfToken: req.get('X-CSRF-Token'),
  });
  clearRefreshCookie(res);
  return ApiResponse.success(res, result);
}

export async function linkGoogle(req, res) {
  const result = await linkGoogleIdentity({
    accountId: req.auth.accountId,
    ...res.locals.validated.body,
  });
  return ApiResponse.success(res, result);
}
