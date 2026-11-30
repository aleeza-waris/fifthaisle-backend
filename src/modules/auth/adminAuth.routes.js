import { Router } from 'express';

import { createRateLimiter } from '../../middleware/rateLimit.js';
import { validateRequest } from '../../middleware/validate.js';
import { requireTrustedOrigin } from './auth.middleware.js';
import * as controller from './adminAuth.controller.js';
import { requireAdmin } from './adminAuth.middleware.js';
import {
  adminGoogleSchema,
  adminLoginSchema,
  adminOtpResendSchema,
  adminOtpVerificationSchema,
  adminRegisterSchema,
} from './adminAuth.schema.js';

const router = Router();
const loginLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 10 });
const googleLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 20 });
const verificationLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 10 });
const recoveryLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 5 });

router.post(
  '/register',
  requireTrustedOrigin,
  loginLimiter,
  validateRequest(adminRegisterSchema),
  controller.register
);
router.post(
  '/login',
  requireTrustedOrigin,
  loginLimiter,
  validateRequest(adminLoginSchema),
  controller.login
);
router.post(
  '/google',
  requireTrustedOrigin,
  googleLimiter,
  validateRequest(adminGoogleSchema),
  controller.googleSignIn
);
router.post(
  '/otp/verify',
  requireTrustedOrigin,
  verificationLimiter,
  validateRequest(adminOtpVerificationSchema),
  controller.verifyOtp
);
router.post(
  '/otp/resend',
  requireTrustedOrigin,
  recoveryLimiter,
  validateRequest(adminOtpResendSchema),
  controller.resendOtp
);
router.get('/csrf', requireTrustedOrigin, controller.csrfToken);
router.post('/refresh', requireTrustedOrigin, controller.refresh);
router.post('/logout', requireTrustedOrigin, controller.logout);
router.get('/me', requireAdmin, controller.currentAdmin);

export default router;
