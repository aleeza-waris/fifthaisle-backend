import { Router } from 'express';

import { createRateLimiter } from '../../middleware/rateLimit.js';
import { validateRequest } from '../../middleware/validate.js';
import * as controller from './auth.controller.js';
import { requireCustomer, requireTrustedOrigin } from './auth.middleware.js';
import {
  emailSchemaRequest,
  googleIdentitySchema,
  linkGoogleIdentitySchema,
  loginSchema,
  registerSchema,
  resetPasswordSchema,
  verifyEmailSchema,
} from './auth.schema.js';

const router = Router();
const loginLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 20 });
const recoveryLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 10 });
const verificationLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 10 });
const googleLimiter = createRateLimiter({ windowMs: 15 * 60_000, limit: 20 });

router.post('/register', loginLimiter, validateRequest(registerSchema), controller.register);
router.post('/login', loginLimiter, validateRequest(loginSchema), controller.login);
router.post('/google', googleLimiter, validateRequest(googleIdentitySchema), controller.googleSignIn);
router.post(
  '/identities/link',
  requireTrustedOrigin,
  requireCustomer,
  validateRequest(linkGoogleIdentitySchema),
  controller.linkGoogle
);
router.post(
  '/verify-email',
  verificationLimiter,
  validateRequest(verifyEmailSchema),
  controller.verifyEmailAddress
);
router.post(
  '/resend-verification',
  verificationLimiter,
  validateRequest(emailSchemaRequest),
  controller.resendEmailVerification
);
router.post(
  '/forgot-password',
  recoveryLimiter,
  validateRequest(emailSchemaRequest),
  controller.forgotPassword
);
router.post(
  '/reset-password',
  recoveryLimiter,
  validateRequest(resetPasswordSchema),
  controller.resetPassword
);
router.get('/csrf', requireTrustedOrigin, controller.csrfToken);
router.post('/refresh', requireTrustedOrigin, controller.refresh);
router.post('/logout', requireTrustedOrigin, controller.logout);

export default router;
