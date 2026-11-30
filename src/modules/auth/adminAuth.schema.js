import { z } from 'zod';

const emailSchema = z.string().trim().email().max(254).transform((email) => email.toLowerCase());
const challengeSchema = z.string().min(32).max(128);
const otpSchema = z.string().regex(/^\d{6}$/);

export const adminRegisterSchema = {
  body: z.object({
    fullName: z.string().trim().min(2).max(120),
    email: emailSchema,
    password: z.string().min(8).max(72),
    confirmPassword: z.string().min(8).max(72),
  }).refine((value) => value.password === value.confirmPassword, {
    path: ['confirmPassword'],
    message: 'Passwords do not match',
  }),
};

export const adminLoginSchema = {
  body: z.object({
    email: emailSchema,
    password: z.string().min(1).max(72),
  }),
};

export const adminGoogleSchema = {
  body: z.object({ idToken: z.string().min(1).max(8192) }),
};

export const adminOtpVerificationSchema = {
  body: z.object({
    challengeToken: challengeSchema,
    otp: otpSchema,
  }),
};

export const adminOtpResendSchema = {
  body: z.object({
    challengeToken: challengeSchema,
    purpose: z.enum(['registration', 'login']),
  }),
};