import { z } from 'zod';

const passwordSchema = z
  .string()
  .min(8, 'Password must be at least 8 characters')
  .refine((value) => Buffer.byteLength(value, 'utf8') <= 72, {
    message: 'Password must not exceed 72 UTF-8 bytes',
  });

const emailSchema = z.string().trim().email().max(254).transform((email) => email.toLowerCase());
const tokenSchema = z.string().trim().min(32).max(512);

export const registerSchema = {
  body: z.object({
    fullName: z.string().trim().min(2).max(120),
    email: emailSchema,
    password: passwordSchema,
  }),
};

export const loginSchema = {
  body: z.object({
    email: emailSchema,
    password: z.string().min(1).max(72),
  }),
};

export const emailSchemaRequest = { body: z.object({ email: emailSchema }) };

export const verifyEmailSchema = { body: z.object({ token: tokenSchema }) };

export const resetPasswordSchema = {
  body: z.object({
    token: tokenSchema,
    password: passwordSchema,
  }),
};

export const googleIdentitySchema = {
  body: z.object({ idToken: z.string().min(1).max(8192) }),
};

export const linkGoogleIdentitySchema = {
  body: z.object({
    idToken: z.string().min(1).max(8192),
    password: passwordSchema,
  }),
};
