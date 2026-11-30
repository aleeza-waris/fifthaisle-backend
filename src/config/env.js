
import dotenv from 'dotenv';
import { z } from 'zod';

const environment = process.env.NODE_ENV || 'development';

dotenv.config({ path: `.env.${environment}` });

if (environment === 'development') {
  dotenv.config({ path: '.env' });
}

const optionalSetting = z.string().trim().optional().or(z.literal(''));

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().positive().default(5000),
    MONGODB_URI: z
      .string()
      .trim()
      .min(1, 'MONGODB_URI is required')
      .refine(
        (value) => /^mongodb(\+srv)?:\/\/\S+$/i.test(value),
        'MONGODB_URI must be a valid MongoDB connection URI'
      ),
    FRONTEND_URL: z
      .string()
      .trim()
      .url('FRONTEND_URL must be a valid URL')
      .default('http://localhost:3000'),
    AUTH_JWT_SECRET: z
      .string()
      .min(32, 'AUTH_JWT_SECRET must contain at least 32 characters'),
    NOTIFICATION_ENCRYPTION_KEY: z
      .string()
      .regex(
        /^[0-9a-f]{64}$/,
        'NOTIFICATION_ENCRYPTION_KEY must be 64 lowercase hexadecimal characters'
      ),
    AUTH_VERIFICATION_TOKEN_TTL_MINUTES: z.coerce.number().int().positive().default(1440),
    AUTH_PASSWORD_RESET_TOKEN_TTL_MINUTES: z.coerce.number().int().positive().default(60),
    AUTH_COOKIE_SAME_SITE: z.enum(['lax', 'none']).default('lax'),
    GOOGLE_CLIENT_ID: optionalSetting,

    // Gmail API
    GMAIL_CLIENT_ID: optionalSetting,
    GMAIL_CLIENT_SECRET: optionalSetting,
    GMAIL_REDIRECT_URI: optionalSetting,
    GMAIL_REFRESH_TOKEN: optionalSetting,
    GMAIL_SENDER_EMAIL: z.string().trim().email().optional().or(z.literal('')),

    // Cloudinary
    CLOUDINARY_CLOUD_NAME: optionalSetting,
    CLOUDINARY_API_KEY: optionalSetting,
    CLOUDINARY_API_SECRET: optionalSetting,

    // Stripe
    STRIPE_SECRET_KEY: optionalSetting,
    STRIPE_REQUEST_TIMEOUT_MS: z.coerce.number().int().positive().default(10000),
  })
  .superRefine((settings, context) => {
    const groups = [
      {
        label: 'Gmail',
        keys: [
          'GMAIL_CLIENT_ID',
          'GMAIL_CLIENT_SECRET',
          'GMAIL_REDIRECT_URI',
          'GMAIL_REFRESH_TOKEN',
        ],
      },
      {
        label: 'Cloudinary',
        keys: [
          'CLOUDINARY_CLOUD_NAME',
          'CLOUDINARY_API_KEY',
          'CLOUDINARY_API_SECRET',
        ],
      },
    ];

    for (const group of groups) {
      const hasAnyValue = group.keys.some((key) => settings[key]);
      const hasAllValues = group.keys.every((key) => settings[key]);

      if (hasAnyValue && !hasAllValues) {
        context.addIssue({
          code: 'custom',
          path: [group.keys.find((key) => !settings[key])],
          message: `${group.label} configuration must be provided as a complete set`,
        });
      }
    }
  });

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  const formatted = parsed.error.issues
    .map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`)
    .join('; ');

  throw new Error(`Invalid environment configuration: ${formatted}`);
}

export const env = parsed.data;
