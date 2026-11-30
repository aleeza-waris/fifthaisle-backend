import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
} from 'node:crypto';

import { env } from '../../config/env.js';

export const LEGACY_ENCRYPTION_KEY_VERSION = 1;
export const CURRENT_ENCRYPTION_KEY_VERSION = 2;

const legacyEncryptionKey = scryptSync(
  env.AUTH_JWT_SECRET,
  'fifthaisle-notification-payload',
  32
);
const currentEncryptionKey = Buffer.from(env.NOTIFICATION_ENCRYPTION_KEY, 'hex');

if (currentEncryptionKey.length !== 32) {
  throw new Error('NOTIFICATION_ENCRYPTION_KEY must decode to exactly 32 bytes');
}

function encryptWithKey(payload, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final(),
  ]);

  return {
    ciphertext: ciphertext.toString('base64url'),
    iv: iv.toString('base64url'),
    authTag: cipher.getAuthTag().toString('base64url'),
  };
}

function decryptWithKey(encryptedPayload, key) {
  const decipher = createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(encryptedPayload.iv, 'base64url')
  );
  decipher.setAuthTag(Buffer.from(encryptedPayload.authTag, 'base64url'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(encryptedPayload.ciphertext, 'base64url')),
    decipher.final(),
  ]).toString('utf8');

  return JSON.parse(plaintext);
}

export function encryptNotificationPayload(payload) {
  return {
    encryptionKeyVersion: CURRENT_ENCRYPTION_KEY_VERSION,
    encryptedPayload: encryptWithKey(payload, currentEncryptionKey),
  };
}

export function decryptNotificationPayload(encryptedPayload, encryptionKeyVersion) {
  const version = encryptionKeyVersion ?? LEGACY_ENCRYPTION_KEY_VERSION;
  if (version === LEGACY_ENCRYPTION_KEY_VERSION) {
    return decryptWithKey(encryptedPayload, legacyEncryptionKey);
  }
  if (version === CURRENT_ENCRYPTION_KEY_VERSION) {
    return decryptWithKey(encryptedPayload, currentEncryptionKey);
  }

  throw new Error('Unsupported notification encryption key version');
}
