import {
  createCipheriv,
  randomBytes,
  scryptSync,
} from 'node:crypto';
import { describe, expect, it } from 'vitest';

import { env } from '../../src/config/env.js';
import {
  CURRENT_ENCRYPTION_KEY_VERSION,
  LEGACY_ENCRYPTION_KEY_VERSION,
  decryptNotificationPayload,
  encryptNotificationPayload,
} from '../../src/modules/notifications/notification.crypto.js';

function encryptWithLegacyKey(payload) {
  const key = scryptSync(
    env.AUTH_JWT_SECRET,
    'fifthaisle-notification-payload',
    32
  );
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final(),
  ]);
  return {
    encryptedPayload: {
      ciphertext: ciphertext.toString('base64url'),
      iv: iv.toString('base64url'),
      authTag: cipher.getAuthTag().toString('base64url'),
    },
    encryptionKeyVersion: LEGACY_ENCRYPTION_KEY_VERSION,
  };
}

describe('notification payload encryption', () => {
  it('encrypts using the versioned 32-byte AES-256-GCM key', () => {
    const payload = { to: 'private@example.com', text: 'private message' };
    const encrypted = encryptNotificationPayload(payload);

    expect(encrypted.encryptionKeyVersion).toBe(CURRENT_ENCRYPTION_KEY_VERSION);
    expect(encrypted.encryptedPayload.ciphertext).not.toContain('private message');
    expect(
      decryptNotificationPayload(
        encrypted.encryptedPayload,
        encrypted.encryptionKeyVersion
      )
    ).toEqual(payload);
  });

  it('continues to decrypt records with no key-version field using the legacy derivation', () => {
    const payload = { to: 'private@example.com', text: 'legacy message' };
    const encrypted = encryptWithLegacyKey(payload);

    expect(decryptNotificationPayload(encrypted.encryptedPayload)).toEqual(payload);
  });

  it('rejects unknown key versions and tampered ciphertext', () => {
    const encrypted = encryptNotificationPayload({ text: 'private message' });
    expect(() =>
      decryptNotificationPayload(encrypted.encryptedPayload, 99)
    ).toThrow('Unsupported notification encryption key version');

    encrypted.encryptedPayload.ciphertext = `${encrypted.encryptedPayload.ciphertext}x`;
    expect(() =>
      decryptNotificationPayload(
        encrypted.encryptedPayload,
        encrypted.encryptionKeyVersion
      )
    ).toThrow();
  });
});
