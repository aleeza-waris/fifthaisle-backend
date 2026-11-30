import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import jwt from 'jsonwebtoken';

import { env } from '../../config/env.js';

export function createOpaqueToken() {
  return randomBytes(32).toString('base64url');
}

export function hashOpaqueToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

export function tokenHashesMatch(token, expectedHash) {
  if (typeof token !== 'string' || typeof expectedHash !== 'string') {
    return false;
  }

  const actual = Buffer.from(hashOpaqueToken(token), 'hex');
  const expected = Buffer.from(expectedHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function createCsrfToken(sessionId, refreshToken) {
  return createHmac('sha256', env.AUTH_JWT_SECRET)
    .update(`fifthaisle-csrf:${sessionId}:${refreshToken}`)
    .digest('base64url');
}

export function csrfTokensMatch(actualToken, expectedToken) {
  if (typeof actualToken !== 'string' || typeof expectedToken !== 'string') {
    return false;
  }

  const actual = Buffer.from(actualToken);
  const expected = Buffer.from(expectedToken);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function createAccessToken(accountId, sessionId, accountType = 'customer') {
  return jwt.sign({ sid: String(sessionId), accountType }, env.AUTH_JWT_SECRET, {
    algorithm: 'HS256',
    subject: String(accountId),
    issuer: 'fifthaisle-api',
    audience: 'fifthaisle-client',
    expiresIn: '15m',
  });
}

export function verifyAccessToken(token) {
  return jwt.verify(token, env.AUTH_JWT_SECRET, {
    algorithms: ['HS256'],
    issuer: 'fifthaisle-api',
    audience: 'fifthaisle-client',
  });
}
