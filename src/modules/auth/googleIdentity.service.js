import { OAuth2Client } from 'google-auth-library';

import { env } from '../../config/env.js';
import { ApiError } from '../../utils/ApiError.js';

let googleClient;

function getGoogleClient() {
  if (!env.GOOGLE_CLIENT_ID) {
    throw new ApiError(
      503,
      'Google Sign-In is not configured',
      null,
      'GOOGLE_SIGN_IN_NOT_CONFIGURED'
    );
  }

  if (!googleClient) {
    googleClient = new OAuth2Client(env.GOOGLE_CLIENT_ID);
  }

  return googleClient;
}

export async function verifyGoogleIdentity(idToken) {
  const client = getGoogleClient();
  let ticket;
  try {
    ticket = await client.verifyIdToken({
      idToken,
      audience: env.GOOGLE_CLIENT_ID,
    });
  } catch {
    throw new ApiError(401, 'Google authentication failed', null, 'GOOGLE_AUTHENTICATION_FAILED');
  }

  const payload = ticket.getPayload();
  const nowInSeconds = Math.floor(Date.now() / 1000);
  if (
    !payload?.sub ||
    !payload.email ||
    payload.email_verified !== true ||
    !payload.iss ||
    !['accounts.google.com', 'https://accounts.google.com'].includes(payload.iss) ||
    payload.aud !== env.GOOGLE_CLIENT_ID ||
    !payload.exp ||
    payload.exp <= nowInSeconds
  ) {
    throw new ApiError(401, 'Google authentication failed', null, 'GOOGLE_AUTHENTICATION_FAILED');
  }

  return {
    subject: payload.sub,
    email: payload.email.trim().toLowerCase(),
    name: payload.name?.trim() || payload.email.split('@')[0],
    emailVerified: true,
    hostedDomain: payload.hd || null,
  };
}

export function hasAuthoritativeGoogleEmail(googleIdentity) {
  const email = googleIdentity?.email?.trim().toLowerCase();
  if (!email || googleIdentity.emailVerified !== true) {
    return false;
  }

  if (email.endsWith('@gmail.com')) {
    return true;
  }

  const emailDomain = email.split('@')[1];
  return Boolean(
    googleIdentity.hostedDomain &&
      googleIdentity.hostedDomain.trim().toLowerCase() === emailDomain
  );
}
