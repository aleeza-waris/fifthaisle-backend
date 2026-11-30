import { google } from 'googleapis';

import { env } from './env.js';
import { ApiError } from '../utils/ApiError.js';

export const EMAIL_REQUEST_TIMEOUT_MS = 15_000;

let gmailClient;

export function getGmailClient() {
  const configuration = [
    env.GMAIL_CLIENT_ID,
    env.GMAIL_CLIENT_SECRET,
    env.GMAIL_REDIRECT_URI,
    env.GMAIL_REFRESH_TOKEN,
  ];

  if (configuration.some((value) => !value)) {
    throw new ApiError(
      503,
      'Gmail integration is not configured',
      null,
      'GMAIL_NOT_CONFIGURED'
    );
  }

  if (!gmailClient) {
    const auth = new google.auth.OAuth2(
      env.GMAIL_CLIENT_ID,
      env.GMAIL_CLIENT_SECRET,
      env.GMAIL_REDIRECT_URI
    );
    auth.setCredentials({ refresh_token: env.GMAIL_REFRESH_TOKEN });
    gmailClient = google.gmail({ version: 'v1', auth });
  }

  return gmailClient;
}
