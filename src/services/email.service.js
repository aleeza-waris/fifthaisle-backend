import { EMAIL_REQUEST_TIMEOUT_MS, getGmailClient } from '../config/email.js';
import { env } from '../config/env.js';
import { ApiError } from '../utils/ApiError.js';

const retryableNetworkCodes = new Set([
  'ECONNABORTED',
  'ECONNRESET',
  'EAI_AGAIN',
  'ENOTFOUND',
  'ETIMEDOUT',
]);

export class EmailDeliveryError extends Error {
  constructor(
    category,
    retryable,
    cause,
    { providerStatus, providerCode, providerRequestId } = {}
  ) {
    super(`Email delivery failed: ${category}`, { cause });
    this.name = 'EmailDeliveryError';
    this.category = category;
    this.retryable = retryable;
    if (providerStatus !== undefined) {
      this.providerStatus = providerStatus;
    }
    if (providerCode !== undefined) {
      this.providerCode = providerCode;
    }
    if (providerRequestId !== undefined) {
      this.providerRequestId = providerRequestId;
    }
  }
}

function sanitizeProviderCode(value) {
  if (
    typeof value !== 'string' ||
    value.length > 64 ||
    !/^[A-Za-z][A-Za-z0-9_.-]*$/.test(value)
  ) {
    return undefined;
  }
  return value;
}

function sanitizeProviderRequestId(value) {
  if (
    typeof value !== 'string' ||
    value.length > 128 ||
    !/^[A-Za-z0-9][A-Za-z0-9._~:/+=-]*$/.test(value)
  ) {
    return undefined;
  }
  return value;
}

function getResponseHeader(headers, name) {
  if (!headers) {
    return undefined;
  }

  if (typeof headers.get === 'function') {
    return headers.get(name);
  }

  const matchingName = Object.keys(headers).find(
    (headerName) => headerName.toLowerCase() === name
  );
  return matchingName ? headers[matchingName] : undefined;
}

function providerRequestIdFrom(error) {
  const headers = error?.response?.headers;
  for (const headerName of [
    'x-request-id',
    'request-id',
    'x-goog-request-id',
    'x-guploader-uploadid',
  ]) {
    const requestId = sanitizeProviderRequestId(getResponseHeader(headers, headerName));
    if (requestId) {
      return requestId;
    }
  }
  return undefined;
}

function classifyProviderError(error) {
  const statusCandidate =
    error?.response?.status ?? error?.status ?? error?.code;
  const parsedStatus =
    typeof statusCandidate === 'number' || /^\d{3}$/.test(String(statusCandidate))
      ? Number(statusCandidate)
      : null;
  const code = error?.code;
  const providerStatus =
    Number.isInteger(parsedStatus) && parsedStatus >= 100 && parsedStatus <= 599
      ? parsedStatus
      : undefined;
   const providerError = error?.response?.data?.error;

  const providerErrorReasons = Array.isArray(providerError?.errors)
    ? providerError.errors
        .slice(0, 5)
        .map((providerErrorItem) =>
          sanitizeProviderCode(providerErrorItem?.reason)
        )
    : [];

  const providerDetailReasons = Array.isArray(providerError?.details)
    ? providerError.details
        .slice(0, 5)
        .map((detail) => sanitizeProviderCode(detail?.reason))
    : [];

  const providerCodeCandidates = [
    code,
    providerError?.status,
    ...providerErrorReasons,
    ...providerDetailReasons,
  ];
  const providerCode = providerCodeCandidates
    .map(sanitizeProviderCode)
    .find((candidate) => candidate !== undefined);
  const providerRequestId = providerRequestIdFrom(error);
  const diagnostics = {
    ...(providerStatus === undefined ? {} : { providerStatus }),
    ...(providerCode === undefined ? {} : { providerCode }),
    ...(providerRequestId === undefined ? {} : { providerRequestId }),
  };

  if (parsedStatus === 429) {
    return { category: 'provider_rate_limited', retryable: true, ...diagnostics };
  }
  if (parsedStatus >= 500) {
    return { category: 'provider_unavailable', retryable: true, ...diagnostics };
  }
  if (parsedStatus >= 400) {
    return {
      category:
        parsedStatus === 401 || parsedStatus === 403
          ? 'provider_authorization'
          : 'invalid_request',
      retryable: false,
      ...diagnostics,
    };
  }
  if (retryableNetworkCodes.has(code)) {
    return { category: 'network_error', retryable: true, ...diagnostics };
  }

  return { category: 'provider_error', retryable: false, ...diagnostics };
}

export async function sendEmail({ to, subject, text }) {
  if (!env.GMAIL_SENDER_EMAIL) {
    throw new EmailDeliveryError(
      'configuration',
      false,
      new ApiError(
        503,
        'Gmail sender address is not configured',
        null,
        'GMAIL_NOT_CONFIGURED'
      )
    );
  }

  const encodedSubject = Buffer.from(subject, 'utf8').toString('base64');
  const message = [
    `From: FifthAisle <${env.GMAIL_SENDER_EMAIL}>`,
    `To: ${to}`,
    `Subject: =?UTF-8?B?${encodedSubject}?=`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    text,
  ].join('\r\n');
  const raw = Buffer.from(message, 'utf8').toString('base64url');

  try {
    const response = await getGmailClient().users.messages.send(
      { userId: 'me', requestBody: { raw } },
      { timeout: EMAIL_REQUEST_TIMEOUT_MS }
    );
    return response.data.id || null;
  } catch (error) {
    if (error instanceof ApiError) {
      throw new EmailDeliveryError('configuration', false, error);
    }

    const classification = classifyProviderError(error);
    throw new EmailDeliveryError(
      classification.category,
      classification.retryable,
      error,
      classification
    );
  }
}
