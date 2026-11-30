import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  getGmailClient: vi.fn(),
  providerSend: vi.fn(),
}));

vi.mock('../../src/config/email.js', () => ({
  EMAIL_REQUEST_TIMEOUT_MS: 15_000,
  getGmailClient: mocks.getGmailClient,
}));

import { env } from '../../src/config/env.js';
import { sendEmail } from '../../src/services/email.service.js';

beforeEach(() => {
  vi.clearAllMocks();
  env.GMAIL_SENDER_EMAIL = 'sender@example.com';
  mocks.providerSend.mockResolvedValue({ data: { id: 'provider-message-id' } });
  mocks.getGmailClient.mockReturnValue({
    users: { messages: { send: mocks.providerSend } },
  });
});

afterEach(() => {
  env.GMAIL_SENDER_EMAIL = '';
  vi.restoreAllMocks();
});

describe('shared email provider service', () => {
  it('sends the existing text email format and returns only the provider message ID', async () => {
    await expect(
      sendEmail({
        to: 'customer@example.com',
        subject: 'Verify your email',
        text: 'Open the verification link.',
      })
    ).resolves.toBe('provider-message-id');

    const [request, options] = mocks.providerSend.mock.calls[0];
    expect(request.userId).toBe('me');
    expect(options.timeout).toBe(15_000);
    const message = Buffer.from(request.requestBody.raw, 'base64url').toString(
      'utf8'
    );
    expect(message).toContain('To: customer@example.com');
    expect(message).toContain(
      `Subject: =?UTF-8?B?${Buffer.from('Verify your email').toString('base64')}?=`
    );
    expect(message).toContain('Open the verification link.');
  });

  it('classifies retryable provider failures without exposing provider messages', async () => {
    mocks.providerSend.mockRejectedValue(
      Object.assign(new Error('private provider response'), {
        response: { status: 429 },
      })
    );

    await expect(
      sendEmail({ to: 'customer@example.com', subject: 'Subject', text: 'Text' })
    ).rejects.toMatchObject({
      name: 'EmailDeliveryError',
      category: 'provider_rate_limited',
      retryable: true,
      message: 'Email delivery failed: provider_rate_limited',
    });
  });

  it('classifies provider authorization failures as terminal', async () => {
    mocks.providerSend.mockRejectedValue(
      Object.assign(new Error('private provider response'), {
        response: { status: 403 },
      })
    );

    await expect(
      sendEmail({ to: 'customer@example.com', subject: 'Subject', text: 'Text' })
    ).rejects.toMatchObject({
      category: 'provider_authorization',
      retryable: false,
    });
  });

  it('does not contact Gmail when the sender is not configured', async () => {
    env.GMAIL_SENDER_EMAIL = '';

    await expect(
      sendEmail({ to: 'customer@example.com', subject: 'Subject', text: 'Text' })
    ).rejects.toMatchObject({
      name: 'EmailDeliveryError',
      category: 'configuration',
      retryable: false,
    });
    expect(mocks.providerSend).not.toHaveBeenCalled();
  });
});
