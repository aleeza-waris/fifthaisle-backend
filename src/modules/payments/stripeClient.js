import Stripe from 'stripe';

import { env } from '../../config/env.js';
import { ApiError } from '../../utils/ApiError.js';

let stripeClient;

export function getStripeClient() {
  if (!env.STRIPE_SECRET_KEY) {
    throw new ApiError(503, 'Stripe integration is not configured', null, 'STRIPE_NOT_CONFIGURED');
  }

  if (!stripeClient) {
    stripeClient = new Stripe(env.STRIPE_SECRET_KEY, {
      timeout: env.STRIPE_REQUEST_TIMEOUT_MS,
      maxNetworkRetries: 0,
    });
  }

  return stripeClient;
}
