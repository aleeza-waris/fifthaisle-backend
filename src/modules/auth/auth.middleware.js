import { env } from '../../config/env.js';
import { authenticate } from '../../middleware/authenticate.js';
import { ApiError } from '../../utils/ApiError.js';
import { resolveCustomerAccessToken } from './auth.service.js';

function bearerToken(req) {
  const authorization = req.get('Authorization');
  if (!authorization?.startsWith('Bearer ')) {
    return null;
  }
  return authorization.slice('Bearer '.length).trim() || null;
}

export const requireCustomer = authenticate((req) => {
  const token = bearerToken(req);
  return token ? resolveCustomerAccessToken(token) : null;
});

export function requireTrustedOrigin(req, _res, next) {
  const origin = req.get('Origin');
  let matches = false;

  if (origin) {
    try {
      matches = new URL(origin).origin === new URL(env.FRONTEND_URL).origin;
    } catch {
      matches = false;
    }
  }

  if (!matches) {
    return next(new ApiError(403, 'The request origin is not allowed.', null, 'ORIGIN_NOT_ALLOWED'));
  }

  return next();
}
