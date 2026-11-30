import { ApiError } from '../utils/ApiError.js';

export function authenticate(resolveIdentity) {
  if (typeof resolveIdentity !== 'function') {
    throw new TypeError('authenticate requires an identity resolver');
  }

  return async (req, _res, next) => {
    const identity = await resolveIdentity(req);

    if (!identity) {
      return next(new ApiError(401, 'Authentication is required', null, 'UNAUTHENTICATED'));
    }

    req.auth = identity;
    return next();
  };
}
