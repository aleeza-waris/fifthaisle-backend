import { ApiError } from '../utils/ApiError.js';

export function authorize(...allowedRoles) {
  if (allowedRoles.length === 0) {
    throw new TypeError('authorize requires at least one role');
  }

  return (req, _res, next) => {
    if (!req.auth) {
      return next(new ApiError(401, 'Authentication is required', null, 'UNAUTHENTICATED'));
    }

    if (!allowedRoles.includes(req.auth.role)) {
      return next(new ApiError(403, 'You are not allowed to perform this action', null, 'FORBIDDEN'));
    }

    return next();
  };
}
