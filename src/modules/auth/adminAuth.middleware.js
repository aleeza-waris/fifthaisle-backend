import { authenticate } from '../../middleware/authenticate.js';
import { ApiError } from '../../utils/ApiError.js';
import { resolveAdminAccessToken } from './adminAuth.service.js';

function bearerToken(req) {
  const authorization = req.get('Authorization');
  if (!authorization?.startsWith('Bearer ')) {
    return null;
  }
  return authorization.slice('Bearer '.length).trim() || null;
}

export const requireAdmin = authenticate((req) => {
  const token = bearerToken(req);
  return token ? resolveAdminAccessToken(token) : null;
});

export function requireAdminPermission(...requiredPermissions) {
  return (req, _res, next) => {
    if (!req.auth) {
      return next(new ApiError(401, 'Authentication is required', null, 'UNAUTHENTICATED'));
    }
    const permissions = Array.isArray(req.auth.permissions) ? req.auth.permissions : [];
    if (!requiredPermissions.every((permission) => permissions.includes(permission))) {
      return next(new ApiError(403, 'You are not allowed to perform this action', null, 'FORBIDDEN'));
    }
    return next();
  };
}
