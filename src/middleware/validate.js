import { ApiError } from '../utils/ApiError.js';
import { getValidationDetails } from '../utils/validation.js';

const requestParts = ['body', 'query', 'params'];

export function validateRequest(schemas) {
  const configuredParts = requestParts.filter((part) => schemas?.[part]);
  if (configuredParts.length === 0) {
    throw new TypeError('validateRequest requires at least one request schema');
  }

  return async (req, res, next) => {
    const validated = {};

    for (const part of configuredParts) {
      const result = await schemas[part].safeParseAsync(req[part]);
      if (!result.success) {
        return next(
          new ApiError(
            400,
            'Request validation failed',
            getValidationDetails(result.error),
            'VALIDATION_FAILED',
            { exposeDetails: true }
          )
        );
      }

      validated[part] = result.data;
    }

    res.locals.validated = validated;
    return next();
  };
}
