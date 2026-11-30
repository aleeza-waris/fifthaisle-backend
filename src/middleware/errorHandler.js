import { ZodError } from 'zod';

import { env } from '../config/env.js';
import { ApiError } from '../utils/ApiError.js';
import { ApiResponse } from '../utils/ApiResponse.js';
import { getValidationDetails } from '../utils/validation.js';
import { logger } from '../utils/logger.js';

function normalizeError(error) {
  if (error instanceof ApiError && error.isOperational) {
    return error;
  }

  if (error instanceof ZodError) {
    return new ApiError(
      400,
      'Request validation failed',
      getValidationDetails(error),
      'VALIDATION_FAILED',
      { exposeDetails: true }
    );
  }

  if (error?.name === 'ValidationError') {
    const details = Object.keys(error.errors || {}).map((field) => ({
      field,
      code: 'INVALID_VALUE',
      message: 'Invalid value',
    }));
    return new ApiError(400, 'Request validation failed', details, 'VALIDATION_FAILED', {
      exposeDetails: true,
    });
  }

  if (error?.name === 'CastError') {
    return new ApiError(
      400,
      'Request contains an invalid identifier',
      [{ field: error.path, code: 'INVALID_ID' }],
      'INVALID_ID',
      { exposeDetails: true }
    );
  }

  if (error?.code === 11000) {
    return new ApiError(409, 'A record with the provided value already exists', null, 'RESOURCE_CONFLICT');
  }

  if (
    ['MongoNetworkError', 'MongoServerSelectionError', 'MongooseServerSelectionError'].includes(
      error?.name
    )
  ) {
    return new ApiError(503, 'Database service is temporarily unavailable', null, 'DATABASE_UNAVAILABLE');
  }

  if (error?.type === 'entity.parse.failed') {
    return new ApiError(400, 'Request body contains invalid JSON', null, 'INVALID_JSON');
  }

  if (error?.type === 'entity.too.large') {
    return new ApiError(413, 'Request body is too large', null, 'PAYLOAD_TOO_LARGE');
  }

  return new ApiError(
    500,
    env.NODE_ENV === 'development' ? error?.message || 'Unexpected server error' : 'Internal server error',
    null,
    'INTERNAL_SERVER_ERROR',
    { isOperational: false, safeMessage: 'Internal server error', exposeDetails: false }
  );
}

export function errorHandler(error, req, res, next) {
  const normalizedError = normalizeError(error);
  const statusCode = normalizedError.isOperational ? normalizedError.statusCode : 500;
  const code = normalizedError.isOperational ? normalizedError.code : 'INTERNAL_SERVER_ERROR';

   logger.error('request.error', {
    requestId: req.id,
    clientRequestId: req.clientRequestId,
    statusCode,
    errorName: error?.name || 'Error',
    errorCode: code,
    ...(env.NODE_ENV === 'development'
      ? {
          errorMessage: error?.message,
          errorStack: error?.stack,
        }
      : {}),
  });

  if (res.headersSent) {
    return next(error);
  }

  return ApiResponse.error(res, normalizedError, req.id);
}
