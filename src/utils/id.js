import mongoose from 'mongoose';

import { ApiError } from './ApiError.js';

export function isValidObjectId(value) {
  return typeof value === 'string' && mongoose.isObjectIdOrHexString(value);
}

export function requireObjectId(value, field = 'id') {
  if (!isValidObjectId(value)) {
    throw new ApiError(
      400,
      'Identifier is invalid',
      [{ field, code: 'INVALID_ID' }],
      'INVALID_ID',
      { exposeDetails: true }
    );
  }

  return value;
}
