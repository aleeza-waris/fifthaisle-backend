import { ApiError } from './ApiError.js';

export function toUtcIsoString(value, field = 'date') {
  const date =
    value instanceof Date || typeof value === 'string' ? new Date(value) : new Date(Number.NaN);

  if (Number.isNaN(date.getTime())) {
    throw new ApiError(
      400,
      'Date value is invalid',
      [{ field, code: 'INVALID_DATE' }],
      'VALIDATION_FAILED',
      { exposeDetails: true }
    );
  }

  return date.toISOString();
}

export function createUtcDateRange(from, to) {
  const start = new Date(toUtcIsoString(from, 'from'));
  const end = new Date(toUtcIsoString(to, 'to'));

  if (start > end) {
    throw new ApiError(
      400,
      'Date range is invalid',
      [{ field: 'from', code: 'START_AFTER_END' }],
      'VALIDATION_FAILED',
      { exposeDetails: true }
    );
  }

  return { start, end };
}
