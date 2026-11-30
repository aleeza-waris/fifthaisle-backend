import { z } from 'zod';

import { ApiError } from './ApiError.js';

const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

export function parsePagination(query = {}) {
  const result = paginationSchema.safeParse(query);

  if (!result.success) {
    throw new ApiError(
      400,
      'Pagination parameters are invalid',
      result.error.issues.map((issue) => ({
        field: issue.path.map(String).join('.'),
        code: issue.code,
        message: issue.message,
      })),
      'VALIDATION_FAILED',
      { exposeDetails: true }
    );
  }

  const { page, limit } = result.data;
  return { page, limit, skip: (page - 1) * limit };
}

export function createPaginationMetadata(page, limit, total) {
  if (
    !Number.isSafeInteger(page) ||
    page < 1 ||
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    !Number.isSafeInteger(total) ||
    total < 0
  ) {
    throw new RangeError('Pagination values must be valid non-negative safe integers');
  }

  return { page, limit, total };
}
