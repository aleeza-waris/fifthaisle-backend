export class ApiResponse {
  static success(res, data, statusCode = 200, { pagination, requestId } = {}) {
    const response = { data };
    const resolvedRequestId = requestId || res.getHeader('X-Request-ID');

    if (pagination) {
      response.pagination = pagination;
    }
    if (resolvedRequestId) {
      response.requestId = String(resolvedRequestId);
    }

    return res.status(statusCode).json(response);
  }

  static error(res, error, requestId) {
    const statusCode = error?.statusCode || 500;
    const message = error?.safeMessage || error?.message || 'Something went wrong';
    const code = error?.code || 'INTERNAL_SERVER_ERROR';
    const resolvedRequestId = requestId || res.getHeader('X-Request-ID');
    const errorResponse = { code, message };

    if (error?.details && error?.exposeDetails !== false) {
      errorResponse.details = error.details;
    }

    const response = { error: errorResponse };
    if (resolvedRequestId) {
      response.requestId = String(resolvedRequestId);
    }

    return res.status(statusCode).json(response);
  }
}
