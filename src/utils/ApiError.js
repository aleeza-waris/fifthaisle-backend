export class ApiError extends Error {
  constructor(
    statusCode,
    message,
    details = null,
    code = 'API_ERROR',
    { safeMessage, isOperational = true, exposeDetails = false } = {}
  ) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.details = details;
    this.code = code;
    this.safeMessage = safeMessage || (statusCode >= 500 ? 'Service temporarily unavailable.' : message);
    this.isOperational = isOperational;
    this.exposeDetails = exposeDetails;
  }
}
