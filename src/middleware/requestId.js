import { randomUUID } from 'node:crypto';

const requestIdPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function requestId(req, res, next) {
  req.id = randomUUID();
  const clientRequestId = req.get('X-Client-Request-ID');
  if (clientRequestId && requestIdPattern.test(clientRequestId)) {
    req.clientRequestId = clientRequestId;
  }
  res.setHeader('X-Request-ID', req.id);
  next();
}
