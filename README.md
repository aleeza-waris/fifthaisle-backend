# FifthAisle Backend

This backend is the Phase 1 foundation for the FifthAisle e-commerce platform.

## Local setup

1. Copy `.env.example` to `.env`.
2. Set the required environment variables. Generate `NOTIFICATION_ENCRYPTION_KEY`
   locally with `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.
   It must be exactly 64 lowercase hexadecimal characters and must not reuse
   `AUTH_JWT_SECRET`.
3. Start MongoDB as a replica set, or provide a connection string to a replica set or
   sharded deployment. Auth and Notifications depend on multi-document transactions
   and do not fall back to non-transactional writes.
4. Install dependencies:

```bash
npm install
```

5. Start the development server:

```bash
npm run dev
```

6. Check the API health endpoint:

```bash
curl http://localhost:5000/api/health
```

## Scripts

- `npm run dev` — start the server with nodemon
- `npm start` — start the server without nodemon
- `npm test` — run Vitest tests
- `npm run lint` — run ESLint
- `npm run format` — format project files with Prettier
- `npm run notifications:retry -- <notification-id> --authorize` — authorize and
  attempt one local retry for one eligible failed notification (disabled in production)

## Environment variables

See `.env.example` for the required variables.

The local retry command requires an exact notification ID and `--authorize`. It only
returns safe metadata; it never displays recipients or encrypted payloads. Each
successful authorization claims one failed record for one attempt, with a maximum of
two manual attempts per notification.
