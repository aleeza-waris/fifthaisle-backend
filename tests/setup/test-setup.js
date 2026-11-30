process.env.NODE_ENV = 'test';
process.env.PORT = '5001';
process.env.MONGODB_URI = 'mongodb://localhost:27017/fifthaisle-test';
process.env.FRONTEND_URL = 'http://localhost:3000';
process.env.AUTH_JWT_SECRET = 'test-only-auth-secret-at-least-32-characters';
process.env.AUTH_TOTP_ENCRYPTION_KEY = 'b'.repeat(64);
process.env.NOTIFICATION_ENCRYPTION_KEY = 'a'.repeat(64);
process.env.GOOGLE_CLIENT_ID = 'test-google-client-id.apps.googleusercontent.com';
