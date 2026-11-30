import mongoose from 'mongoose';
import { GoogleIdentityOwnership } from '../modules/auth/googleIdentityOwnership.model.js';

export function getMongoConnectionState() {
  return {
    connected: mongoose.connection.readyState === 1,
    state: mongoose.connection.readyState,
    name: mongoose.connection.name || null,
    host: mongoose.connection.host || null,
  };
}

export async function connectDatabase() {
  if (mongoose.connection.readyState === 1) {
    return mongoose.connection;
  }

  mongoose.set('strictQuery', true);

  await mongoose.connect(process.env.MONGODB_URI);
  console.log(
  'MongoDB topology:',
  mongoose.connection.client.topology.description.type
);

  await GoogleIdentityOwnership.init();
  await testDatabaseTransaction();

  console.log('MongoDB connected successfully');
  console.log(`Database: ${mongoose.connection.name}`);

  return mongoose.connection;
}

export async function disconnectDatabase() {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }
}

export async function testDatabaseTransaction() {
  const session = await mongoose.startSession();

  try {
    await session.withTransaction(async () => {
      await GoogleIdentityOwnership.findOne({
        providerSubject: '__transaction_diagnostic__',
      }).session(session);
    });

    console.log('MongoDB transaction test passed');
  } catch (error) {
    console.error('MongoDB transaction test failed:', error.message);
    throw error;
  } finally {
    await session.endSession();
  }
}