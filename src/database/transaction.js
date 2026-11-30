import mongoose from 'mongoose';

const transactionOptions = {
  readConcern: { level: 'snapshot' },
  writeConcern: { w: 'majority' },
  readPreference: 'primary',
};

export async function withTransaction(callback) {
  const session = await mongoose.startSession();

  try {
    return await session.withTransaction(
      () => callback(session),
      transactionOptions
    );
  } finally {
    await session.endSession();
  }
}
