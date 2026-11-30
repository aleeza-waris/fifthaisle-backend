import mongoose from 'mongoose';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { withTransaction } from '../../src/database/transaction.js';

afterEach(() => {
  vi.restoreAllMocks();
});

describe('withTransaction', () => {
  it('passes one session through the callback with snapshot and majority options', async () => {
    const session = {
      endSession: vi.fn().mockResolvedValue(undefined),
      withTransaction: vi.fn(async (callback) => callback()),
    };
    vi.spyOn(mongoose, 'startSession').mockResolvedValue(session);
    const callback = vi.fn().mockResolvedValue('committed-result');

    await expect(withTransaction(callback)).resolves.toBe('committed-result');

    expect(callback).toHaveBeenCalledWith(session);
    expect(session.withTransaction.mock.calls[0][1]).toEqual({
      readConcern: { level: 'snapshot' },
      writeConcern: { w: 'majority' },
      readPreference: 'primary',
    });
    expect(session.endSession).toHaveBeenCalledOnce();
  });

  it('propagates callback failures and always ends the session', async () => {
    const session = {
      endSession: vi.fn().mockResolvedValue(undefined),
      withTransaction: vi.fn(async (callback) => callback()),
    };
    vi.spyOn(mongoose, 'startSession').mockResolvedValue(session);
    const callback = vi.fn().mockRejectedValue(new Error('transaction-aborted'));

    await expect(withTransaction(callback)).rejects.toThrow('transaction-aborted');
    expect(session.endSession).toHaveBeenCalledOnce();
  });
});
