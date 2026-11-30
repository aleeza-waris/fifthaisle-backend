import { AdminAccount } from './admin.model.js';

export function findAdminAccountByEmail(normalizedEmail, session) {
  const query = AdminAccount.findOne({ normalizedEmail });
  return session ? query.session(session) : query;
}

export function getAdminAccount(accountId, session) {
  const query = AdminAccount.findById(accountId);
  return session ? query.session(session) : query;
}

export function createAdminAccount(account, session) {
  if (session) {
    return AdminAccount.create([account], { session }).then(([created]) => created);
  }
  return AdminAccount.create(account);
}
