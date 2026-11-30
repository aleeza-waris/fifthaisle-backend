import { Customer } from './customer.model.js';

export function createCustomerProfile({
  _id,
  fullName,
  email,
  normalizedEmail,
  session,
}) {
  const customer = new Customer({ _id, fullName, email, normalizedEmail });
  return customer.save(session ? { session } : undefined);
}

export function getCustomerProfile(accountId, session) {
  const query = Customer.findById(accountId);
  return session ? query.session(session) : query;
}

export function findCustomerProfileByEmail(normalizedEmail, session) {
  const query = Customer.findOne({ normalizedEmail });
  return session ? query.session(session) : query;
}
