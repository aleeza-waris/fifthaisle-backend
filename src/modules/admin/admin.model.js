import mongoose from 'mongoose';

export const ADMIN_PERMISSIONS = Object.freeze([
  'catalog.manage',
  'inventory.manage',
  'orders.manage',
  'customers.manage',
  'reviews.manage',
  'homepage.manage',
  'settings.manage',
  'refunds.manage',
  'analytics.view',
  'audit.view',
]);

const adminAccountSchema = new mongoose.Schema(
  {
    fullName: { type: String, required: true, trim: true },
    email: { type: String, required: true, trim: true, lowercase: true },
    normalizedEmail: { type: String, required: true, unique: true, index: true },
    status: { type: String, enum: ['active', 'suspended'], default: 'active' },
    role: { type: String, enum: ['administrator'], default: 'administrator' },
    permissions: { type: [String], default: [...ADMIN_PERMISSIONS] },
    emailVerifiedAt: { type: Date, required: true },
  },
  { timestamps: true }
);

export const AdminAccount = mongoose.model('AdminAccount', adminAccountSchema);
