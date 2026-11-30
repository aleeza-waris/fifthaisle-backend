import { Router } from 'express';

import authRoutes from '../modules/auth/auth.routes.js';
import adminAuthRoutes from '../modules/auth/adminAuth.routes.js';
import healthRoutes from './health.routes.js';

const router = Router();

router.use('/health', healthRoutes);
router.use('/v1/auth', authRoutes);
router.use('/v1/admin/auth', adminAuthRoutes);

export default router;
