import { Router } from 'express';

import { validateRequest } from '../../middleware/validate.js';
import {
  requireAdmin,
  requireAdminPermission,
} from '../auth/adminAuth.middleware.js';
import * as controller from './category.controller.js';
import {
  categoryCreateSchema,
  categoryIdSchema,
  categoryListSchema,
  categoryStatusSchema,
  categoryUpdateSchema,
} from './category.schema.js';

const router = Router();

router.use(requireAdmin, requireAdminPermission('catalog.manage'));

router.get('/', validateRequest(categoryListSchema), controller.list);
router.get('/:id', validateRequest(categoryIdSchema), controller.detail);
router.post('/', validateRequest(categoryCreateSchema), controller.create);
router.patch('/:id/status', validateRequest(categoryStatusSchema), controller.updateStatus);
router.patch('/:id', validateRequest(categoryUpdateSchema), controller.update);

export default router;
