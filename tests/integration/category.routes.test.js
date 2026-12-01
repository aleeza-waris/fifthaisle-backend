import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../../src/utils/ApiError.js';

const mocks = vi.hoisted(() => ({
  categoryService: {
    createCategory: vi.fn(),
    getCategory: vi.fn(),
    listCategories: vi.fn(),
    updateCategory: vi.fn(),
    updateCategoryStatus: vi.fn(),
  },
}));

vi.mock('../../src/modules/categories/category.service.js', () => mocks.categoryService);

vi.mock('../../src/modules/auth/adminAuth.middleware.js', () => ({
  requireAdmin: (req, _res, next) => {
    if (req.get('Authorization') !== 'Bearer valid-administrator') {
      if (req.get('Authorization') === 'Bearer valid-administrator-no-catalog') {
        req.auth = { permissions: [] };
        return next();
      }
      return next(new ApiError(401, 'Authentication is required', null, 'UNAUTHENTICATED'));
    }
    req.auth = { permissions: ['catalog.manage'] };
    return next();
  },
  requireAdminPermission: (...requiredPermissions) => (req, _res, next) => {
    if (
      !req.auth?.permissions?.some((permission) =>
        requiredPermissions.includes(permission)
      )
    ) {
      return next(new ApiError(403, 'You are not allowed', null, 'FORBIDDEN'));
    }
    return next();
  },
}));

import app from '../../src/app.js';

afterEach(() => {
  vi.clearAllMocks();
});

describe('administrator category routes', () => {
  it('requires administrator authentication and catalog.manage', async () => {
    const response = await request(app).get('/api/v1/admin/categories');

    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('UNAUTHENTICATED');
  });

  it('rejects an administrator without catalog.manage', async () => {
    const response = await request(app)
      .get('/api/v1/admin/categories')
      .set('Authorization', 'Bearer valid-administrator-no-catalog');

    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('FORBIDDEN');
  });

  it('returns categories with the standard paginated response envelope', async () => {
    mocks.categoryService.listCategories.mockResolvedValue({
      categories: [
        {
          id: '507f1f77bcf86cd799439011',
          name: 'Electronics',
          slug: 'electronics',
          parentId: null,
          status: 'active',
          sortOrder: 0,
        },
      ],
      pagination: { page: 1, limit: 20, total: 1 },
    });

    const response = await request(app)
      .get('/api/v1/admin/categories')
      .set('Authorization', 'Bearer valid-administrator');

    expect(response.status).toBe(200);
    expect(response.body.data).toHaveLength(1);
    expect(response.body.pagination).toEqual({ page: 1, limit: 20, total: 1 });
  });

  it('creates a category and returns HTTP 201', async () => {
    mocks.categoryService.createCategory.mockResolvedValue({
      id: '507f1f77bcf86cd799439011',
      name: 'Electronics',
      slug: 'electronics',
      parentId: null,
      status: 'active',
      sortOrder: 0,
    });

    const response = await request(app)
      .post('/api/v1/admin/categories')
      .set('Authorization', 'Bearer valid-administrator')
      .send({ name: 'Electronics' });

    expect(response.status).toBe(201);
    expect(response.body.data.slug).toBe('electronics');
  });

  it('rejects invalid category status updates', async () => {
    const response = await request(app)
      .patch('/api/v1/admin/categories/507f1f77bcf86cd799439011/status')
      .set('Authorization', 'Bearer valid-administrator')
      .send({ status: 'deleted' });

    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('VALIDATION_FAILED');
  });
});
