import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  category: {
    create: vi.fn(),
    find: vi.fn(),
    findById: vi.fn(),
    findByIdAndUpdate: vi.fn(),
    findOne: vi.fn(),
  },
}));

vi.mock('../../src/modules/categories/category.model.js', () => ({
  Category: mocks.category,
}));

import {
  createCategory,
  updateCategory,
  updateCategoryStatus,
} from '../../src/modules/categories/category.service.js';
import {
  categoryCreateSchema,
  categoryStatusSchema,
  categoryUpdateSchema,
} from '../../src/modules/categories/category.schema.js';

const validId = '507f1f77bcf86cd799439011';
const parentId = '507f1f77bcf86cd799439012';
const descendantId = '507f1f77bcf86cd799439013';

function serializedCategory(overrides = {}) {
  return {
    _id: validId,
    name: 'Electronics',
    slug: 'electronics',
    parentId: null,
    status: 'active',
    seoTitle: '',
    metaDescription: '',
    sortOrder: 0,
    createdAt: new Date('2026-12-01T00:00:00.000Z'),
    updatedAt: new Date('2026-12-01T00:00:00.000Z'),
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.category.find.mockResolvedValue([]);
  mocks.category.findOne.mockResolvedValue(null);
  mocks.category.findByIdAndUpdate.mockImplementation(async (id, update) =>
    serializedCategory({
      _id: id,
      ...update.$set,
    })
  );
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('category business rules', () => {
  it('rejects an empty category update', () => {
    const result = categoryUpdateSchema.body.safeParse({});

    expect(result.success).toBe(false);
  });

  it('allows intentional partial updates with null and empty values', () => {
    expect(
      categoryUpdateSchema.body.safeParse({ parentId: null }).success
    ).toBe(true);
    expect(
      categoryUpdateSchema.body.safeParse({ seoTitle: '' }).success
    ).toBe(true);
  });

  it('accepts exactly one status style and rejects conflicting or missing styles', () => {
    expect(
      categoryStatusSchema.body.safeParse({ status: 'archived' }).success
    ).toBe(true);
    expect(
      categoryStatusSchema.body.safeParse({ action: 'archive' }).success
    ).toBe(true);
    expect(
      categoryStatusSchema.body.safeParse({ status: 'active' }).success
    ).toBe(true);
    expect(
      categoryStatusSchema.body.safeParse({ action: 'restore' }).success
    ).toBe(true);

    expect(
      categoryStatusSchema.body.safeParse({
        status: 'archived',
        action: 'archive',
      }).success
    ).toBe(false);
    expect(categoryStatusSchema.body.safeParse({}).success).toBe(false);
  });

  it('rejects unsupported status values', () => {
    expect(
      categoryStatusSchema.body.safeParse({ status: 'deleted' }).success
    ).toBe(false);
    expect(
      categoryStatusSchema.body.safeParse({ action: 'delete' }).success
    ).toBe(false);
  });

  it('transforms status and action inputs into status values', () => {
    expect(
      categoryStatusSchema.body.parse({ status: 'archived' })
    ).toEqual({ status: 'archived' });
    expect(
      categoryStatusSchema.body.parse({ action: 'archive' })
    ).toEqual({ status: 'archived' });
    expect(
      categoryStatusSchema.body.parse({ status: 'active' })
    ).toEqual({ status: 'active' });
    expect(
      categoryStatusSchema.body.parse({ action: 'restore' })
    ).toEqual({ status: 'active' });
  });

  it('validates sortOrder safely for numeric and form-style values', () => {
    for (const value of [0, 1, 25, '0', '1', '25']) {
      expect(
        categoryCreateSchema.body.safeParse({
          name: 'Electronics',
          sortOrder: value,
        }).success
      ).toBe(true);
    }

    for (const value of [-1, 1.5, '1.5', 'abc', '', '   ', ' -1 ']) {
      expect(
        categoryUpdateSchema.body.safeParse({ sortOrder: value }).success
      ).toBe(false);
    }
  });

  it('rejects an existing slug across archived and active categories', async () => {
    mocks.category.findOne.mockResolvedValue({
      _id: '507f1f77bcf86cd799439099',
      status: 'archived',
      slug: 'electronics',
    });

    await expect(
      createCategory({ name: 'Electronics' })
    ).rejects.toMatchObject({
      statusCode: 409,
      code: 'CATEGORY_SLUG_CONFLICT',
    });
  });

  it('rejects a nonexistent parent', async () => {
    mocks.category.findById.mockResolvedValue(null);

    await expect(
      createCategory({
        name: 'Mobiles',
        parentId,
      })
    ).rejects.toMatchObject({
      statusCode: 404,
      code: 'CATEGORY_PARENT_NOT_FOUND',
    });
  });

  it('rejects an archived selected parent', async () => {
    mocks.category.findById.mockResolvedValue({
      _id: parentId,
      status: 'archived',
    });

    await expect(
      createCategory({
        name: 'Mobiles',
        parentId,
      })
    ).rejects.toMatchObject({
      statusCode: 409,
      code: 'CATEGORY_PARENT_NOT_ACTIVE',
    });
  });

  it('rejects self-parenting', async () => {
    mocks.category.findById.mockImplementation(async (id) =>
      String(id) === validId
        ? serializedCategory()
        : serializedCategory({ _id: id, status: 'active' })
    );

    await expect(
      updateCategory(validId, { parentId: validId })
    ).rejects.toMatchObject({
      statusCode: 400,
      code: 'CATEGORY_SELF_PARENT',
    });
  });

  it('rejects moving a category beneath one of its descendants', async () => {
    const category = serializedCategory();
    mocks.category.findById.mockImplementation(async (id) => {
      if (String(id) === validId) return category;
      if (String(id) === descendantId) {
        return serializedCategory({ _id: descendantId, parentId: validId });
      }
      if (String(id) === parentId) {
        return serializedCategory({ _id: parentId, parentId: descendantId });
      }
      return null;
    });

    await expect(
      updateCategory(validId, { parentId })
    ).rejects.toMatchObject({
      statusCode: 409,
      code: 'CATEGORY_CIRCULAR_PARENT',
    });
  });

  it('does not archive a category with an active child', async () => {
    mocks.category.findById.mockResolvedValue(serializedCategory());
    mocks.category.findOne.mockResolvedValue({
      _id: descendantId,
      status: 'active',
    });

    await expect(
      updateCategoryStatus(validId, 'archived')
    ).rejects.toMatchObject({
      statusCode: 409,
      code: 'CATEGORY_ACTIVE_CHILDREN_EXIST',
    });
  });

  it('does not restore a category whose parent is archived', async () => {
    mocks.category.findById.mockImplementation(async (id) => {
      if (String(id) === validId) {
        return serializedCategory({ status: 'archived', parentId });
      }
      if (String(id) === parentId) {
        return serializedCategory({ _id: parentId, status: 'archived' });
      }
      return null;
    });

    await expect(
      updateCategoryStatus(validId, 'active')
    ).rejects.toMatchObject({
      statusCode: 409,
      code: 'CATEGORY_PARENT_NOT_ACTIVE',
    });
  });

  it('assigns the next sibling sort order when no value is supplied', async () => {
    mocks.category.find.mockResolvedValue([
      { sortOrder: 2 },
      { sortOrder: 5 },
    ]);
    mocks.category.findOne.mockResolvedValue(null);
    mocks.category.create.mockResolvedValue(serializedCategory({ sortOrder: 6 }));

    const result = await createCategory({ name: 'Electronics' });

    expect(mocks.category.create).toHaveBeenCalledWith(
      expect.objectContaining({ sortOrder: 6 })
    );
    expect(result.sortOrder).toBe(6);
  });

  it('preserves an existing slug when only the name is updated', async () => {
    mocks.category.findById.mockResolvedValue(
      serializedCategory({
        name: 'Electronics',
        slug: 'custom-electronics',
      })
    );

    const result = await updateCategory(validId, { name: 'Electronic Gear' });

    expect(mocks.category.findOne).not.toHaveBeenCalled();
    expect(mocks.category.findByIdAndUpdate).toHaveBeenCalledWith(
      validId,
      expect.objectContaining({
        $set: expect.objectContaining({
          name: 'Electronic Gear',
          slug: 'custom-electronics',
        }),
      }),
      expect.objectContaining({ new: true, runValidators: true })
    );
    expect(result.slug).toBe('custom-electronics');
  });

  it('updates a category when a new slug is supplied', async () => {
    mocks.category.findById.mockResolvedValue(
      serializedCategory({ slug: 'electronics' })
    );
    mocks.category.findOne.mockResolvedValue(null);

    const result = await updateCategory(validId, {
      slug: 'Consumer Electronics',
    });

    expect(mocks.category.findOne).toHaveBeenCalledWith({
      slug: 'consumer-electronics',
      _id: { $ne: validId },
    });
    expect(mocks.category.findByIdAndUpdate).toHaveBeenCalledWith(
      validId,
      expect.objectContaining({
        $set: expect.objectContaining({
          slug: 'consumer-electronics',
        }),
      }),
      expect.objectContaining({ new: true, runValidators: true })
    );
    expect(result.slug).toBe('consumer-electronics');
  });

  it('returns slug conflict when another category uses the new slug', async () => {
    mocks.category.findById.mockResolvedValue(
      serializedCategory({ slug: 'electronics' })
    );
    mocks.category.findOne.mockResolvedValue(
      serializedCategory({
        _id: '507f1f77bcf86cd799439099',
        slug: 'consumer-electronics',
      })
    );

    await expect(
      updateCategory(validId, { slug: 'Consumer Electronics' })
    ).rejects.toMatchObject({
      statusCode: 409,
      code: 'CATEGORY_SLUG_CONFLICT',
    });
  });

  it('preserves fields not supplied during a successful detail update', async () => {
    const existingCategory = serializedCategory({
      name: 'Electronics',
      slug: 'custom-electronics',
      parentId,
      sortOrder: 4,
      seoTitle: 'Electronics',
      metaDescription: 'Electronic devices',
    });
    mocks.category.findById.mockResolvedValue(existingCategory);
    mocks.category.findByIdAndUpdate.mockResolvedValue({
      ...existingCategory,
      metaDescription: 'Updated electronic devices',
    });

    const result = await updateCategory(validId, {
      metaDescription: 'Updated electronic devices',
    });

    expect(mocks.category.findByIdAndUpdate).toHaveBeenCalledWith(
      validId,
      expect.objectContaining({
        $set: expect.objectContaining({
          slug: 'custom-electronics',
          parentId,
          metaDescription: 'Updated electronic devices',
        }),
      }),
      expect.objectContaining({ new: true, runValidators: true })
    );
    expect(result).toMatchObject({
      name: 'Electronics',
      slug: 'custom-electronics',
      parentId,
      sortOrder: 4,
      seoTitle: 'Electronics',
      metaDescription: 'Updated electronic devices',
    });
  });

  it('assigns the next sibling position when moving to a new active parent', async () => {
    const newParentId = '507f1f77bcf86cd799439014';
    mocks.category.findById.mockImplementation(async (id) => {
      if (String(id) === validId) {
        return serializedCategory({ parentId: null, sortOrder: 1 });
      }
      if (String(id) === newParentId) {
        return serializedCategory({
          _id: newParentId,
          parentId: null,
          status: 'active',
        });
      }
      return null;
    });
    mocks.category.find.mockResolvedValue([
      { sortOrder: 0 },
      { sortOrder: 3 },
    ]);

    const result = await updateCategory(validId, { parentId: newParentId });

    expect(mocks.category.find).toHaveBeenCalledWith({
      parentId: newParentId,
    });
    expect(mocks.category.findByIdAndUpdate).toHaveBeenCalledWith(
      validId,
      expect.objectContaining({
        $set: expect.objectContaining({
          parentId: newParentId,
          sortOrder: 4,
        }),
      }),
      expect.objectContaining({ new: true, runValidators: true })
    );
    expect(result.parentId).toBe(newParentId);
    expect(result.sortOrder).toBe(4);
  });

  it('archives a category with no active children successfully', async () => {
    mocks.category.findById.mockResolvedValue(serializedCategory());
    mocks.category.findOne.mockResolvedValue(null);

    const result = await updateCategoryStatus(validId, 'archived');

    expect(mocks.category.findByIdAndUpdate).toHaveBeenCalledWith(
      validId,
      { $set: { status: 'archived' } },
      { new: true, runValidators: true }
    );
    expect(result.status).toBe('archived');
  });

  it('restores an archived category with an active parent successfully', async () => {
    mocks.category.findById.mockImplementation(async (id) => {
      if (String(id) === validId) {
        return serializedCategory({ status: 'archived', parentId });
      }
      if (String(id) === parentId) {
        return serializedCategory({
          _id: parentId,
          status: 'active',
        });
      }
      return null;
    });

    const result = await updateCategoryStatus(validId, 'active');

    expect(mocks.category.findByIdAndUpdate).toHaveBeenCalledWith(
      validId,
      { $set: { status: 'active' } },
      { new: true, runValidators: true }
    );
    expect(result.status).toBe('active');
  });
});
