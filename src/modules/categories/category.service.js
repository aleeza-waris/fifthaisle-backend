import mongoose from 'mongoose';

import { ApiError } from '../../utils/ApiError.js';
import { Category } from './category.model.js';

export function normalizeCategorySlug(value) {
  return String(value)
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function serializeCategory(category) {
  if (!category) return null;
  return {
    id: String(category._id),
    name: category.name,
    slug: category.slug,
    parentId: category.parentId ? String(category.parentId) : null,
    status: category.status,
    seoTitle: category.seoTitle || '',
    metaDescription: category.metaDescription || '',
    sortOrder: category.sortOrder,
    createdAt: category.createdAt,
    updatedAt: category.updatedAt,
  };
}

function slugConflictError() {
  return new ApiError(
    409,
    'A category with this slug already exists',
    null,
    'CATEGORY_SLUG_CONFLICT'
  );
}

async function findCategoryById(id) {
  if (!mongoose.isValidObjectId(id)) {
    throw new ApiError(
      400,
      'Identifier is invalid',
      [{ field: 'id', code: 'INVALID_ID', message: 'Identifier is invalid' }],
      'INVALID_ID',
      { exposeDetails: true }
    );
  }
  const category = await Category.findById(id);
  if (!category) {
    throw new ApiError(404, 'Category not found', null, 'CATEGORY_NOT_FOUND');
  }
  return category;
}

async function assertSlugAvailable(slug, excludedId = null) {
  const filter = { slug };
  if (excludedId) {
    filter._id = { $ne: excludedId };
  }
  const existing = await Category.findOne(filter);
  if (existing) {
    throw new ApiError(
      409,
      'A category with this slug already exists',
      null,
      'CATEGORY_SLUG_CONFLICT'
    );
  }
}

async function getNextSiblingSortOrder(parentId) {
  const siblings = await Category.find({
    parentId: parentId ? parentId : null,
  });
  if (!siblings.length) return 0;
  return Math.max(...siblings.map((category) => Number(category.sortOrder) || 0)) + 1;
}

async function assertActiveParent(parentId) {
  if (!parentId) return null;
  const parent = await Category.findById(parentId);
  if (!parent) {
    throw new ApiError(
      404,
      'The selected parent category was not found',
      null,
      'CATEGORY_PARENT_NOT_FOUND'
    );
  }
  if (parent.status !== 'active') {
    throw new ApiError(
      409,
      'The selected parent category is not active',
      null,
      'CATEGORY_PARENT_NOT_ACTIVE'
    );
  }
  return parent;
}

async function assertNoDescendantCycle(categoryId, selectedParentId) {
  const visited = new Set();
  let currentId = selectedParentId;

  while (currentId) {
    const normalizedCurrentId = String(currentId);
    if (normalizedCurrentId === String(categoryId)) {
      throw new ApiError(
        409,
        'A category cannot be moved beneath itself or one of its descendants',
        null,
        'CATEGORY_CIRCULAR_PARENT'
      );
    }
    if (visited.has(normalizedCurrentId)) break;
    visited.add(normalizedCurrentId);

    const parentCategory = await Category.findById(normalizedCurrentId);
    currentId = parentCategory?.parentId ? String(parentCategory.parentId) : null;
  }
}

export async function createCategory(input) {
  const parentId = input.parentId || null;
  await assertActiveParent(parentId);

  const suppliedSlug =
    Object.prototype.hasOwnProperty.call(input, 'slug') &&
    typeof input.slug === 'string';
  const slug = normalizeCategorySlug(
    suppliedSlug ? input.slug : input.name
  );
  if (!slug) {
    throw new ApiError(
      400,
      'The category name or slug must produce a valid URL identifier',
      null,
      'CATEGORY_SLUG_INVALID'
    );
  }
  await assertSlugAvailable(slug);

  const sortOrder =
    input.sortOrder !== undefined
      ? input.sortOrder
      : await getNextSiblingSortOrder(parentId);

  let category;
  try {
    category = await Category.create({
      name: input.name,
      slug,
      parentId,
      status: 'active',
      seoTitle: input.seoTitle ?? '',
      metaDescription: input.metaDescription ?? '',
      sortOrder,
    });
  } catch (error) {
    if (error?.code === 11000) throw slugConflictError();
    throw error;
  }
  return serializeCategory(category);
}

export async function listCategories({ page, limit, status, parentId, search }) {
  const filter = {};
  if (status) filter.status = status;

  if (parentId) {
    if (['root', 'none', 'null', 'top'].includes(parentId.toLowerCase())) {
      filter.parentId = null;
    } else {
      filter.parentId = parentId;
    }
  }

  if (search) {
    const escapedSearch = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    filter.$or = [
      { name: { $regex: escapedSearch, $options: 'i' } },
      { slug: { $regex: escapedSearch, $options: 'i' } },
    ];
  }

  const skip = (page - 1) * limit;
  const [categories, total] = await Promise.all([
    Category.find(filter)
      .sort({ sortOrder: 1, _id: 1 })
      .skip(skip)
      .limit(limit),
    Category.countDocuments(filter),
  ]);

  return {
    categories: categories.map(serializeCategory),
    pagination: { page, limit, total },
  };
}

export async function getCategory(id) {
  const category = await findCategoryById(id);
  return serializeCategory(category);
}

export async function updateCategory(id, input) {
  const category = await findCategoryById(id);
  const updates = {};

  if (Object.prototype.hasOwnProperty.call(input, 'name')) {
    updates.name = input.name;
  }

  let slug = category.slug;
  if (Object.prototype.hasOwnProperty.call(input, 'slug')) {
    slug = normalizeCategorySlug(input.slug);
  }
  if (!slug) {
    throw new ApiError(
      400,
      'The category slug must contain a valid URL identifier',
      null,
      'CATEGORY_SLUG_INVALID'
    );
  }
  if (slug !== category.slug) {
    await assertSlugAvailable(slug, id);
  }
  updates.slug = slug;

  const existingParentId = category.parentId ? String(category.parentId) : null;
  let nextParentId = existingParentId;
  if (Object.prototype.hasOwnProperty.call(input, 'parentId')) {
    nextParentId = input.parentId || null;
  }

  if (nextParentId) {
    await assertActiveParent(nextParentId);
  }
  if (nextParentId === String(category._id)) {
    throw new ApiError(
      400,
      'A category cannot be its own parent',
      null,
      'CATEGORY_SELF_PARENT'
    );
  }
  if (nextParentId) {
    await assertNoDescendantCycle(category._id, nextParentId);
  }
  updates.parentId = nextParentId;

  if (Object.prototype.hasOwnProperty.call(input, 'sortOrder')) {
    updates.sortOrder = input.sortOrder;
  } else if (nextParentId !== existingParentId) {
    updates.sortOrder = await getNextSiblingSortOrder(nextParentId);
  }

  if (Object.prototype.hasOwnProperty.call(input, 'seoTitle')) {
    updates.seoTitle = input.seoTitle ?? '';
  }
  if (Object.prototype.hasOwnProperty.call(input, 'metaDescription')) {
    updates.metaDescription = input.metaDescription ?? '';
  }

  let updated;
  try {
    updated = await Category.findByIdAndUpdate(
      id,
      { $set: updates },
      { new: true, runValidators: true }
    );
  } catch (error) {
    if (error?.code === 11000) throw slugConflictError();
    throw error;
  }
  if (!updated) {
    throw new ApiError(404, 'Category not found', null, 'CATEGORY_NOT_FOUND');
  }
  return serializeCategory(updated);
}

export async function updateCategoryStatus(id, status) {
  const category = await findCategoryById(id);

  if (status === 'archived') {
    if (category.status === 'archived') {
      return serializeCategory(category);
    }
    const activeChild = await Category.findOne({
      parentId: category._id,
      status: 'active',
    });
    if (activeChild) {
      throw new ApiError(
        409,
        'Categories with active children cannot be archived',
        null,
        'CATEGORY_ACTIVE_CHILDREN_EXIST'
      );
    }
  } else {
    if (category.status === 'active') {
      return serializeCategory(category);
    }
    if (category.parentId) {
      await assertActiveParent(String(category.parentId));
    }
  }

  const updated = await Category.findByIdAndUpdate(
    id,
    { $set: { status } },
    { new: true, runValidators: true }
  );
  if (!updated) {
    throw new ApiError(404, 'Category not found', null, 'CATEGORY_NOT_FOUND');
  }
  return serializeCategory(updated);
}

export const archiveCategory = (id) => updateCategoryStatus(id, 'archived');
export const restoreCategory = (id) => updateCategoryStatus(id, 'active');
