import { ApiResponse } from '../../utils/ApiResponse.js';
import { createPaginationMetadata } from '../../utils/pagination.js';
import {
  createCategory,
  getCategory,
  listCategories,
  updateCategory,
  updateCategoryStatus,
} from './category.service.js';

export async function create(req, res) {
  const category = await createCategory(res.locals.validated.body);
  return ApiResponse.success(res, category, 201);
}

export async function list(req, res) {
  const result = await listCategories(res.locals.validated.query);
  const pagination = createPaginationMetadata(
    result.pagination.page,
    result.pagination.limit,
    result.pagination.total
  );
  return ApiResponse.success(res, result.categories, 200, { pagination });
}

export async function detail(req, res) {
  const category = await getCategory(res.locals.validated.params.id);
  return ApiResponse.success(res, category);
}

export async function update(req, res) {
  const category = await updateCategory(
    res.locals.validated.params.id,
    res.locals.validated.body
  );
  return ApiResponse.success(res, category);
}

export async function updateStatus(req, res) {
  const category = await updateCategoryStatus(
    res.locals.validated.params.id,
    res.locals.validated.body.status
  );
  return ApiResponse.success(res, category);
}
