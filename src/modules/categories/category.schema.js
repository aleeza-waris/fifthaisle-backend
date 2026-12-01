import mongoose from 'mongoose';
import { z } from 'zod';

const objectIdSchema = z
  .string()
  .trim()
  .refine((value) => mongoose.isValidObjectId(value), 'Identifier is invalid');

const nameSchema = z.string().trim().min(2).max(120);
const seoTitleSchema = z.string().trim().max(70);
const metaDescriptionSchema = z.string().trim().max(160);
const sortOrderSchema = z.union([
  z.number().int().nonnegative(),
  z
    .string()
    .trim()
    .regex(/^(0|[1-9][0-9]*)$/, 'sortOrder must be a non-negative integer')
    .transform((value) => Number(value)),
]);

export const categoryCreateSchema = {
  body: z.object({
    name: nameSchema,
    slug: z.string().trim().min(1).max(160).optional(),
    parentId: objectIdSchema.nullable().optional(),
    seoTitle: seoTitleSchema.nullable().optional(),
    metaDescription: metaDescriptionSchema.nullable().optional(),
    sortOrder: sortOrderSchema.optional(),
  }),
};

export const categoryUpdateSchema = {
  params: z.object({
    id: objectIdSchema,
  }),
  body: z
    .object({
      name: nameSchema.optional(),
      slug: z.string().trim().min(1).max(160).optional(),
      parentId: objectIdSchema.nullable().optional(),
      seoTitle: seoTitleSchema.nullable().optional(),
      metaDescription: metaDescriptionSchema.nullable().optional(),
      sortOrder: sortOrderSchema.optional(),
    })
    .refine((value) => Object.keys(value).length > 0, {
      message: 'At least one category update field is required',
    }),
};

export const categoryStatusSchema = {
  params: z.object({
    id: objectIdSchema,
  }),
  body: z
    .object({
      status: z.enum(['active', 'archived']).optional(),
      action: z.enum(['archive', 'restore']).optional(),
    })
    .refine((value) => (value.status !== undefined) !== (value.action !== undefined), {
      message: 'Provide exactly one of status or action',
    })
    .transform((value) => ({
      status:
        value.status ||
        (value.action === 'restore' ? 'active' : 'archived'),
    })),
};

export const categoryIdSchema = {
  params: z.object({
    id: objectIdSchema,
  }),
};

export const categoryListSchema = {
  query: z.object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(10),
    status: z.enum(['active', 'archived']).optional(),
    parentId: z
      .string()
      .trim()
      .refine(
        (value) =>
          ['root', 'none', 'null', 'top'].includes(value.toLowerCase()) ||
          mongoose.isValidObjectId(value),
        'Parent identifier is invalid'
      )
      .optional(),
    search: z.string().trim().max(100).optional(),
  }),
};
