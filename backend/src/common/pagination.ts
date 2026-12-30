import { z } from 'zod';

/** Query parameters arrive as strings, so numbers are coerced. */
export const paginationFields = {
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
};

export interface Pagination {
  page: number;
  pageSize: number;
}

export interface Page<TItem> extends Pagination {
  items: TItem[];
  /** Matching items on all pages. */
  total: number;
}

export const pageArgs = ({ page, pageSize }: Pagination) => ({
  skip: (page - 1) * pageSize,
  take: pageSize,
});

/** A route's :id. Malformed ids are rejected before any database lookup. */
export const idSchema = z.uuid({ error: 'id must be a valid UUID' });
