/**
 * Test generator for `paginate()` / `select()` routes, independent of the test framework.
 *
 * @example
 * import { describe, it } from 'vitest';
 * import { describePaginate } from 'zod-paginate/testing';
 *
 * describePaginate('GET /users', usersPaginator, { runner: { describe, it } });
 */
export * from './assert';
export * from './cases';
export * from './checks';
export * from './filters';
export * from './samples';
export * from './schema';
export * from './suite';
