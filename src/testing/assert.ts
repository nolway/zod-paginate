import { z } from 'zod';
import { isPlainObject } from '../main';

/** Thrown by the generated tests; any test runner reports it as a failure. */
export class TestingAssertionError extends Error {
  override name = 'TestingAssertionError';
}

export function fail(message: string): never {
  throw new TestingAssertionError(message);
}

/** `JSON.stringify` replacer that keeps bigints readable. */
export function jsonReplacer(key: string, value: unknown): unknown {
  return typeof value === 'bigint' ? `${value}n` : value;
}

export function formatValue(value: unknown): string {
  if (value === undefined) return 'undefined';
  return JSON.stringify(value, jsonReplacer);
}

export function formatZodError(error: z.ZodError): string {
  return z.prettifyError(error);
}

function join(path: string, key: string | number): string {
  return typeof key === 'number' ? `${path}[${key}]` : `${path}.${key}`;
}

/**
 * First difference between `actual` and the `expected` subset, like `toMatchObject`:
 * extra keys in objects are ignored, arrays must have the same length, dates compare by time.
 * An expected `undefined` also accepts a missing key.
 */
export function findMismatch(actual: unknown, expected: unknown, path = '$'): string | undefined {
  const mismatch = `${path}: expected ${formatValue(expected)}, received ${formatValue(actual)}`;

  if (expected instanceof Date) {
    return actual instanceof Date && actual.getTime() === expected.getTime() ? undefined : mismatch;
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) return mismatch;
    for (const [index, item] of expected.entries()) {
      const found = findMismatch(actual[index], item, join(path, index));
      if (found) return found;
    }
    return undefined;
  }
  if (isPlainObject(expected)) {
    if (!isPlainObject(actual) || actual instanceof Date) return mismatch;
    for (const [key, value] of Object.entries(expected)) {
      const found = findMismatch(actual[key], value, join(path, key));
      if (found) return found;
    }
    return undefined;
  }
  return Object.is(actual, expected) ? undefined : mismatch;
}

export function isDeepEqual(a: unknown, b: unknown): boolean {
  return findMismatch(a, b) === undefined && findMismatch(b, a) === undefined;
}

export function assertMatches(actual: unknown, expected: unknown, label: string): void {
  const mismatch = findMismatch(actual, expected);
  if (mismatch) fail(`${label}\n${mismatch}\nreceived: ${formatValue(actual)}`);
}

export function assertDeepEqual(actual: unknown, expected: unknown, label: string): void {
  if (!isDeepEqual(actual, expected)) {
    fail(`${label}\nexpected: ${formatValue(expected)}\nreceived: ${formatValue(actual)}`);
  }
}

export function assertEmpty(list: readonly string[], label: string): void {
  if (list.length > 0) fail(`${label}\n${list.map((item) => `  - ${item}`).join('\n')}`);
}
