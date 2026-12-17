import { type z } from 'zod';
import {
  collectLeafObjects,
  type DataSchema,
  type FilterFieldType,
  findNestedDiscriminators,
  getProp,
  isPlainObject,
  isZodSchema,
} from '../main';

/** Raw Zod definition (`schema.def`), read without relying on Zod classes. */
export type ZodDef = Record<string, unknown>;

/** Max depth of dot paths, like the `Path<T>` type. */
export const MAX_PATH_DEPTH = 5;

const WRAPPER_TYPES = new Set([
  'optional',
  'nullable',
  'default',
  'prefault',
  'nonoptional',
  'readonly',
  'catch',
]);

export function zodDef(schema: unknown): ZodDef | undefined {
  if (!isPlainObject(schema)) return undefined;
  const def = getProp(schema, 'def') ?? getProp(schema, '_def');
  return isPlainObject(def) ? def : undefined;
}

/** Definitions of the checks attached to a schema (`min_length`, `greater_than`, formats...). */
export function zodChecks(def: ZodDef): ZodDef[] {
  if (!Array.isArray(def.checks)) return [];
  return def.checks.flatMap((check) => {
    const internals = isPlainObject(check) ? getProp(check, '_zod') : undefined;
    const checkDef = isPlainObject(internals) ? getProp(internals, 'def') : undefined;
    return isPlainObject(checkDef) ? [checkDef] : [];
  });
}

/** Peel optional / nullable / default / lazy... wrappers, and arrays when `arrays` is set. */
export function peel(schema: unknown, arrays: boolean): unknown {
  let current = schema;
  for (let i = 0; i < 20; i += 1) {
    const def = zodDef(current);
    if (!def) return current;
    const type = def.type;
    if (typeof type === 'string' && WRAPPER_TYPES.has(type) && isZodSchema(def.innerType)) {
      current = def.innerType;
    } else if (type === 'lazy' && typeof def.getter === 'function') {
      current = def.getter.call(def);
    } else if (arrays && type === 'array' && isZodSchema(def.element)) {
      current = def.element;
    } else {
      return current;
    }
  }
  return current;
}

/** Object schemas reachable from a node: itself, or every member of a (nested) union. */
export function objectMembers(node: unknown): z.ZodObject<z.ZodRawShape>[] {
  const inner = peel(node, true);
  return isZodSchema(inner) ? collectLeafObjects(inner) : [];
}

/**
 * Every schema found at a dot path, one per union member that has it (unions are walked at
 * every level, instead of being merged like `getZodAtPath` does).
 */
export function schemasAtPath(schema: unknown, path: string): z.ZodType[] {
  const resolve = (node: unknown, parts: readonly string[]): z.ZodType[] => {
    const [head, ...rest] = parts;
    if (head === undefined) return isZodSchema(node) ? [node] : [];
    return objectMembers(node).flatMap((obj) => {
      const next = Object.hasOwn(obj.shape, head) ? obj.shape[head] : undefined;
      return next ? resolve(next, rest) : [];
    });
  };
  return [...new Set(resolve(schema, path.split('.').filter(Boolean)))];
}

export function pathExists(schema: DataSchema, path: string): boolean {
  return path !== '' && schemasAtPath(schema, path).length > 0;
}

/**
 * Filter type of a single DTO field, as `paginate()` infers it at the type level.
 * `undefined` when it has no scalar type (arrays, objects, transforms...): only `any` fits.
 */
export function inferFilterFieldType(schema: unknown): FilterFieldType | undefined {
  const def = zodDef(peel(schema, false));
  if (!def) return undefined;

  switch (def.type) {
    case 'number':
      return 'number';
    case 'string':
    case 'enum':
    case 'template_literal':
      return 'string';
    case 'date':
      return 'date';
    case 'boolean':
      return 'boolean';
    case 'literal': {
      if (!Array.isArray(def.values)) return undefined;
      const kinds = new Set(def.values.map((v) => typeof v));
      const [kind] = kinds;
      if (kinds.size !== 1) return undefined;
      if (kind === 'string' || kind === 'number' || kind === 'boolean') return kind;
      return undefined;
    }
    default:
      return undefined;
  }
}

/** Filter types of a path across union members (`undefined` for non-scalar members). */
export function fieldTypesAt(schema: DataSchema, path: string): Set<FilterFieldType | undefined> {
  return new Set(schemasAtPath(schema, path).map(inferFilterFieldType));
}

/** Values allowed by enum / literal schemas at a path, across union members. */
export function literalValuesAt(schema: DataSchema, path: string): unknown[] {
  const values = new Set<unknown>();
  for (const node of schemasAtPath(schema, path)) {
    const def = zodDef(peel(node, true));
    if (def?.type === 'enum' && isPlainObject(def.entries)) {
      for (const v of Object.values(def.entries)) values.add(v);
    }
    if (def?.type === 'literal' && Array.isArray(def.values)) {
      for (const v of def.values) values.add(v);
    }
  }
  return [...values];
}

export function stringValuesAt(schema: DataSchema, path: string): string[] {
  return literalValuesAt(schema, path).filter((v): v is string => typeof v === 'string');
}

/** Every leaf path of the DTO (`a.b`, arrays of objects traversed), like `LeafPath<T>`. */
export function listDtoLeafPaths(schema: DataSchema): string[] {
  const out = new Set<string>();

  const walk = (node: unknown, prefix: string, depth: number): void => {
    const objects = objectMembers(node);
    if (objects.length === 0 || depth >= MAX_PATH_DEPTH) {
      if (prefix) out.add(prefix);
      return;
    }
    for (const obj of objects) {
      for (const [key, value] of Object.entries(obj.shape)) {
        walk(value, prefix ? `${prefix}.${key}` : key, depth + 1);
      }
    }
  };

  walk(schema, '', 0);
  return [...out];
}

/** Leaf paths of each top-level union member (a single entry for a plain object DTO). */
export function listVariantLeafPaths(schema: DataSchema): string[][] {
  return collectLeafObjects(schema).map((member) => listDtoLeafPaths(member));
}

/** A discriminated union found in the DTO. */
export interface DiscriminatorInfo {
  /** Path of the union (`""` for the top level). */
  prefix: string;
  /** Path of its discriminator key, e.g. `codec.kind`. */
  path: string;
  /** Every discriminator value, across members. */
  values: unknown[];
}

/**
 * Discriminated unions whose discriminator `paginate()` / `select()` require in `select`
 * (same detection as the library: unions in arrays or optional fields are not included).
 */
export function listDiscriminators(schema: DataSchema): DiscriminatorInfo[] {
  const byPath = new Map<string, DiscriminatorInfo>();
  for (const { prefix, discriminatorPath } of findNestedDiscriminators(schema)) {
    if (byPath.has(discriminatorPath)) continue;
    byPath.set(discriminatorPath, {
      prefix,
      path: discriminatorPath,
      values: literalValuesAt(schema, discriminatorPath),
    });
  }
  return [...byPath.values()];
}

/** Whether `field` is `path` itself or below it (`""` contains everything). */
export function isUnderPath(field: string, path: string): boolean {
  return path === '' || field === path || field.startsWith(`${path}.`);
}

/**
 * Every discriminated union of the DTO, wherever it is: top level, nested unions, objects,
 * arrays and optional fields. Used to check that samples cover every variant.
 */
export function listAllDiscriminatedUnions(schema: DataSchema): DiscriminatorInfo[] {
  const byPath = new Map<string, DiscriminatorInfo>();
  const join = (prefix: string, key: string): string => (prefix ? `${prefix}.${key}` : key);

  const walk = (node: unknown, prefix: string, depth: number): void => {
    if (depth > MAX_PATH_DEPTH * 2) return;
    const inner = peel(node, true);
    const def = zodDef(inner);
    if (!def) return;

    if (def.type === 'union') {
      if (typeof def.discriminator === 'string') {
        const path = join(prefix, def.discriminator);
        const info = byPath.get(path) ?? { prefix, path, values: [] };
        const values = new Set([...info.values, ...literalValuesAt(schema, path)]);
        byPath.set(path, { ...info, values: [...values] });
      }
      if (Array.isArray(def.options)) {
        for (const option of def.options) walk(option, prefix, depth + 1);
      }
      return;
    }

    for (const obj of objectMembers(inner)) {
      for (const [key, value] of Object.entries(obj.shape)) {
        walk(value, join(prefix, key), depth + 1);
      }
    }
  };

  walk(schema, '', 0);
  return [...byPath.values()];
}
