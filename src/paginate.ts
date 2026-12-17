/// <reference types="zod-openapi" />
import { z } from 'zod';
import {
  type AllowedLeafPath,
  type AllowedPath,
  type AllowedSelectablePath,
  computeSelect,
  type DataSchema,
  type EnsureDiscriminatorInSelectable,
  expandSelect,
  findNestedDiscriminators,
  getDiscriminatorKey,
  getOwnProp,
  getProp,
  getZodAtPath,
  getZodDefType,
  type InferData,
  isPathCoveredBySelection,
  isPlainObject,
  isZodSchema,
  type NoDuplicateProperties,
  type NoDuplicates,
  type Path,
  type PathValue,
  pickFromAllowlist,
  projectDataSchemaPreservingUnion,
  resolveToZodObject,
  type SelectableRuntimeConfig,
  SelectSchema,
  type TypedProjectedData,
  type UntypedSelectableConfig,
  type ZodShape,
} from './select';

/** Narrow selectable paths to leaf paths: whole objects can be selected but not sorted or filtered. */
type LeafOf<TSchema extends DataSchema, TPath> = Extract<TPath, AllowedLeafPath<TSchema>>;

/* ---------------------------------- */
/* Pagination config */
/* ---------------------------------- */

interface LimitOffsetPaginationConfig {
  /** Pagination mode: classic limit/offset with page numbers. */
  paginationType: 'LIMIT_OFFSET';
}

interface CursorPaginationConfig<T> {
  /** Pagination mode: cursor-based (keyset). */
  paginationType: 'CURSOR';
  /** Field used as cursor. Its Zod type determines cursor coercion (number, string, or ISO date). */
  cursorProperty: Path<T>;
}

/* ---------------------------------- */
/* Common input normalizers */
/* ---------------------------------- */

/**
 * Zod schema for a querystring parameter that can be either a single string or an array of strings.
 * It normalizes the output to always be an array of strings.
 */
const StringOrStringArraySchema = z
  .union([z.string(), z.array(z.string())])
  .transform((v) => (typeof v === 'string' ? [v] : v));

/* ---------------------------------- */
/* Sort */
/* ---------------------------------- */

export const SortDirectionSchema = z.enum(['ASC', 'DESC']).meta({
  description: 'Sort direction',
});
export type SortDirection = z.infer<typeof SortDirectionSchema>;

export const SortItemSchema = z
  .object({
    property: z.string().min(1).meta({ description: 'Field name to sort by' }),
    direction: SortDirectionSchema,
  })
  .meta({ description: 'A single sort instruction (field + direction)' });
export type SortItem = z.infer<typeof SortItemSchema>;

/**
 * Parse "field:ASC" into a SortItem.
 * The input must have exactly one colon separating the field and direction, and the direction must be either "ASC" or "DESC" (case-insensitive).
 * */
function parseSortItem(raw: string): SortItem {
  const parts = raw.split(':');
  if (parts.length !== 2) throw new Error('expected "field:ASC" or "field:DESC"');
  const [propertyRaw = '', dirRaw = ''] = parts;
  const direction = SortDirectionSchema.parse(dirRaw.trim().toUpperCase());
  return SortItemSchema.parse({ property: propertyRaw.trim(), direction });
}

/* ---------------------------------- */
/* Conditions + grouping */
/* ---------------------------------- */

/**
 * Supported operators.
 * $eq: equality (for strings, numbers, dates)
 * $null: checks for null (ignores the value)
 * $in: checks if the field value is in the provided array (for strings, numbers, dates)
 * $gt, $gte, $lt, $lte: comparison operators (for numbers and dates)
 * $btw: checks if the field value is between two values (for numbers and dates)
 * $ilike: case-insensitive substring match (for strings)
 * $sw: case-insensitive starts-with match (for strings)
 * $contains: checks if the field value contains the provided value (for strings)
 */
export const OperatorSchema = z.enum([
  '$eq',
  '$null',
  '$in',
  '$gt',
  '$gte',
  '$lt',
  '$lte',
  '$btw',
  '$ilike',
  '$sw',
  '$contains',
]);
export type Operator = z.infer<typeof OperatorSchema>;

/**
 * Logical combinators for grouping conditions. $and and $or can be used to combine multiple conditions within the same group.
 */
export const CombinatorSchema = z.enum(['$and', '$or']);
export type Combinator = z.infer<typeof CombinatorSchema>;

const ROOT_GROUP_ID = '0';
export const IntegerStringSchema = z.string().regex(/^\d+$/, 'Must be an integer string');

/**
 * Regex for validating ISO date strings (YYYY-MM-DD).
 */
export const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Regex for validating ISO datetime strings (YYYY-MM-DDTHH:mm:ss.sssZ or with timezone offset).
 */
export const ISO_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$/;

export const NumericStringSchema = z
  .string()
  .trim()
  .regex(/^\d+$/, 'Must be a numeric string')
  .transform((s) => Number(s));

/**
 * Filter value that can be a number or an ISO date string.
 *
 * Kept strictly `number | string` so it stays representable in JSON Schema / OpenAPI.
 * The parsed query AST (`pagination.filters`) may still hold real `Date` objects for
 * `date`-typed fields (see `coerceConditionValue`); those are normalized back to ISO
 * strings when re-validated through the response schema (see `filterResponseSchema`).
 */
export const NumOrDateSchema = z.union([z.number(), z.string()]);

type NumOrDate = z.infer<typeof NumOrDateSchema>;

/**
 * `$btw` bounds. Uses a fixed-length array instead of `z.tuple()` because recent Zod versions
 * render tuples as `prefixItems` + `items: false` (JSON Schema 2020-12). Draft-07 validators
 * such as the Ajv used by fast-json-stringify (Fastify) ignore `prefixItems` but honor
 * `items: false`, which rejects every non-empty array and breaks response serialization.
 * The overload keeps the public tuple type.
 */
function buildBetweenValueSchema(): z.ZodType<[NumOrDate, NumOrDate], [NumOrDate, NumOrDate]>;
function buildBetweenValueSchema(): z.ZodType {
  return z.array(NumOrDateSchema).length(2);
}

const BetweenValueSchema = buildBetweenValueSchema();

/** `$eq` value: like `NumOrDateSchema`, plus booleans for `boolean`-typed fields. */
const EqValueSchema = z.union([z.number(), z.string(), z.boolean()]);

type FieldType = 'string' | 'number' | 'date' | 'boolean' | 'any';

/** Value type of a `filterable` field: drives allowed operators and value parsing. */
export type FilterFieldType = FieldType;

type FieldTypeFromValue<V> = V extends Date
  ? 'date'
  : V extends number
    ? 'number'
    : V extends string
      ? 'string'
      : V extends boolean
        ? 'boolean'
        : 'any';

type CommonOps = '$eq' | '$null' | '$in' | '$contains';
type StringOnlyOps = '$ilike' | '$sw';
type ComparableOps = '$gt' | '$gte' | '$lt' | '$lte' | '$btw';
type BooleanOps = '$eq' | '$null';

type OpsForFieldType<TKind extends FieldType> = TKind extends 'string'
  ? CommonOps | StringOnlyOps
  : TKind extends 'number'
    ? CommonOps | ComparableOps
    : TKind extends 'date'
      ? CommonOps | ComparableOps
      : TKind extends 'boolean'
        ? BooleanOps
        : Operator;

export const ConditionSchema = z
  .discriminatedUnion('op', [
    z.object({
      group: IntegerStringSchema,
      combinator: CombinatorSchema.optional(),
      op: z.literal('$null'),
      not: z.literal(true).optional(),
    }),

    z.object({
      group: IntegerStringSchema,
      combinator: CombinatorSchema.optional(),
      op: z.literal('$eq'),
      not: z.literal(true).optional(),
      value: EqValueSchema,
    }),

    z.object({
      group: IntegerStringSchema,
      combinator: CombinatorSchema.optional(),
      op: z.enum(['$ilike', '$sw']),
      not: z.literal(true).optional(),
      value: z.string(),
    }),

    z.object({
      group: IntegerStringSchema,
      combinator: CombinatorSchema.optional(),
      op: z.enum(['$in', '$contains']),
      not: z.literal(true).optional(),
      value: z.array(z.string()),
    }),

    z.object({
      group: IntegerStringSchema,
      combinator: CombinatorSchema.optional(),
      op: z.enum(['$gt', '$gte', '$lt', '$lte']),
      not: z.literal(true).optional(),
      value: NumOrDateSchema,
    }),

    z.object({
      group: IntegerStringSchema,
      combinator: CombinatorSchema.optional(),
      op: z.literal('$btw'),
      not: z.literal(true).optional(),
      value: BetweenValueSchema,
    }),
  ])
  .meta({
    id: 'FilterCondition',
    description: 'A single filter condition with operator, optional negation, and value',
  });

type RawCondition = z.infer<typeof ConditionSchema>;

type DateScalarOps = '$eq' | '$gt' | '$gte' | '$lt' | '$lte';

/**
 * Widen the value of date-capable conditions so the parsed output AST can hold
 * real `Date` objects (see `coerceConditionValue`). The runtime `ConditionSchema`
 * stays number/string so JSON Schema generation for response schemas keeps working.
 */
type WidenConditionDates<C> = C extends { op: '$eq' }
  ? Omit<C, 'value'> & { value: number | string | boolean | Date }
  : C extends { op: DateScalarOps }
    ? Omit<C, 'value'> & { value: number | string | Date }
    : C extends { op: '$btw' }
      ? Omit<C, 'value'> & { value: [number | string | Date, number | string | Date] }
      : C;

export type Condition = WidenConditionDates<RawCondition>;

/* ---------------------------------- */
/* Filters AST */
/* ---------------------------------- */

export interface WhereFilter {
  type: 'filter';
  field: string;
  condition: Condition;
}
export interface WhereAnd {
  type: 'and';
  items: WhereNode[];
}
export interface WhereOr {
  type: 'or';
  items: WhereNode[];
}
export type WhereNode = WhereFilter | WhereAnd | WhereOr;

function and(items: WhereNode[]): WhereNode {
  if (items.length === 1 && items[0]) return items[0];
  return { type: 'and', items };
}

function or(items: WhereNode[]): WhereNode {
  if (items.length === 1 && items[0]) return items[0];
  return { type: 'or', items };
}

function fold(op: Combinator | undefined, left: WhereNode, right: WhereNode): WhereNode {
  if (op === '$or') {
    if (left.type === 'or') return or([...left.items, right]);
    return or([left, right]);
  }
  if (left.type === 'and') return and([...left.items, right]);
  return and([left, right]);
}

const WhereNodeSchema: z.ZodType<WhereNode> = z
  .lazy(() =>
    z.union([
      z.object({ type: z.literal('filter'), field: z.string(), condition: ConditionSchema }),
      z.object({ type: z.literal('and'), items: z.array(WhereNodeSchema) }),
      z.object({ type: z.literal('or'), items: z.array(WhereNodeSchema) }),
    ]),
  )
  .meta({
    id: 'WhereNode',
    description:
      'Recursive filter AST node: a single filter condition, or an AND/OR group of nodes',
  });

/**
 * Deep-normalize a filter AST for response validation: any `Date` value produced
 * by the parsed query AST (`coerceConditionValue`) is converted back to an ISO string,
 * so the AST round-trips through `WhereNodeSchema` (which only accepts number/string/boolean)
 * without breaking JSON Schema / OpenAPI generation.
 */
function normalizeFilterNodeDates(node: unknown): unknown {
  if (typeof node !== 'object' || node === null) return node;

  // Invalid dates are left untouched (toISOString would throw a RangeError inside
  // preprocess); WhereNodeSchema then rejects them as a regular Zod issue.
  const toIso = (v: unknown): unknown =>
    v instanceof Date && !Number.isNaN(v.getTime()) ? v.toISOString() : v;

  if ('items' in node && Array.isArray(node.items)) {
    return { ...node, items: node.items.map(normalizeFilterNodeDates) };
  }

  if ('condition' in node && typeof node.condition === 'object' && node.condition !== null) {
    const condition = node.condition;
    if ('value' in condition) {
      const value = condition.value;
      const normalized = Array.isArray(value) ? value.map(toIso) : toIso(value);
      return { ...node, condition: { ...condition, value: normalized } };
    }
  }

  return node;
}

/**
 * Response-side filter schema: tolerant of `Date` values (normalized to ISO strings)
 * while still validating and serializing as a plain `WhereNode`.
 */
const WhereNodeResponseSchema: z.ZodType<WhereNode> = z.preprocess(
  normalizeFilterNodeDates,
  WhereNodeSchema,
);

/* ---------------------------------- */
/* Group tree */
/* ---------------------------------- */

interface GroupDef {
  parent?: string;
  join?: Combinator;
  op?: Combinator;
}
type GroupDefs = Record<string, GroupDef>;

/** Called when a raw query entry (at `index` in its array) cannot be parsed. */
type ParseErrorHandler = (index: number, message: string) => void;

/** Turn anything thrown by the DSL parsers (plain Error or nested ZodError) into a readable message. */
function errorToMessage(e: unknown): string {
  if (e instanceof z.ZodError) return e.issues.map((issue) => issue.message).join('; ');
  if (e instanceof Error) return e.message;
  return String(e);
}

/** A repeatable query param (`?filter=a&filter=b`) as a list: a single value becomes a one-item list. */
function toEntryList(value: unknown): unknown[] {
  if (value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}

function extractGroupDefs(q: Record<string, unknown>, onError: ParseErrorHandler): GroupDefs {
  const defs: GroupDefs = {};

  for (const [index, entry] of toEntryList(q.group).entries()) {
    if (typeof entry !== 'string') {
      onError(index, 'group entries must be strings');
      continue;
    }
    const fail = (message: string): void => {
      onError(index, `Invalid group "${entry}": ${message}`);
    };

    // Format: "id:key:value,key:value"
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) {
      fail('expected "id:key:value,key:value"');
      continue;
    }

    const parsedId = IntegerStringSchema.safeParse(entry.slice(0, colonIdx).trim());
    if (!parsedId.success) {
      fail('group id must be a non-negative integer');
      continue;
    }
    const id = parsedId.data;

    // Work on a copy so a failing entry leaves previous definitions of the same group untouched.
    const current: GroupDef = { ...defs[id] };

    try {
      for (const pair of entry.slice(colonIdx + 1).split(',')) {
        const pairColonIdx = pair.indexOf(':');
        if (pairColonIdx === -1) throw new Error(`expected "key:value", got "${pair.trim()}"`);

        const prop = pair.slice(0, pairColonIdx).trim();
        const value = pair.slice(pairColonIdx + 1).trim();

        if (prop === 'parent') {
          current.parent = IntegerStringSchema.parse(value);
        } else if (prop === 'join') {
          current.join = CombinatorSchema.parse(value);
        } else if (prop === 'op') {
          current.op = CombinatorSchema.parse(value);
        } else {
          throw new Error(`unknown key "${prop}" (expected "parent", "join" or "op")`);
        }
      }
    } catch (e) {
      fail(errorToMessage(e));
      continue;
    }

    defs[id] = current;
  }

  return defs;
}

/**
 * Check the group tree: root group constraints, parents that exist (the root, a defined
 * group or a group used by a filter) and no cycles.
 */
function validateGroupDefs(defs: GroupDefs, knownGroupIds: ReadonlySet<string>): void {
  const root = defs[ROOT_GROUP_ID];
  if (root && (root.parent !== undefined || root.join !== undefined)) {
    throw new Error(
      `Group "0" can only define "op". "parent" and "join" are not allowed on root group "0".`,
    );
  }

  for (const [id, def] of Object.entries(defs)) {
    if (id === ROOT_GROUP_ID || def.parent === undefined) continue;
    IntegerStringSchema.parse(def.parent);
    if (!knownGroupIds.has(def.parent)) {
      throw new Error(`Group "${id}" has an unknown parent group "${def.parent}".`);
    }
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();

  const visit = (id: string): void => {
    if (visited.has(id)) return;
    if (visiting.has(id)) throw new Error(`Group cycle detected at group "${id}".`);
    visiting.add(id);

    const parent = defs[id]?.parent;
    if (parent && parent !== ROOT_GROUP_ID) visit(parent);

    visiting.delete(id);
    visited.add(id);
  };

  for (const id of Object.keys(defs)) {
    if (id === ROOT_GROUP_ID) continue;
    visit(id);
  }
}

/** Cast an ISO date string value to a `Date` object; leaves numbers and non-date strings untouched. */
function isoValueToDate<T>(value: T): T | Date {
  if (typeof value === 'string' && isISODateString(value)) return new Date(value);
  return value;
}

/** Cast a `"true"` / `"false"` string value to a boolean; leaves anything else untouched. */
function stringValueToBoolean<T>(value: T): T | boolean {
  if (value === 'true') return true;
  if (value === 'false') return false;
  return value;
}

/**
 * Cast condition values to the configured field type in the output AST:
 * - `date`: ISO date strings become `Date` objects (`$eq`, `$gt`, `$gte`, `$lt`, `$lte`, `$btw`).
 * - `boolean`: `"true"` / `"false"` become booleans (`$eq`).
 * Other field types are untouched.
 */
function coerceConditionValue(cond: Condition, fieldType: FieldType): Condition {
  if (fieldType === 'boolean') {
    return cond.op === '$eq' ? { ...cond, value: stringValueToBoolean(cond.value) } : cond;
  }

  if (fieldType !== 'date') return cond;

  switch (cond.op) {
    case '$eq':
      return { ...cond, value: isoValueToDate(cond.value) };
    case '$gt':
    case '$gte':
    case '$lt':
    case '$lte':
      return { ...cond, value: isoValueToDate(cond.value) };
    case '$btw':
      return { ...cond, value: [isoValueToDate(cond.value[0]), isoValueToDate(cond.value[1])] };
    default:
      return cond;
  }
}

/** One parsed `filter` entry, kept in query order (order matters for `$and` / `$or` folding). */
interface RawFilter {
  field: string;
  /** Position of the entry in the `filter` query param, used for error paths. */
  index: number;
  condition: Condition;
}

function buildGroupConditionExprs(
  rawFilters: readonly RawFilter[],
  fieldType?: (field: string) => FieldType,
): Map<string, WhereNode> {
  const groupNodes = new Map<string, WhereFilter[]>();

  for (const { field, condition: cond } of rawFilters) {
    const groupId = cond.group;
    const list = groupNodes.get(groupId) ?? [];

    if (list.length === 0 && cond.combinator !== undefined) {
      throw new Error(
        `Invalid combinator "${cond.combinator}" on first condition of group "${groupId}". ` +
          `First condition in a group cannot define "$and" or "$or".`,
      );
    }

    const condition = fieldType ? coerceConditionValue(cond, fieldType(field)) : cond;
    list.push({ type: 'filter', field, condition });
    groupNodes.set(groupId, list);
  }

  const exprs = new Map<string, WhereNode>();
  for (const [groupId, nodes] of groupNodes.entries()) {
    const [first, ...others] = nodes;
    if (!first) continue;

    let current: WhereNode = first;
    for (const next of others) {
      current = fold(next.condition.combinator, current, next);
    }
    exprs.set(groupId, current);
  }

  return exprs;
}

function buildWhereAstWithGroups(
  rawFilters: readonly RawFilter[],
  groupDefs: GroupDefs,
  fieldType?: (field: string) => FieldType,
): WhereNode {
  const groupExprs = buildGroupConditionExprs(rawFilters, fieldType);

  const allGroupIds = new Set<string>([
    ROOT_GROUP_ID,
    ...groupExprs.keys(),
    ...Object.keys(groupDefs),
  ]);

  validateGroupDefs(groupDefs, allGroupIds);

  const effectiveParent = (id: string): string => {
    if (id === ROOT_GROUP_ID) return ROOT_GROUP_ID;
    return groupDefs[id]?.parent ?? ROOT_GROUP_ID;
  };

  const childrenByParent = new Map<string, string[]>();
  for (const id of allGroupIds) {
    if (id === ROOT_GROUP_ID) continue;
    const parentId = effectiveParent(id);
    const arr = childrenByParent.get(parentId) ?? [];
    arr.push(id);
    childrenByParent.set(parentId, arr);
  }

  const sortNumericIds = (ids: string[]): string[] => {
    const pairs = ids.map((s) => ({ s, n: Number(s) }));
    pairs.sort((a, b) => a.n - b.n);
    return pairs.map((p) => p.s);
  };

  const visiting = new Set<string>();

  /** Resolve a group to its expression, or `undefined` when it holds no condition at all. */
  const resolveGroup = (id: string): WhereNode | undefined => {
    if (visiting.has(id)) throw new Error(`Group cycle detected while resolving group "${id}".`);
    visiting.add(id);

    const items: { expr: WhereNode; join?: Combinator }[] = [];

    const own = groupExprs.get(id);
    if (own) items.push({ expr: own });

    for (const childId of sortNumericIds(childrenByParent.get(id) ?? [])) {
      const childExpr = resolveGroup(childId);
      // An empty group would fold in as an always-true `and([])`, e.g. `x OR (nothing)`.
      if (!childExpr) throw new Error(`Group "${childId}" has no conditions.`);
      items.push({ expr: childExpr, join: groupDefs[childId]?.join });
    }

    visiting.delete(id);

    const [first, ...others] = items;
    if (!first) return undefined;

    if (first.join !== undefined) {
      throw new Error(
        `Invalid group join "${first.join}" for the first item inside group "${id}". ` +
          `A group cannot start with "$and" or "$or" because there is nothing to join with.`,
      );
    }

    // `op` on the parent is the default join between its items; `join` on a child overrides it.
    const parentOp = groupDefs[id]?.op;
    let current = first.expr;
    for (const next of others) {
      current = fold(next.join ?? parentOp, current, next.expr);
    }
    return current;
  };

  return resolveGroup(ROOT_GROUP_ID) ?? and([]);
}

/* ---------------------------------- */
/* DSL parsing */
/* ---------------------------------- */

/** Parse a decimal number string ("12", "-1.5"); `undefined` when it isn't one. */
function parseNumber(raw: string): number | undefined {
  const s = raw.trim();
  if (!/^[+-]?\d+(\.\d+)?$/.test(s)) return undefined;
  const n = Number(s);
  return Number.isFinite(n) ? n : undefined;
}

/** Parse a string as either a finite number or an ISO date string. */
function parseNumOrDateStrict(raw: string, ctx: string): number | string {
  const s = raw.trim();

  const n = parseNumber(s);
  if (n !== undefined) return n;

  if (ISO_DATE_RE.test(s) || ISO_DATETIME_RE.test(s)) {
    if (!isISODateString(s)) throw new Error(`Invalid ISO date for ${ctx}: "${raw}"`);
    return s;
  }

  throw new Error(`Expected number or ISO date for ${ctx}, got "${raw}"`);
}

/**
 * Parse an `$eq` value according to the field type, so that a string field keeps "007" as a
 * string while a number field gets 7. Values that don't match the type are kept as strings
 * and reported later by `validateConditionType`.
 */
function parseEqValue(raw: string, fieldType: FieldType): number | string {
  switch (fieldType) {
    case 'string':
    case 'boolean':
      return raw;
    case 'date':
      return raw.trim();
    case 'number':
      return parseNumber(raw) ?? raw;
    case 'any':
      try {
        return parseNumOrDateStrict(raw, '$eq');
      } catch {
        return raw;
      }
  }
}

/** Ensure $btw bounds are both numbers or both dates. */
function assertSameKind(a: number | string, b: number | string, ctx: string): void {
  const ka = typeof a === 'number' ? 'number' : 'date';
  const kb = typeof b === 'number' ? 'number' : 'date';
  if (ka !== kb) {
    throw new Error(`$btw bounds must be same type (both number or both date) for ${ctx}`);
  }
}

/**
 * Parse a single filter DSL string into a Condition (e.g. "$eq:active", "$g:1:$or:$eq:value").
 * `fieldType` drives how `$eq` values are cast (see `parseEqValue`).
 */
function parseSingleCondition(raw: string, fieldType: FieldType): Condition {
  const parts = raw.split(':');

  let group = ROOT_GROUP_ID;
  let cursor = parts;

  if (cursor[0] === '$g') {
    group = IntegerStringSchema.parse((cursor[1] ?? '').trim());
    cursor = cursor.slice(2);
    if (cursor.length === 0) {
      throw new Error(`Invalid group prefix in "${raw}" (missing condition after "$g:<id>")`);
    }
  }

  let combinator: Combinator | undefined;
  if (cursor[0] === '$and' || cursor[0] === '$or') {
    combinator = CombinatorSchema.parse(cursor[0]);
    cursor = cursor.slice(1);
    if (cursor.length === 0) {
      throw new Error(`Invalid combinator in "${raw}" (missing condition after "${combinator}")`);
    }
  }

  const not = cursor[0] === '$not' ? true : undefined;
  if (not) {
    cursor = cursor.slice(1);
    if (!cursor[0]) {
      throw new Error(`Invalid "$not" usage in "${raw}" (missing operator after "$not")`);
    }
  }

  const head = cursor[0] ?? '';
  const rest = cursor.slice(1).join(':');

  // Shorthand without operator: "field:value" / "field:$not:value" means "$eq:value".
  if (!head.startsWith('$')) {
    const value = cursor.join(':');
    if (!value) throw new Error(`Missing value in "${raw}"`);
    return ConditionSchema.parse({
      group,
      combinator,
      op: '$eq',
      not,
      value: parseEqValue(value, fieldType),
    });
  }

  const op = OperatorSchema.parse(head);

  if (op === '$null') return ConditionSchema.parse({ group, combinator, op: '$null', not });

  if (op === '$eq') {
    return ConditionSchema.parse({
      group,
      combinator,
      op: '$eq',
      not,
      value: parseEqValue(rest, fieldType),
    });
  }

  if (op === '$btw') {
    const bounds = rest.split(',');
    const [aRaw, bRaw] = bounds;
    if (bounds.length !== 2 || !aRaw || !bRaw) {
      throw new Error(`Invalid $btw "${raw}" (expected exactly two bounds "$btw:a,b")`);
    }
    const a = parseNumOrDateStrict(aRaw, '$btw');
    const b = parseNumOrDateStrict(bRaw, '$btw');
    assertSameKind(a, b, '$btw');
    return ConditionSchema.parse({ group, combinator, op: '$btw', not, value: [a, b] });
  }

  if (op === '$in' || op === '$contains') {
    const arr = rest
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (arr.length === 0) throw new Error(`"${op}" requires at least one value in "${raw}"`);
    return ConditionSchema.parse({ group, combinator, op, not, value: arr });
  }

  if (op === '$gt' || op === '$gte' || op === '$lt' || op === '$lte') {
    const v = parseNumOrDateStrict(rest, op);
    return ConditionSchema.parse({ group, combinator, op, not, value: v });
  }

  // $ilike | $sw
  return ConditionSchema.parse({ group, combinator, op, not, value: rest });
}

/* ---------------------------------- */
/* Extract raw filters */
/* ---------------------------------- */

function extractAndNormalizeRawFilters(
  q: Record<string, unknown>,
  fieldTypeOf: (field: string) => FieldType,
  onError: ParseErrorHandler,
): RawFilter[] {
  const result: RawFilter[] = [];

  for (const [index, entry] of toEntryList(q.filter).entries()) {
    if (typeof entry !== 'string') {
      onError(index, 'filter entries must be strings');
      continue;
    }

    // Format: "field:$op:value" — first colon separates field from DSL
    const colonIdx = entry.indexOf(':');
    const field = colonIdx === -1 ? '' : entry.slice(0, colonIdx).trim();
    const dsl = colonIdx === -1 ? '' : entry.slice(colonIdx + 1);
    if (!field || !dsl) {
      onError(index, `Invalid filter "${entry}": expected "field:$op:value"`);
      continue;
    }

    try {
      result.push({ field, index, condition: parseSingleCondition(dsl, fieldTypeOf(field)) });
    } catch (e) {
      onError(index, `Invalid filter "${entry}": ${errorToMessage(e)}`);
    }
  }

  return result;
}

interface FilterableFieldConfig<TKind extends FieldType> {
  type: TKind;
  ops: readonly OpsForFieldType<TKind>[];
}

/** Configuration shared by all pagination modes. */
export interface CommonQueryConfigFromSchema<
  TSchema extends DataSchema,
  TSelectable extends AllowedSelectablePath<TSchema> = AllowedSelectablePath<TSchema>,
> {
  /** Zod schema representing one data item (object, discriminated union, or union). */
  dataSchema: TSchema;

  /** Allowlist of selectable fields (dot-notation paths). Enables the `select` query parameter. */
  selectable: readonly TSelectable[];
  /** Fields that are decorative (added manually, not from DB). Cannot be sorted or filtered. Subset of selectable. */
  decorative?: readonly AllowedPath<TSchema>[];
  /** Allowlist of sortable fields. Enables the `sortBy` query parameter. Unknown sort fields are rejected. */
  sortable?: readonly AllowedPath<TSchema>[];

  /** Map of filterable fields to their allowed type and operators. Enables the `filter` query parameter. */
  filterable?: Partial<{
    [P in AllowedPath<TSchema>]: FilterableFieldConfig<
      FieldTypeFromValue<PathValue<InferData<TSchema>, P>>
    >;
  }>;

  /** Default sort order applied when `sortBy` is omitted from the query. */
  defaultSortBy?: readonly { property: AllowedPath<TSchema>; direction: SortDirection }[];
  /** Default number of items per page when `limit` is omitted. */
  defaultLimit: number;

  /** Default fields returned when `select` is omitted. Use `"*"` to select all. */
  defaultSelect: readonly TSelectable[] | '*';
  /** Maximum allowed value for `limit`. Requests exceeding this are rejected. */
  maxLimit: number;
}

/**
 * Full query config type, which includes pagination-specific properties depending on the pagination type.
 */
export type QueryConfigFromSchema<
  TSchema extends DataSchema,
  TSelectable extends AllowedSelectablePath<TSchema> = AllowedSelectablePath<TSchema>,
> = CommonQueryConfigFromSchema<TSchema, TSelectable> &
  (LimitOffsetPaginationConfig | CursorPaginationConfig<InferData<TSchema>>);

/* ---------------------------------- */
/* Runtime filterable map */
/* ---------------------------------- */

interface FilterableRuntimeFieldConfig {
  type: FieldType;
  ops: readonly Operator[];
}

/** A `Map`, not a plain object: field names come from the query (e.g. `__proto__`). */
function toFilterableRuntime(
  filterable: Partial<Record<string, { type: FieldType; ops: readonly Operator[] }>> | undefined,
): Map<string, FilterableRuntimeFieldConfig> {
  const out = new Map<string, FilterableRuntimeFieldConfig>();
  if (!filterable) return out;

  for (const [k, v] of Object.entries(filterable)) {
    if (!v) continue;
    out.set(k, { type: v.type, ops: [...v.ops] });
  }

  return out;
}

function computeLimit(limit: number | undefined, defaultLimit: number): number {
  if (typeof limit === 'number') return limit;
  return defaultLimit;
}

/* ---------------------------------- */
/* Runtime value/type validation */
/* ---------------------------------- */

/** ISO date (or datetime) string that is a real calendar date (`2024-02-30` is rejected). */
function isISODateString(v: unknown): boolean {
  if (typeof v !== 'string') return false;
  if (!(ISO_DATE_RE.test(v) || ISO_DATETIME_RE.test(v))) return false;
  if (Number.isNaN(Date.parse(v))) return false;

  // Date.parse rolls impossible days over (2024-02-30 -> 2024-03-01): check the parts.
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(v);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  return (
    date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
  );
}

function isFiniteNumber(v: unknown): boolean {
  return typeof v === 'number' && Number.isFinite(v);
}

function isBooleanValue(v: unknown): boolean {
  return typeof v === 'boolean' || v === 'true' || v === 'false';
}

function validateConditionType(expected: FieldType, cond: Condition, field: string): string | null {
  if (expected === 'any') return null;

  if (expected === 'boolean') {
    if (cond.op === '$null') return null;
    if (cond.op !== '$eq') {
      return `Field "${field}" does not support "${cond.op}" (configured as boolean)`;
    }
    if (!isBooleanValue(cond.value)) {
      return `Field "${field}" expects a boolean ("true" or "false") for "$eq"`;
    }
    return null;
  }

  switch (cond.op) {
    case '$null':
      return null;

    case '$eq':
      if (expected === 'number' && !isFiniteNumber(cond.value))
        return `Field "${field}" expects a number for "$eq"`;
      if (expected === 'date' && !isISODateString(cond.value))
        return `Field "${field}" expects an ISO date for "$eq"`;
      if (expected === 'string' && typeof cond.value !== 'string')
        return `Field "${field}" expects a string for "$eq"`;
      return null;

    case '$ilike':
    case '$sw':
      if (expected !== 'string')
        return `Field "${field}" does not support "${cond.op}" (configured as ${expected})`;
      return null;

    case '$in':
    case '$contains':
      if (expected === 'number' && !cond.value.every((v) => parseNumber(v) !== undefined))
        return `Field "${field}" expects numbers for "${cond.op}"`;
      if (expected === 'date' && !cond.value.every((v) => isISODateString(v)))
        return `Field "${field}" expects ISO dates for "${cond.op}"`;
      return null;

    case '$gt':
    case '$gte':
    case '$lt':
    case '$lte':
      if (expected === 'string')
        return `Field "${field}" does not support "${cond.op}" (configured as string)`;
      if (expected === 'number' && !isFiniteNumber(cond.value))
        return `Field "${field}" expects number for "${cond.op}"`;
      if (expected === 'date' && !isISODateString(cond.value))
        return `Field "${field}" expects ISO date for "${cond.op}"`;
      return null;

    case '$btw': {
      const [a, b] = cond.value;
      if (expected === 'string')
        return `Field "${field}" does not support "$btw" (configured as string)`;
      if (expected === 'number' && (!isFiniteNumber(a) || !isFiniteNumber(b)))
        return `Field "${field}" expects numbers for "$btw"`;
      if (expected === 'date' && (!isISODateString(a) || !isISODateString(b)))
        return `Field "${field}" expects ISO dates for "$btw"`;
      return null;
    }
  }
}

/* ---------------------------------- */
/* Sort defaults */
/* ---------------------------------- */

export interface SortItemTyped<TSchema extends DataSchema> {
  property: AllowedPath<TSchema>;
  direction: SortDirection;
}

function computeSortBy<TSchema extends DataSchema>(
  sortByRaw: string[] | undefined,
  config: Pick<CommonQueryConfigFromSchema<TSchema>, 'sortable' | 'defaultSortBy'>,
): SortItemTyped<TSchema>[] | undefined {
  if (sortByRaw) {
    const cleaned = sortByRaw.map((s) => s.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      const seen = new Set<string>();
      const out: SortItemTyped<TSchema>[] = [];
      for (const raw of cleaned) {
        const parsed = parseSortItem(raw);

        const picked = pickFromAllowlist(config.sortable, parsed.property);
        if (!picked) continue;
        if (seen.has(picked)) continue;
        seen.add(picked);

        out.push({ property: picked, direction: parsed.direction });
      }
      return out.length > 0 ? out : undefined;
    }
  }

  if (config.defaultSortBy && config.defaultSortBy.length > 0) {
    return config.defaultSortBy.map((x) => ({ property: x.property, direction: x.direction }));
  }

  return undefined;
}

/* ---------------------------------- */
/* QueryParams output (generic) */
/* ---------------------------------- */

export interface LimitOffsetPaginationPayload<TSchema extends DataSchema> {
  type: 'LIMIT_OFFSET';
  limit: number;
  page?: number;
  sortBy?: SortItemTyped<TSchema>[];
  select?: AllowedPath<TSchema>[];
  /** Subset of `select` that are decorative (not from DB, added manually). */
  decorativeSelect?: AllowedPath<TSchema>[];
  filters?: WhereNode;
}

/**
 * Cursor is always a string in the query input, BUT we coerce it at parse-time
 * to match the type of cursorProperty (number / string / ISO date string).
 */
export interface CursorPaginationPayload<TSchema extends DataSchema> {
  type: 'CURSOR';
  limit: number;
  cursor?: number | string;
  cursorProperty: AllowedPath<TSchema>;
  sortBy?: SortItemTyped<TSchema>[];
  select?: AllowedPath<TSchema>[];
  /** Subset of `select` that are decorative (not from DB, added manually). */
  decorativeSelect?: AllowedPath<TSchema>[];
  filters?: WhereNode;
}

export type PaginationType = 'LIMIT_OFFSET' | 'CURSOR';

export type PaginationPayload<
  TSchema extends DataSchema,
  TType extends PaginationType = PaginationType,
> = TType extends 'LIMIT_OFFSET'
  ? LimitOffsetPaginationPayload<TSchema>
  : TType extends 'CURSOR'
    ? CursorPaginationPayload<TSchema>
    : never;

export interface PaginationQueryParams<
  TSchema extends DataSchema,
  TType extends PaginationType = PaginationType,
> {
  pagination: PaginationPayload<TSchema, TType>;
}

/* ---------------------------------- */
/* Validator response types            */
/* ---------------------------------- */

export interface LimitOffsetPaginationResponseMeta {
  itemsPerPage: number;
  totalItems: number;
  currentPage: number;
  totalPages: number;
  sortBy?: { property: string; direction: SortDirection }[];
  filter?: WhereNode;
}

export interface CursorPaginationResponseMeta {
  itemsPerPage: number;
  cursor: number | string | Date;
  sortBy?: { property: string; direction: SortDirection }[];
  filter?: WhereNode;
}

export interface LimitOffsetPaginationResponse<
  TSchema extends DataSchema,
  TSelect extends AllowedPath<TSchema> = AllowedPath<TSchema>,
> {
  data: TypedProjectedData<TSchema, TSelect>[];
  pagination: LimitOffsetPaginationResponseMeta;
}

export interface CursorPaginationResponse<
  TSchema extends DataSchema,
  TSelect extends AllowedPath<TSchema> = AllowedPath<TSchema>,
> {
  data: TypedProjectedData<TSchema, TSelect>[];
  pagination: CursorPaginationResponseMeta;
}

export type PaginationResponse<
  TSchema extends DataSchema,
  TSelect extends AllowedPath<TSchema> = AllowedPath<TSchema>,
  TType extends PaginationType = PaginationType,
> = TType extends 'LIMIT_OFFSET'
  ? LimitOffsetPaginationResponse<TSchema, TSelect>
  : TType extends 'CURSOR'
    ? CursorPaginationResponse<TSchema, TSelect>
    : never;

/* ---------------------------------- */
/* Response schema shapes (ZodObject)  */
/* ---------------------------------- */

/**
 * Re-exported from select.ts for use in paginate response schema shapes.
 */
// ZodShape is imported from './select' and used locally only.

interface LimitOffsetPaginationMetaSchemaShapeDef {
  itemsPerPage: z.ZodNumber;
  totalItems: z.ZodNumber;
  currentPage: z.ZodNumber;
  totalPages: z.ZodNumber;
  sortBy: z.ZodOptional<z.ZodArray<z.ZodObject<z.ZodRawShape>>>;
  filter: z.ZodOptional<z.ZodType<WhereNode>>;
}
export type LimitOffsetPaginationMetaSchemaShape =
  ZodShape<LimitOffsetPaginationMetaSchemaShapeDef>;

interface CursorPaginationMetaSchemaShapeDef {
  itemsPerPage: z.ZodNumber;
  cursor: z.ZodType<number | string | Date>;
  sortBy: z.ZodOptional<z.ZodArray<z.ZodObject<z.ZodRawShape>>>;
  filter: z.ZodOptional<z.ZodType<WhereNode>>;
}
export type CursorPaginationMetaSchemaShape = ZodShape<CursorPaginationMetaSchemaShapeDef>;

type PaginatedDataSchema =
  | z.ZodArray<z.ZodObject<z.ZodRawShape>>
  | z.ZodArray<z.ZodUnion<readonly [z.ZodObject<z.ZodRawShape>, ...z.ZodObject<z.ZodRawShape>[]]>>;

interface LimitOffsetResponseSchemaShapeDef {
  data: PaginatedDataSchema;
  pagination: z.ZodObject<LimitOffsetPaginationMetaSchemaShape>;
}
export type LimitOffsetResponseSchemaShape = ZodShape<LimitOffsetResponseSchemaShapeDef>;

interface CursorResponseSchemaShapeDef {
  data: PaginatedDataSchema;
  pagination: z.ZodObject<CursorPaginationMetaSchemaShape>;
}
export type CursorResponseSchemaShape = ZodShape<CursorResponseSchemaShapeDef>;

export type PaginationResponseSchemaShape<TType extends PaginationType> =
  TType extends 'LIMIT_OFFSET'
    ? LimitOffsetResponseSchemaShape
    : TType extends 'CURSOR'
      ? CursorResponseSchemaShape
      : LimitOffsetResponseSchemaShape | CursorResponseSchemaShape;

/**
 * Result type returned by `paginate()`. Use this instead of
 * `ReturnType<typeof paginate>` to preserve the generic `TSchema`.
 *
 * @example
 * function createPaginator(): PaginateResult<typeof MySchema> {
 *   return paginate({ dataSchema: MySchema, … });
 * }
 */
/**
 * Untyped snapshot of the config given to `paginate()`, with defaults filled in.
 * Lets tooling (test generators, docs...) inspect what a paginator accepts.
 */
export interface PaginateRuntimeConfig<
  TSchema extends DataSchema = DataSchema,
> extends SelectableRuntimeConfig<TSchema> {
  paginationType: PaginationType;
  /** Set in CURSOR mode only. */
  cursorProperty?: string;
  sortable: readonly string[];
  filterable: Readonly<Record<string, { type: FilterFieldType; ops: readonly Operator[] }>>;
  defaultSortBy: readonly SortItem[];
  defaultLimit: number;
  maxLimit: number;
}

export interface PaginateResult<
  TSchema extends DataSchema,
  TType extends PaginationType = PaginationType,
> {
  /** Runtime snapshot of the config this paginator was built from. */
  config: PaginateRuntimeConfig<TSchema>;
  queryParamsSchema: {
    (): z.ZodType<PaginationQueryParams<TSchema, TType>>;
    <TExtraShape extends z.ZodRawShape>(
      extraShape: TExtraShape,
    ): z.ZodType<PaginationQueryParams<TSchema, TType> & z.infer<z.ZodObject<TExtraShape>>>;
  };
  validatorSchema: (
    parsed?: PaginationPayload<TSchema>,
  ) => z.ZodType<PaginationResponse<TSchema, AllowedPath<TSchema>, TType>>;
  responseSchema: z.ZodObject<PaginationResponseSchemaShape<TType>>;
}

function callMethodIfReturnsZod(obj: unknown, methodName: string): z.ZodType | undefined {
  if (!isPlainObject(obj)) return undefined;

  // Zod v4 exposes methods like `unwrap` on the prototype, so read via `getProp`.
  const maybeFn = getProp(obj, methodName);
  if (typeof maybeFn !== 'function') return undefined;

  const result = maybeFn.call(obj);
  if (isZodSchema(result)) return result;

  return undefined;
}

function getInnerSchemaFromDef(obj: unknown): z.ZodType | undefined {
  if (!isPlainObject(obj)) return undefined;

  const def = getProp(obj, 'def') ?? getProp(obj, '_def');
  if (!isPlainObject(def)) return undefined;

  const candidates = ['innerType', 'schema', 'type', 'in', 'out'];

  for (const key of candidates) {
    const v = getOwnProp(def, key);
    if (isZodSchema(v)) return v;
  }

  return undefined;
}

function unwrapSchema(schema: z.ZodType): z.ZodType {
  let current: unknown = schema;

  for (let i = 0; i < 30; i += 1) {
    const unwrapped = callMethodIfReturnsZod(current, 'unwrap');
    if (unwrapped) {
      current = unwrapped;
      continue;
    }

    const removedDefault = callMethodIfReturnsZod(current, 'removeDefault');
    if (removedDefault) {
      current = removedDefault;
      continue;
    }

    const innerType = callMethodIfReturnsZod(current, 'innerType');
    if (innerType) {
      current = innerType;
      continue;
    }

    const sourceType = callMethodIfReturnsZod(current, 'sourceType');
    if (sourceType) {
      current = sourceType;
      continue;
    }

    const innerFromDef = getInnerSchemaFromDef(current);
    if (innerFromDef) {
      current = innerFromDef;
      continue;
    }

    break;
  }

  if (isZodSchema(current)) return current;
  return schema;
}

/* ---------------------------------- */
/* Cursor: schema inference + coercion */
/* ---------------------------------- */

/**
 * Return the expected cursor schema for API responses:
 * - number field => cursor: number
 * - string field => cursor: string
 * - date field   => cursor: ISO string OR Date (optional support)
 */
function cursorSchemaFromProperty<TSchema extends DataSchema>(
  dataSchema: TSchema,
  cursorProperty: AllowedPath<TSchema>,
): z.ZodType<number | string | Date> {
  switch (getCursorKind(dataSchema, cursorProperty)) {
    case 'number':
      return z.number();
    case 'string':
      return z.string();
    case 'date':
      return z.union([z.string().refine(isISODateString), z.date()]);
    case undefined:
      // Unsupported cursor field type
      return z.never();
  }
}

type CursorKind = 'number' | 'string' | 'date';

/**
 * Kind of the cursor field, read from the Zod definition type rather than the class name,
 * so that Zod 4 formats (`z.int()`, `z.uuid()`, `z.email()`...) are recognized.
 */
function getCursorKind<TSchema extends DataSchema>(
  dataSchema: TSchema,
  cursorProperty: AllowedPath<TSchema>,
): CursorKind | undefined {
  const type = getZodDefType(unwrapSchema(getZodAtPath(dataSchema, `${cursorProperty}`)));
  if (type === 'number' || type === 'string' || type === 'date') return type;
  return undefined;
}

/**
 * Coerce the query input cursor (always string) into the right type based on cursorProperty.
 * - number field => "123" -> 123
 * - string field => "abc" -> "abc"
 * - date field   => "2022-01-01" -> "2022-01-01" (validated as ISO)
 */
function coerceCursorFromProperty<TSchema extends DataSchema>(
  dataSchema: TSchema,
  cursorProperty: AllowedPath<TSchema>,
  rawCursor: string,
): number | string {
  switch (getCursorKind(dataSchema, cursorProperty)) {
    case 'number': {
      const s = rawCursor.trim();
      if (!/^[+-]?\d+$/.test(s)) throw new Error(`cursor must be an integer string`);
      const n = Number(s);
      if (!Number.isFinite(n)) throw new Error(`cursor must be a finite number`);
      return n;
    }
    case 'string':
      return rawCursor;
    case 'date': {
      const s = rawCursor.trim();
      if (!isISODateString(s)) throw new Error(`cursor must be an ISO date string`);
      return s;
    }
    case undefined:
      throw new Error(`cursorProperty "${cursorProperty}" must be a string|number|date`);
  }
}

/* ---------------------------------- */
/* Response schema builders            */
/* ---------------------------------- */

interface LimitOffsetResponseSchemaParts {
  itemsPerPage: z.ZodNumber;
  totalItems: z.ZodNumber;
  currentPage: z.ZodNumber;
  totalPages: z.ZodNumber;
  sortBy: z.ZodOptional<z.ZodArray<z.ZodObject<z.ZodRawShape>>>;
  filter: z.ZodOptional<z.ZodType<WhereNode>>;
  metaDescription: string;
}

function buildLimitOffsetResponseSchema(
  dataItemSchema: z.ZodType,
  parts: LimitOffsetResponseSchemaParts,
): z.ZodObject<LimitOffsetResponseSchemaShape>;
function buildLimitOffsetResponseSchema(
  dataItemSchema: z.ZodType,
  parts: LimitOffsetResponseSchemaParts,
): z.ZodType {
  return z.object({
    data: z.array(dataItemSchema),
    pagination: z
      .object({
        itemsPerPage: parts.itemsPerPage,
        totalItems: parts.totalItems,
        currentPage: parts.currentPage,
        totalPages: parts.totalPages,
        sortBy: parts.sortBy,
        filter: parts.filter,
      })
      .meta({ description: parts.metaDescription }),
  });
}

interface CursorResponseSchemaParts {
  itemsPerPage: z.ZodNumber;
  cursor: z.ZodType<number | string | Date>;
  sortBy: z.ZodOptional<z.ZodArray<z.ZodObject<z.ZodRawShape>>>;
  filter: z.ZodOptional<z.ZodType<WhereNode>>;
  metaDescription: string;
  cursorValueDescription: string;
}

function buildCursorResponseSchema(
  dataItemSchema: z.ZodType,
  parts: CursorResponseSchemaParts,
): z.ZodObject<CursorResponseSchemaShape>;
function buildCursorResponseSchema(
  dataItemSchema: z.ZodType,
  parts: CursorResponseSchemaParts,
): z.ZodType {
  return z.object({
    data: z.array(dataItemSchema),
    pagination: z
      .object({
        itemsPerPage: parts.itemsPerPage,
        cursor: parts.cursor.meta({ description: parts.cursorValueDescription }),
        sortBy: parts.sortBy,
        filter: parts.filter,
      })
      .meta({ description: parts.metaDescription }),
  });
}

/* ---------------------------------- */
/* Factory */
/* ---------------------------------- */

/**
 * Generate Zod schemas and runtime validators for pagination query parameters, based on a config object.
 * @param config The configuration object defining the pagination behavior and allowed fields.
 * @returns An object containing:
 *   - `queryParamsSchema`: A Zod schema for validating and parsing the raw query parameters.
 *   - `validatorSchema`: A function that takes the already-parsed query parameters and returns a Zod schema for further validation (e.g. filters).
 *   - `responseSchema`: A pre-built Zod schema for validating the response (uses defaultSelect or all selectable fields).
 */
export function paginate<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedSelectablePath<TSchema>[],
  const TSortable extends readonly LeafOf<TSchema, NoInfer<TSelectable[number]>>[] =
    readonly LeafOf<TSchema, NoInfer<TSelectable[number]>>[],
  const TDefaultSelect extends readonly NoInfer<TSelectable[number]>[] = readonly NoInfer<
    TSelectable[number]
  >[],
  const TDefaultSortBy extends readonly {
    property: LeafOf<TSchema, NoInfer<TSelectable[number]>>;
    direction: SortDirection;
  }[] = readonly {
    property: LeafOf<TSchema, NoInfer<TSelectable[number]>>;
    direction: SortDirection;
  }[],
>(
  config: Omit<
    CommonQueryConfigFromSchema<TSchema, TSelectable[number]>,
    'selectable' | 'defaultSelect' | 'sortable' | 'defaultSortBy' | 'filterable'
  > &
    LimitOffsetPaginationConfig & {
      /** Allowlist of selectable fields (dot-notation paths). Enables the `select` query parameter. */
      selectable: NoDuplicates<TSelectable> & EnsureDiscriminatorInSelectable<TSchema, TSelectable>;
      /** Fields that are decorative (added manually, not from DB). Cannot be sorted or filtered. */
      decorative?: readonly NoInfer<TSelectable[number]>[];
      /** Default fields returned when `select` is omitted. Use `"*"` to select all. */
      defaultSelect: NoDuplicates<TDefaultSelect> | '*';
      /** Allowlist of sortable fields. Enables the `sortBy` query parameter. Unknown sort fields are rejected. */
      sortable?: NoDuplicates<TSortable>;
      /** Default sort order applied when `sortBy` is omitted from the query. */
      defaultSortBy?: NoDuplicateProperties<TDefaultSortBy>;
      /** Map of filterable fields to their allowed type and operators. Enables the `filter` query parameter. */
      filterable?: Partial<{
        [P in LeafOf<TSchema, NoInfer<TSelectable[number]>>]: FilterableFieldConfig<
          FieldTypeFromValue<PathValue<InferData<TSchema>, P>>
        >;
      }>;
    },
): PaginateResult<TSchema, 'LIMIT_OFFSET'>;

export function paginate<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedSelectablePath<TSchema>[],
  const TSortable extends readonly LeafOf<TSchema, NoInfer<TSelectable[number]>>[] =
    readonly LeafOf<TSchema, NoInfer<TSelectable[number]>>[],
  const TDefaultSelect extends readonly NoInfer<TSelectable[number]>[] = readonly NoInfer<
    TSelectable[number]
  >[],
  const TDefaultSortBy extends readonly {
    property: LeafOf<TSchema, NoInfer<TSelectable[number]>>;
    direction: SortDirection;
  }[] = readonly {
    property: LeafOf<TSchema, NoInfer<TSelectable[number]>>;
    direction: SortDirection;
  }[],
>(
  config: Omit<
    CommonQueryConfigFromSchema<TSchema, TSelectable[number]>,
    'selectable' | 'defaultSelect' | 'sortable' | 'defaultSortBy' | 'filterable'
  > &
    CursorPaginationConfig<InferData<TSchema>> & {
      /** Allowlist of selectable fields (dot-notation paths). Enables the `select` query parameter. */
      selectable: NoDuplicates<TSelectable> & EnsureDiscriminatorInSelectable<TSchema, TSelectable>;
      /** Fields that are decorative (added manually, not from DB). Cannot be sorted or filtered. */
      decorative?: readonly NoInfer<TSelectable[number]>[];
      /** Default fields returned when `select` is omitted. Use `"*"` to select all. */
      defaultSelect: NoDuplicates<TDefaultSelect> | '*';
      /** Allowlist of sortable fields. Enables the `sortBy` query parameter. Unknown sort fields are rejected. */
      sortable?: NoDuplicates<TSortable>;
      /** Default sort order applied when `sortBy` is omitted from the query. */
      defaultSortBy?: NoDuplicateProperties<TDefaultSortBy>;
      /** Map of filterable fields to their allowed type and operators. Enables the `filter` query parameter. */
      filterable?: Partial<{
        [P in LeafOf<TSchema, NoInfer<TSelectable[number]>>]: FilterableFieldConfig<
          FieldTypeFromValue<PathValue<InferData<TSchema>, P>>
        >;
      }>;
    },
): PaginateResult<TSchema, 'CURSOR'>;

export function paginate<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedSelectablePath<TSchema>[],
  const TSortable extends readonly LeafOf<TSchema, NoInfer<TSelectable[number]>>[] =
    readonly LeafOf<TSchema, NoInfer<TSelectable[number]>>[],
  const TDefaultSelect extends readonly NoInfer<TSelectable[number]>[] = readonly NoInfer<
    TSelectable[number]
  >[],
  const TDefaultSortBy extends readonly {
    property: LeafOf<TSchema, NoInfer<TSelectable[number]>>;
    direction: SortDirection;
  }[] = readonly {
    property: LeafOf<TSchema, NoInfer<TSelectable[number]>>;
    direction: SortDirection;
  }[],
>(
  config: Omit<
    CommonQueryConfigFromSchema<TSchema, TSelectable[number]>,
    'selectable' | 'defaultSelect' | 'sortable' | 'defaultSortBy' | 'filterable'
  > & {
    /** Allowlist of selectable fields (dot-notation paths). Enables the `select` query parameter. */
    selectable: NoDuplicates<TSelectable> & EnsureDiscriminatorInSelectable<TSchema, TSelectable>;
    /** Fields that are decorative (added manually, not from DB). Cannot be sorted or filtered. */
    decorative?: readonly NoInfer<TSelectable[number]>[];
    /** Default fields returned when `select` is omitted. Use `"*"` to select all. */
    defaultSelect: NoDuplicates<TDefaultSelect> | '*';
    /** Allowlist of sortable fields. Enables the `sortBy` query parameter. Unknown sort fields are rejected. */
    sortable?: NoDuplicates<TSortable>;
    /** Default sort order applied when `sortBy` is omitted from the query. */
    defaultSortBy?: NoDuplicateProperties<TDefaultSortBy>;
    /** Map of filterable fields to their allowed type and operators. Enables the `filter` query parameter. */
    filterable?: Partial<{
      [P in LeafOf<TSchema, NoInfer<TSelectable[number]>>]: FilterableFieldConfig<
        FieldTypeFromValue<PathValue<InferData<TSchema>, P>>
      >;
    }>;
  } & (LimitOffsetPaginationConfig | CursorPaginationConfig<InferData<TSchema>>),
): PaginateResult<TSchema>;

export function paginate<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedSelectablePath<TSchema>[],
  const TDecorative extends readonly NoInfer<TSelectable[number]>[] = readonly [],
  const TSortable extends readonly LeafOf<
    TSchema,
    Exclude<NoInfer<TSelectable[number]>, TDecorative[number]>
  >[] = readonly LeafOf<TSchema, Exclude<NoInfer<TSelectable[number]>, TDecorative[number]>>[],
  const TDefaultSelect extends readonly NoInfer<TSelectable[number]>[] = readonly NoInfer<
    TSelectable[number]
  >[],
  const TDefaultSortBy extends readonly {
    property: LeafOf<TSchema, Exclude<NoInfer<TSelectable[number]>, TDecorative[number]>>;
    direction: SortDirection;
  }[] = readonly {
    property: LeafOf<TSchema, Exclude<NoInfer<TSelectable[number]>, TDecorative[number]>>;
    direction: SortDirection;
  }[],
>(
  config: Omit<
    CommonQueryConfigFromSchema<TSchema, TSelectable[number]>,
    'selectable' | 'defaultSelect' | 'sortable' | 'defaultSortBy' | 'filterable'
  > & {
    /** Allowlist of selectable fields (dot-notation paths). Enables the `select` query parameter. */
    selectable: NoDuplicates<TSelectable> & EnsureDiscriminatorInSelectable<TSchema, TSelectable>;
    /** Fields that are decorative (added manually, not from DB). Cannot be sorted or filtered. */
    decorative?: NoDuplicates<TDecorative>;
    /** Default fields returned when `select` is omitted. Use `"*"` to select all. */
    defaultSelect: NoDuplicates<TDefaultSelect> | '*';
    /** Allowlist of sortable fields. Enables the `sortBy` query parameter. Unknown sort fields are rejected. */
    sortable?: NoDuplicates<TSortable>;
    /** Default sort order applied when `sortBy` is omitted from the query. */
    defaultSortBy?: NoDuplicateProperties<TDefaultSortBy>;
    /** Map of filterable fields to their allowed type and operators. Enables the `filter` query parameter. */
    filterable?: Partial<{
      [P in LeafOf<
        TSchema,
        Exclude<TSelectable[number], TDecorative[number]>
      >]: FilterableFieldConfig<FieldTypeFromValue<PathValue<InferData<TSchema>, P>>>;
    }>;
  } & (LimitOffsetPaginationConfig | CursorPaginationConfig<InferData<TSchema>>),
): PaginateResult<TSchema> {
  const discriminatorKey = getDiscriminatorKey(config.dataSchema);
  const nestedDiscriminators = findNestedDiscriminators(config.dataSchema);

  const selectableStrings: string[] = [...config.selectable];

  const effectiveConfig: UntypedSelectableConfig = {
    selectable: selectableStrings,
    defaultSelect: config.defaultSelect === '*' ? '*' : Array.from(config.defaultSelect, String),
  };

  const allowedSelectable = new Set<string>(selectableStrings);
  const decorativeSet = new Set<string>((config.decorative ?? []).map(String));

  const allowedSortable = new Set<string>();
  for (const f of config.sortable ?? []) allowedSortable.add(`${f}`);

  const filterable = toFilterableRuntime(config.filterable);
  const fieldTypeOf = (field: string): FieldType => filterable.get(field)?.type ?? 'any';

  const baseSchema = z.object({
    limit: NumericStringSchema.optional(),
    page: NumericStringSchema.pipe(z.number().min(1, 'page must be >= 1')).optional(),

    /**
     * Query input is always a string if present.
     * We will coerce it later in the final transform (CURSOR mode only).
     */
    cursor: z.string().min(1).optional(),

    sortBy: StringOrStringArraySchema.optional(),
    select: SelectSchema.optional(),

    rawFilters: z.array(
      z.object({ field: z.string(), index: z.number(), condition: ConditionSchema }),
    ),
    groupDefs: z.record(
      z.string(),
      z.object({
        parent: IntegerStringSchema.optional(),
        join: CombinatorSchema.optional(),
        op: CombinatorSchema.optional(),
      }),
    ),
  });

  /*
   * Build the root ZodObject with explicit named properties so that
   * OpenAPI tooling (zod-openapi, fastify-zod-openapi) can introspect
   * the query parameters. Both "filter" and "group" are repeated params
   * (type: array of strings). The actual validation/transforms happen
   * in the piped baseSchema below.
   */
  const rootShape: Record<string, z.ZodType> = {
    limit: z
      .string()
      .optional()
      .meta({
        description: `Maximum number of items to return per page (default: ${String(config.defaultLimit)}, max: ${String(config.maxLimit)})`,
        example: String(config.defaultLimit),
      }),
  };

  if (config.paginationType === 'LIMIT_OFFSET') {
    rootShape.page = z.string().optional().meta({
      description: 'Page number (1-based)',
      example: '1',
    });
  } else {
    rootShape.cursor = z.string().optional().meta({
      description: 'Cursor value for cursor-based pagination',
      example: '42',
    });
  }

  if (config.sortable && config.sortable.length > 0) {
    const defaultSortDesc =
      config.defaultSortBy && config.defaultSortBy.length > 0
        ? config.defaultSortBy.map((s) => `${s.property}:${s.direction}`).join(',')
        : 'none';
    rootShape.sortBy = z
      .preprocess((value) => {
        if (value === undefined) return undefined;
        return Array.isArray(value) ? value : [value];
      }, z.array(z.string()))
      .optional()
      .meta({
        description: `Sort by field and direction. Format: "field:ASC" or "field:DESC". Repeat for multiple conditions. Allowed fields: ${config.sortable.join(', ')}. Default: ${defaultSortDesc}`,
        example: config.sortable[0] ? `${config.sortable[0]}:ASC` : undefined,
        param: {
          style: 'form',
          explode: true,
        },
      });
  }

  if (config.selectable.length > 0) {
    const defaultSelectDesc =
      config.defaultSelect === '*' ? '*' : [...config.defaultSelect].join(',');
    rootShape.select = z
      .string()
      .optional()
      .meta({
        description: `Comma-separated list of fields to return. Use "*" for all. Allowed fields: ${config.selectable.join(', ')}. Default: ${defaultSelectDesc}`,
        example: defaultSelectDesc,
      });
  }

  // Add filter and group params only when filterable is configured
  const [firstFilterable] = filterable.entries();
  if (config.filterable) {
    const filterFields = Array.from(
      filterable,
      ([field, def]) => `  - ${field} (${def.type}): ${def.ops.join(', ')}`,
    ).join('\n');

    rootShape.filter = z
      .preprocess((value) => {
        if (value === undefined) return undefined;
        return Array.isArray(value) ? value : [value];
      }, z.array(z.string()))
      .optional()
      .meta({
        description: `Filter conditions. Format: "field:$op:value". Repeat for multiple conditions.\nAvailable fields:\n${filterFields}`,
        example: `${firstFilterable?.[0]}:${firstFilterable?.[1].ops[0]}:value`,
        param: {
          style: 'form',
          explode: true,
        },
      });

    rootShape.group = z
      .preprocess((value) => {
        if (value === undefined) return undefined;
        return Array.isArray(value) ? value : [value];
      }, z.array(z.string()))
      .optional()
      .meta({
        description:
          'Group definitions for complex filter logic. Format: "id:key:value,key:value". Keys: parent, join ($and/$or), op ($and/$or)',
        example: '1:parent:0,join:$and',
        param: {
          style: 'form',
          explode: true,
        },
      });
  }

  const baseQueryParamsSchema: z.ZodType<PaginationQueryParams<TSchema>> = z
    .object(rootShape)
    .catchall(z.unknown())
    .transform(
      (
        q,
        ctx,
      ): Record<string, unknown> & {
        rawFilters: RawFilter[];
        groupDefs: GroupDefs;
      } => {
        // Errors thrown inside a transform are not converted to Zod issues,
        // so DSL parsing failures must be reported through ctx explicitly.
        const errors: { path: [string, number]; message: string }[] = [];
        const reportAt =
          (key: 'filter' | 'group'): ParseErrorHandler =>
          (index, message) => {
            errors.push({ path: [key, index], message });
          };

        const rawFilters = extractAndNormalizeRawFilters(q, fieldTypeOf, reportAt('filter'));
        const groupDefs = extractGroupDefs(q, reportAt('group'));
        if (errors.length > 0) {
          for (const { path, message } of errors) {
            ctx.addIssue({ code: 'custom', path, message, input: q[path[0]] });
          }
          return z.NEVER;
        }

        return { ...q, rawFilters, groupDefs };
      },
    )
    .pipe(
      baseSchema
        .superRefine((val, ctx): void => {
          // Pagination mode constraints
          if (config.paginationType === 'LIMIT_OFFSET') {
            if (val.cursor !== undefined) {
              ctx.addIssue({
                code: 'custom',
                path: ['cursor'],
                message: `cursor is not allowed when paginationType is LIMIT_OFFSET`,
              });
            }
          }

          if (config.paginationType === 'CURSOR') {
            if (val.page !== undefined) {
              ctx.addIssue({
                code: 'custom',
                path: ['page'],
                message: `page is not allowed when paginationType is CURSOR`,
              });
            }

            if (`${config.cursorProperty}`.trim().length === 0) {
              ctx.addIssue({
                code: 'custom',
                path: [],
                message: `cursorProperty must be a non-empty string when paginationType is CURSOR`,
              });
            }

            // Validate that cursor (if provided) can be coerced for that cursorProperty
            if (val.cursor !== undefined) {
              try {
                void coerceCursorFromProperty(config.dataSchema, config.cursorProperty, val.cursor);
              } catch (e) {
                const message = e instanceof Error ? e.message : 'Invalid cursor';
                ctx.addIssue({
                  code: 'custom',
                  path: ['cursor'],
                  message,
                });
              }
            }
          }

          // limit / maxLimit
          if (typeof val.limit === 'number' && val.limit > config.maxLimit) {
            ctx.addIssue({
              code: 'custom',
              path: ['limit'],
              message: `limit must be <= ${config.maxLimit}`,
            });
          }

          // select allowlist + "*" expandability
          const selectForValidation: readonly string[] =
            val.select ??
            (effectiveConfig.defaultSelect === '*' ? ['*'] : effectiveConfig.defaultSelect);

          const hasWildcard = selectForValidation.includes('*');

          {
            let index = 0;

            for (const field of selectForValidation) {
              if (field === '*') {
                index += 1;
                continue;
              }

              if (allowedSelectable.size > 0 && !allowedSelectable.has(field)) {
                ctx.addIssue({
                  code: 'custom',
                  path: ['select', index],
                  message: `select field "${field}" is not allowed`,
                });
              }

              index += 1;
            }

            if (hasWildcard) {
              const expanded = expandSelect(selectForValidation, effectiveConfig);
              if (!expanded || expanded.length === 0) {
                ctx.addIssue({
                  code: 'custom',
                  path: ['select'],
                  message: `select "*" cannot be expanded (missing selectable in config)`,
                });
              }
            }

            if (
              discriminatorKey &&
              !hasWildcard &&
              !selectForValidation.includes(discriminatorKey)
            ) {
              ctx.addIssue({
                code: 'custom',
                path: ['select'],
                message: `select must include the discriminator field "${discriminatorKey}" when using a discriminated union`,
              });
            }

            // Check nested discriminated unions
            if (!hasWildcard) {
              for (const nested of nestedDiscriminators) {
                const hasAnyFieldUnderPrefix =
                  nested.prefix === ''
                    ? selectForValidation.length > 0
                    : selectForValidation.some(
                        (f) => f === nested.prefix || f.startsWith(`${nested.prefix}.`),
                      );
                if (
                  hasAnyFieldUnderPrefix &&
                  !isPathCoveredBySelection(selectForValidation, nested.discriminatorPath)
                ) {
                  ctx.addIssue({
                    code: 'custom',
                    path: ['select'],
                    message: `select must include the discriminator field "${nested.discriminatorPath}" when selecting fields under "${nested.prefix}" (discriminated union)`,
                  });
                }
              }
            }
          }

          // sort allowlist
          if (val.sortBy) {
            if (!config.sortable || config.sortable.length === 0) {
              ctx.addIssue({
                code: 'custom',
                path: ['sortBy'],
                message: `sortBy is not allowed (no sortable fields configured)`,
              });
            } else {
              const cleaned = val.sortBy.map((s) => s.trim()).filter(Boolean);
              let index = 0;
              for (const raw of cleaned) {
                let parsed: SortItem;
                try {
                  parsed = parseSortItem(raw);
                } catch (e) {
                  ctx.addIssue({
                    code: 'custom',
                    path: ['sortBy', index],
                    message: `Invalid sortBy "${raw}": ${errorToMessage(e)}`,
                  });
                  index += 1;
                  continue;
                }
                if (!allowedSortable.has(parsed.property)) {
                  ctx.addIssue({
                    code: 'custom',
                    path: ['sortBy', index],
                    message: `sort property "${parsed.property}" is not allowed`,
                  });
                }
                index += 1;
              }
            }
          }

          // filter allowlist + operator/type validation
          for (const { field, index, condition: cond } of val.rawFilters) {
            const cfg = filterable.get(field);

            if (!cfg) {
              ctx.addIssue({
                code: 'custom',
                path: ['filter', index],
                message: `filter field "${field}" is not allowed`,
              });
              continue;
            }

            if (!cfg.ops.includes(cond.op)) {
              ctx.addIssue({
                code: 'custom',
                path: ['filter', index],
                message: `operator "${cond.op}" is not allowed for "${field}"`,
              });
            }

            const typeError = validateConditionType(cfg.type, cond, field);
            if (typeError) {
              ctx.addIssue({
                code: 'custom',
                path: ['filter', index],
                message: typeError,
              });
            }
          }

          // group consistency
          const hasAnyFilter = val.rawFilters.length > 0;
          const hasAnyGroupDef = Object.keys(val.groupDefs).length > 0;

          if (hasAnyGroupDef && !hasAnyFilter) {
            ctx.addIssue({
              code: 'custom',
              path: ['group'],
              message: `group is not allowed without any filter`,
            });
          } else if (hasAnyFilter) {
            try {
              void buildWhereAstWithGroups(val.rawFilters, val.groupDefs);
            } catch (e) {
              const message = e instanceof Error ? e.message : 'Invalid group configuration';
              ctx.addIssue({
                code: 'custom',
                path: ['group'],
                message,
              });
            }
          }
        })
        .transform((val): PaginationQueryParams<TSchema> => {
          const limit = computeLimit(val.limit, config.defaultLimit);
          const sortBy = computeSortBy(val.sortBy, config);
          const rawSelect = computeSelect(val.select, effectiveConfig);
          const select = rawSelect?.filter(
            (field): field is AllowedPath<TSchema> => typeof field === 'string',
          );

          const hasAnyFilter = val.rawFilters.length > 0;

          const maybeFilters = hasAnyFilter
            ? { filters: buildWhereAstWithGroups(val.rawFilters, val.groupDefs, fieldTypeOf) }
            : {};

          if (config.paginationType === 'LIMIT_OFFSET') {
            const decorativeSelect = select?.filter((f) => decorativeSet.has(f));
            return {
              pagination: {
                type: 'LIMIT_OFFSET',
                limit,
                page: val.page,
                sortBy,
                select,
                ...(decorativeSelect && decorativeSelect.length > 0 ? { decorativeSelect } : {}),
                ...maybeFilters,
              },
            };
          }

          // CURSOR: coerce string cursor into number/string based on cursorProperty
          let cursor: number | string | undefined = undefined;
          if (val.cursor !== undefined) {
            cursor = coerceCursorFromProperty(config.dataSchema, config.cursorProperty, val.cursor);
          }

          const decorativeSelect = select?.filter((f) => decorativeSet.has(f));
          return {
            pagination: {
              type: 'CURSOR',
              limit,
              cursor,
              cursorProperty: config.cursorProperty,
              sortBy,
              select,
              ...(decorativeSelect && decorativeSelect.length > 0 ? { decorativeSelect } : {}),
              ...maybeFilters,
            },
          };
        }),
    );

  const sortByResponseSchema = z
    .array(
      z.object({
        property: z.string(),
        direction: SortDirectionSchema,
      }),
    )
    .optional()
    .meta({ description: 'Applied sort order' });

  const filterResponseSchema = WhereNodeResponseSchema.optional().meta({
    description: 'Applied filter AST',
  });

  const itemsPerPageSchema = z.number().meta({ description: 'Number of items returned per page' });
  const totalItemsSchema = z
    .number()
    .meta({ description: 'Total number of items matching the query' });
  const currentPageSchema = z.number().meta({ description: 'Current page number (1-based)' });
  const totalPagesSchema = z.number().min(1).meta({ description: 'Total number of pages' });

  const LIMIT_OFFSET_META_DESC = 'Pagination metadata for limit/offset mode';
  const CURSOR_META_DESC = 'Pagination metadata for cursor mode';
  const CURSOR_VALUE_DESC = 'Cursor value pointing to the last item returned';

  function validatorSchema(
    parsed?: PaginationPayload<TSchema>,
  ): z.ZodType<PaginationResponse<TSchema, AllowedPath<TSchema>>>;
  function validatorSchema(parsed?: PaginationPayload<TSchema>): z.ZodType {
    const effectiveSelect =
      parsed?.select ?? computeSelect(undefined, effectiveConfig) ?? undefined;

    const dataItemSchema =
      effectiveSelect && effectiveSelect.length > 0
        ? projectDataSchemaPreservingUnion(config.dataSchema, effectiveSelect.map(String))
        : resolveToZodObject(config.dataSchema);

    if (config.paginationType === 'LIMIT_OFFSET') {
      return z.object({
        data: z.array(dataItemSchema),
        pagination: z
          .object({
            itemsPerPage: itemsPerPageSchema,
            totalItems: totalItemsSchema,
            currentPage: currentPageSchema,
            totalPages: totalPagesSchema,
            sortBy: sortByResponseSchema,
            filter: filterResponseSchema,
          })
          .meta({ description: LIMIT_OFFSET_META_DESC }),
      });
    }

    const cursorType = cursorSchemaFromProperty(config.dataSchema, config.cursorProperty);
    return z.object({
      data: z.array(dataItemSchema),
      pagination: z
        .object({
          itemsPerPage: itemsPerPageSchema,
          cursor: cursorType.meta({ description: CURSOR_VALUE_DESC }),
          sortBy: sortByResponseSchema,
          filter: filterResponseSchema,
        })
        .meta({ description: CURSOR_META_DESC }),
    });
  }

  const partialDataItemSchema =
    selectableStrings.length > 0
      ? projectDataSchemaPreservingUnion(config.dataSchema, selectableStrings, { partial: true })
      : resolveToZodObject(config.dataSchema);

  const responseSchema =
    config.paginationType === 'LIMIT_OFFSET'
      ? buildLimitOffsetResponseSchema(partialDataItemSchema, {
          itemsPerPage: itemsPerPageSchema,
          totalItems: totalItemsSchema,
          currentPage: currentPageSchema,
          totalPages: totalPagesSchema,
          sortBy: sortByResponseSchema,
          filter: filterResponseSchema,
          metaDescription: LIMIT_OFFSET_META_DESC,
        })
      : buildCursorResponseSchema(partialDataItemSchema, {
          itemsPerPage: itemsPerPageSchema,
          cursor: cursorSchemaFromProperty(config.dataSchema, config.cursorProperty),
          sortBy: sortByResponseSchema,
          filter: filterResponseSchema,
          metaDescription: CURSOR_META_DESC,
          cursorValueDescription: CURSOR_VALUE_DESC,
        });

  function queryParamsSchema(): z.ZodType<PaginationQueryParams<TSchema>>;
  function queryParamsSchema<TExtraShape extends z.ZodRawShape>(
    extraShape: TExtraShape,
  ): z.ZodType<PaginationQueryParams<TSchema> & z.infer<z.ZodObject<TExtraShape>>>;
  function queryParamsSchema<TExtraShape extends z.ZodRawShape>(
    extraShape?: TExtraShape,
  ): z.ZodType {
    if (!extraShape) return baseQueryParamsSchema;

    // Extra fields are validated (and transformed) once by the outer object below;
    // re-parsing them would run non-idempotent transforms twice.
    const extraKeys = Object.keys(extraShape);
    const extraKeySet = new Set(extraKeys);
    const forwardIssues = (issues: z.core.$ZodIssue[], ctx: z.RefinementCtx): void => {
      for (const issue of issues) {
        ctx.addIssue({ code: 'custom', message: issue.message, path: issue.path });
      }
    };
    // Zod skips refinements once the object has issues: still validate pagination when only
    // extra fields failed, so both sides are reported in a single ZodError.
    const onlyExtraFieldIssues = (payload: z.core.ParsePayload): boolean =>
      payload.issues.every((issue) => {
        const key = issue.path?.[0];
        return typeof key === 'string' && extraKeySet.has(key);
      });

    return z
      .object({ ...rootShape, ...extraShape })
      .catchall(z.unknown())
      .superRefine(
        (raw, ctx) => {
          const pagResult = baseQueryParamsSchema.safeParse(raw);
          if (!pagResult.success) forwardIssues(pagResult.error.issues, ctx);
        },
        { when: onlyExtraFieldIssues },
      )
      .transform((raw, ctx) => {
        const pagResult = baseQueryParamsSchema.safeParse(raw);
        if (!pagResult.success) {
          forwardIssues(pagResult.error.issues, ctx);
          return z.NEVER;
        }
        const extra = Object.fromEntries(
          extraKeys.filter((key) => key in raw).map((key) => [key, raw[key]]),
        );
        return { ...pagResult.data, ...extra };
      });
  }

  const runtimeConfig: PaginateRuntimeConfig<TSchema> = {
    paginationType: config.paginationType,
    ...(config.paginationType === 'CURSOR' ? { cursorProperty: `${config.cursorProperty}` } : {}),
    dataSchema: config.dataSchema,
    selectable: selectableStrings,
    decorative: [...decorativeSet],
    sortable: [...allowedSortable],
    filterable: Object.fromEntries(
      Array.from(filterable, ([field, def]) => [field, { type: def.type, ops: [...def.ops] }]),
    ),
    defaultSortBy: (config.defaultSortBy ?? []).map((s) => ({
      property: `${s.property}`,
      direction: s.direction,
    })),
    defaultSelect: effectiveConfig.defaultSelect,
    defaultLimit: config.defaultLimit,
    maxLimit: config.maxLimit,
  };

  return { config: runtimeConfig, queryParamsSchema, validatorSchema, responseSchema };
}
