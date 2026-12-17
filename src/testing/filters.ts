import { type DataSchema, type FilterFieldType, type Operator, OperatorSchema } from '../main';
import { stringValuesAt } from './schema';

export const ALL_OPERATORS: readonly Operator[] = OperatorSchema.options;

/** Operators accepted at runtime for each field type (mirrors `paginate()` validation). */
export const OPS_BY_TYPE: Readonly<Record<FilterFieldType, readonly Operator[]>> = {
  string: ['$eq', '$null', '$in', '$contains', '$ilike', '$sw'],
  number: ['$eq', '$null', '$in', '$contains', '$gt', '$gte', '$lt', '$lte', '$btw'],
  date: ['$eq', '$null', '$in', '$contains', '$gt', '$gte', '$lt', '$lte', '$btw'],
  boolean: ['$eq', '$null'],
  any: ALL_OPERATORS,
};

/** Raw query values used to build the filters of one field. */
export interface FilterValues {
  /** `$eq`, `$gt`, `$gte`, `$lt`, `$lte`. */
  scalar: string;
  /** `$ilike`, `$sw`. */
  text: string;
  /** `$in`, `$contains`. */
  list: readonly string[];
  /** `$btw`. */
  between: readonly [string, string];
  /** Extra values checked with `$eq` (by default every enum / literal value of the DTO). */
  eqValues: readonly string[];
  /** Values that must be rejected, per operator. */
  invalid: Readonly<Partial<Record<Operator, string>>>;
}

const NUMBER_VALUES: FilterValues = {
  scalar: '42',
  text: 'abc',
  list: ['1', '2'],
  between: ['1', '100'],
  eqValues: [],
  invalid: {
    $eq: 'abc',
    $in: '1,abc',
    $contains: '1,abc',
    $gt: 'abc',
    $gte: 'abc',
    $lt: 'abc',
    $lte: 'abc',
    $btw: '1,abc',
  },
};

export const DEFAULT_FILTER_VALUES: Readonly<Record<FilterFieldType, FilterValues>> = {
  string: {
    scalar: 'abc',
    text: 'abc',
    list: ['abc', 'def'],
    between: ['a', 'b'],
    eqValues: [],
    invalid: {},
  },
  number: NUMBER_VALUES,
  date: {
    scalar: '2024-01-15',
    text: 'abc',
    list: ['2024-01-15', '2024-02-01'],
    between: ['2024-01-01', '2024-12-31'],
    eqValues: [],
    invalid: {
      $eq: '2024-02-30',
      $in: '2024-01-15,not-a-date',
      $contains: '2024-01-15,not-a-date',
      $gt: 'not-a-date',
      $gte: 'not-a-date',
      $lt: 'not-a-date',
      $lte: 'not-a-date',
      $btw: '2024-01-01,not-a-date',
    },
  },
  boolean: {
    scalar: 'true',
    text: 'abc',
    list: ['true', 'false'],
    between: ['true', 'false'],
    eqValues: ['false'],
    invalid: { $eq: 'maybe' },
  },
  any: { ...NUMBER_VALUES, invalid: {} },
};

/** Values for one field: type defaults, the DTO enum values for strings, then `overrides`. */
export function filterValuesForField(
  schema: DataSchema,
  field: string,
  type: FilterFieldType,
  overrides: Partial<FilterValues> = {},
): FilterValues {
  let values = DEFAULT_FILTER_VALUES[type];
  const enumValues = type === 'string' ? stringValuesAt(schema, field) : [];
  const [first, second] = enumValues;
  if (first !== undefined) {
    values = {
      ...values,
      scalar: first,
      text: first,
      list: second === undefined ? [first] : [first, second],
      eqValues: enumValues.slice(1, 10),
    };
  }
  return { ...values, ...overrides };
}

const NUMERIC_RE = /^[+-]?\d+(\.\d+)?$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}(T.*)?$/;

/** Scalar value as `paginate()` parses it for a field type and operator. */
function parseScalar(type: FilterFieldType, op: Operator, raw: string): unknown {
  const value = raw.trim();
  switch (type) {
    case 'string':
      return raw;
    case 'boolean':
      if (value === 'true') return true;
      return value === 'false' ? false : raw;
    case 'date':
      return ISO_RE.test(value) ? new Date(value) : value;
    case 'number':
      return NUMERIC_RE.test(value) ? Number(value) : raw;
    case 'any':
      if (NUMERIC_RE.test(value)) return Number(value);
      return op === '$eq' && !ISO_RE.test(value) ? raw : value;
  }
}

function splitList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Condition `paginate()` builds from `field:<op>:<raw>`. */
export function expectedCondition(
  type: FilterFieldType,
  op: Operator,
  raw: string,
): Record<string, unknown> {
  switch (op) {
    case '$null':
      return { op };
    case '$in':
    case '$contains':
      return { op, value: splitList(raw) };
    case '$btw':
      return { op, value: raw.split(',').map((bound) => parseScalar(type, op, bound)) };
    case '$ilike':
    case '$sw':
      return { op, value: raw };
    case '$eq':
    case '$gt':
    case '$gte':
    case '$lt':
    case '$lte':
      return { op, value: parseScalar(type, op, raw) };
  }
}

/** A filter DSL (after the field name) and the condition it parses to. */
export interface FilterSample {
  dsl: string;
  condition: Record<string, unknown>;
}

function rawValueFor(op: Operator, values: FilterValues): string | undefined {
  switch (op) {
    case '$null':
      return undefined;
    case '$in':
    case '$contains':
      return values.list.join(',');
    case '$btw':
      return values.between.join(',');
    case '$ilike':
    case '$sw':
      return values.text;
    case '$eq':
    case '$gt':
    case '$gte':
    case '$lt':
    case '$lte':
      return values.scalar;
  }
}

/** A filter that must be accepted, or `undefined` when the type never accepts `op`. */
export function validFilterSample(
  type: FilterFieldType,
  op: Operator,
  values: FilterValues = DEFAULT_FILTER_VALUES[type],
): FilterSample | undefined {
  if (!OPS_BY_TYPE[type].includes(op)) return undefined;
  const raw = rawValueFor(op, values);
  if (raw === undefined) return { dsl: op, condition: expectedCondition(type, op, '') };
  return { dsl: `${op}:${raw}`, condition: expectedCondition(type, op, raw) };
}
