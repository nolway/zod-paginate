import { collectLeafObjects, type DataSchema, getProp, isPlainObject } from '../main';
import { jsonReplacer } from './assert';
import { type ZodDef, zodChecks, zodDef } from './schema';

/** Where the generator is in the DTO. */
export interface SampleContext {
  /** Dot path of the value (array indexes are not part of it). */
  path: string;
  depth: number;
  /** Option picked at each choice point (union / enum / literal), by choice key. */
  choices?: ReadonlyMap<string, number>;
  /** Called for every choice point met, with its key and number of options. */
  onChoice?: (key: string, size: number) => void;
}

export interface SampleOptions {
  /** Items to use as-is instead of generating them. */
  items?: readonly unknown[];
  /** Fixed values by dot path, e.g. `{ 'profile.slug': 'my-slug' }`. */
  overrides?: Readonly<Record<string, unknown>>;
  /** Hook called for every schema: return `{ value }` to take over, `undefined` to fall back. */
  custom?: (schema: unknown, context: SampleContext) => { value: unknown } | undefined;
}

const MAX_SAMPLE_DEPTH = 15;
const MAX_ITEMS_PER_MEMBER = 100;
const MAX_OPTIONS_PER_CHOICE = 20;
const DAY_MS = 24 * 60 * 60 * 1000;

export const SAMPLE_DATE = new Date('2024-01-15T00:00:00.000Z');

const UUID_SAMPLE = '3f1c1a8e-4b7a-4c2e-9d3a-1e2f3a4b5c6d';

/** Valid sample for each Zod string format. */
export const STRING_FORMAT_SAMPLES: Readonly<Record<string, string>> = {
  email: 'user@example.com',
  url: 'https://example.com',
  uuid: UUID_SAMPLE,
  guid: UUID_SAMPLE,
  cuid: 'cjld2cjxh0000qzrmn831i7rn',
  cuid2: 'tz4a98xxat96iws9zmbrgj3a',
  ulid: '01ARZ3NDEKTSV4RRFFQ69G5FAV',
  nanoid: 'V1StGXR8_Z5jdHi6B-myT',
  xid: '9m4e2mr0ui3e8a215n4g',
  ksuid: '0ujsswThIGTUYm2K8FjOOfXtY1K',
  datetime: '2024-01-15T00:00:00Z',
  date: '2024-01-15',
  time: '12:00:00',
  duration: 'P1D',
  ipv4: '127.0.0.1',
  ipv6: '2001:db8::1',
  cidrv4: '10.0.0.0/8',
  cidrv6: '2001:db8::/32',
  base64: 'aGVsbG8=',
  base64url: 'aGVsbG8',
  e164: '+14155552671',
  emoji: '\u{1F600}',
  hostname: 'example.com',
  hex: 'deadbeef',
  jwt: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
  mac: '00:1a:2b:3c:4d:5e',
};

const INT_FORMATS = new Set(['safeint', 'int32', 'uint32', 'int64', 'uint64']);

interface Bounds<T> {
  min?: { value: T; inclusive: boolean };
  max?: { value: T; inclusive: boolean };
}

function boundsOf<T>(checks: readonly ZodDef[], isT: (v: unknown) => v is T): Bounds<T> {
  const bounds: Bounds<T> = {};
  for (const check of checks) {
    const { value } = check;
    if (!isT(value)) continue;
    const inclusive = check.inclusive === true;
    if (check.check === 'greater_than') bounds.min = { value, inclusive };
    if (check.check === 'less_than') bounds.max = { value, inclusive };
  }
  return bounds;
}

function isNumber(v: unknown): v is number {
  return typeof v === 'number';
}

function isBigInt(v: unknown): v is bigint {
  return typeof v === 'bigint';
}

function isDate(v: unknown): v is Date {
  return v instanceof Date;
}

function sampleNumber(def: ZodDef): number {
  const checks = zodChecks(def);
  const formats = [def.format, ...checks.map((c) => c.format)];
  const isInt = formats.some((f) => typeof f === 'string' && INT_FORMATS.has(f));
  const multipleOf = checks.find((c) => c.check === 'multiple_of')?.value;
  let step = isInt ? 1 : 0.5;
  if (isNumber(multipleOf)) step = multipleOf;

  const { min, max } = boundsOf(checks, isNumber);
  const low = min ? min.value + (min.inclusive ? 0 : step) : -Infinity;
  const high = max ? max.value - (max.inclusive ? 0 : step) : Infinity;

  let n = Math.min(Math.max(1, low), high);
  if (isNumber(multipleOf)) {
    n = Math.ceil(n / multipleOf) * multipleOf;
    if (n > high) n = Math.floor(high / multipleOf) * multipleOf;
  } else if (isInt) {
    n = Math.ceil(n);
    if (n > high) n = Math.floor(high);
  }
  return n;
}

function sampleBigInt(def: ZodDef): bigint {
  const { min, max } = boundsOf(zodChecks(def), isBigInt);
  let n = 1n;
  if (min && n < min.value + (min.inclusive ? 0n : 1n)) n = min.value + (min.inclusive ? 0n : 1n);
  if (max && n > max.value - (max.inclusive ? 0n : 1n)) n = max.value - (max.inclusive ? 0n : 1n);
  return n;
}

function sampleDate(def: ZodDef): Date {
  const { min, max } = boundsOf(zodChecks(def), isDate);
  let time = SAMPLE_DATE.getTime();
  if (min && time < min.value.getTime() + (min.inclusive ? 0 : 1)) {
    time = min.value.getTime() + DAY_MS;
  }
  if (max && time > max.value.getTime() - (max.inclusive ? 0 : 1)) {
    time = max.value.getTime() - DAY_MS;
  }
  return new Date(time);
}

function formatSample(format: string, version: unknown): string | undefined {
  const sample = Object.hasOwn(STRING_FORMAT_SAMPLES, format)
    ? STRING_FORMAT_SAMPLES[format]
    : undefined;
  // UUID versions are checked by Zod (`z.uuidv7()`): patch the version digit.
  if (format === 'uuid' && typeof version === 'string' && /^v\d$/.test(version)) {
    return `${UUID_SAMPLE.slice(0, 14)}${version.slice(1)}${UUID_SAMPLE.slice(15)}`;
  }
  return sample;
}

function sampleString(def: ZodDef): string {
  const checks = zodChecks(def);

  for (const source of [def, ...checks]) {
    if (typeof source.format !== 'string') continue;
    const sample = formatSample(source.format, source.version);
    if (sample !== undefined) return sample;
  }

  let prefix = '';
  let suffix = '';
  let includes = '';
  let upper = false;
  let minLength = 0;
  let maxLength = Infinity;
  for (const check of checks) {
    if (check.format === 'starts_with' && typeof check.prefix === 'string') prefix = check.prefix;
    if (check.format === 'ends_with' && typeof check.suffix === 'string') suffix = check.suffix;
    if (check.format === 'includes' && typeof check.includes === 'string') {
      includes = check.includes;
    }
    if (check.format === 'uppercase') upper = true;
    if (check.check === 'min_length' && isNumber(check.minimum)) minLength = check.minimum;
    if (check.check === 'max_length' && isNumber(check.maximum)) maxLength = check.maximum;
    if (check.check === 'length_equals' && isNumber(check.length)) {
      minLength = check.length;
      maxLength = check.length;
    }
  }

  const fixed = prefix.length + includes.length + suffix.length;
  const bodyLength = Math.min(Math.max('string'.length, minLength - fixed), maxLength - fixed);
  const body = 'string'.padEnd(Math.max(bodyLength, 0), 'x').slice(0, Math.max(bodyLength, 0));
  const value = `${prefix}${includes}${body}${suffix}`;
  return upper ? value.toUpperCase() : value;
}

function arrayLength(def: ZodDef): number {
  let length = 1;
  for (const check of zodChecks(def)) {
    if (check.check === 'min_length' && isNumber(check.minimum)) {
      length = Math.max(length, check.minimum);
    }
    if (check.check === 'max_length' && isNumber(check.maximum)) {
      length = Math.min(length, check.maximum);
    }
    if (check.check === 'length_equals' && isNumber(check.length)) length = check.length;
  }
  return length;
}

/** Pick an option at a choice point (first one unless `context.choices` says otherwise). */
function choose(values: readonly unknown[], context: SampleContext): unknown {
  const key = `${context.path}#${context.depth}`;
  context.onChoice?.(key, values.length);
  const index = context.choices?.get(key) ?? 0;
  return values.length > 0 ? values[index % values.length] : undefined;
}

function childContext(context: SampleContext, key?: string): SampleContext {
  let path = context.path;
  if (key !== undefined) path = path ? `${path}.${key}` : key;
  return { ...context, path, depth: context.depth + 1 };
}

/**
 * Best-effort valid value for a Zod schema. Honors common constraints (lengths, bounds,
 * multipleOf, formats, starts/ends with); `refine()` and regexes need `overrides` / `custom`.
 */
export function sampleFromSchema(
  schema: unknown,
  options: SampleOptions = {},
  context: SampleContext = { path: '', depth: 0 },
): unknown {
  if (options.overrides && context.path && Object.hasOwn(options.overrides, context.path)) {
    return options.overrides[context.path];
  }
  const custom = options.custom?.(schema, context);
  if (custom) return custom.value;

  const def = zodDef(schema);
  if (!def || context.depth > MAX_SAMPLE_DEPTH) return null;
  const inner = (node: unknown, key?: string): unknown =>
    sampleFromSchema(node, options, childContext(context, key));

  switch (def.type) {
    case 'optional':
    case 'nullable':
    case 'default':
    case 'prefault':
    case 'nonoptional':
    case 'readonly':
    case 'catch':
      return sampleFromSchema(def.innerType, options, context);
    case 'lazy':
      return typeof def.getter === 'function' ? inner(def.getter.call(def)) : null;
    case 'pipe':
      return sampleFromSchema(def.in, options, context);
    case 'object': {
      const shape = isPlainObject(schema) ? getProp(schema, 'shape') : undefined;
      if (!isPlainObject(shape)) return {};
      return Object.fromEntries(Object.entries(shape).map(([key, v]) => [key, inner(v, key)]));
    }
    case 'array':
      return Array.from({ length: arrayLength(def) }, () => inner(def.element));
    case 'tuple':
      return Array.isArray(def.items) ? def.items.map((item) => inner(item)) : [];
    case 'union':
      return Array.isArray(def.options) ? inner(choose(def.options, context)) : null;
    case 'intersection': {
      const left = inner(def.left);
      const right = inner(def.right);
      return isPlainObject(left) && isPlainObject(right) ? { ...left, ...right } : right;
    }
    case 'string':
      return sampleString(def);
    case 'number':
      return sampleNumber(def);
    case 'bigint':
      return sampleBigInt(def);
    case 'boolean':
      return true;
    case 'date':
      return sampleDate(def);
    case 'enum':
      return isPlainObject(def.entries) ? choose(Object.values(def.entries), context) : null;
    case 'literal':
      return Array.isArray(def.values) ? choose(def.values, context) : null;
    case 'record':
      return {};
    case 'undefined':
    case 'void':
      return undefined;
    case 'any':
    case 'unknown':
      return 'value';
    default:
      return null;
  }
}

function stableKey(value: unknown): string {
  return JSON.stringify(value, jsonReplacer);
}

/**
 * Items of one object schema covering every option of every choice point (union, enum,
 * literal), including the ones only reachable through another choice (a nested union).
 */
function exploreVariants(member: unknown, options: SampleOptions): unknown[] {
  const items: unknown[] = [];
  const queued = new Set<string>();
  const queue: ReadonlyMap<string, number>[] = [new Map()];

  for (let next = queue.shift(); next; next = queue.shift()) {
    const choices = next;
    const met = new Map<string, number>();
    items.push(
      sampleFromSchema(member, options, {
        path: '',
        depth: 0,
        choices,
        onChoice: (key, size) => {
          met.set(key, size);
        },
      }),
    );
    if (items.length >= MAX_ITEMS_PER_MEMBER) break;

    for (const [key, size] of met) {
      queued.add(`${key}=${choices.get(key) ?? 0}`);
      for (let option = 1; option < Math.min(size, MAX_OPTIONS_PER_CHOICE); option += 1) {
        const id = `${key}=${option}`;
        if (queued.has(id)) continue;
        queued.add(id);
        queue.push(new Map([...choices, [key, option]]));
      }
    }
  }
  return items;
}

/**
 * Sample items covering every variant of the DTO: each top-level union member, and every
 * option of the unions / enums / literals nested in it (deduplicated).
 */
export function sampleItemsFromDto(schema: DataSchema, options: SampleOptions = {}): unknown[] {
  if (options.items) return [...options.items];

  const items = new Map<string>();
  for (const member of collectLeafObjects(schema)) {
    for (const item of exploreVariants(member, options)) items.set(stableKey(item), item);
  }
  return [...items.values()];
}

/* ---------------------------------- */
/* Item helpers                       */
/* ---------------------------------- */

function projectValue(value: unknown, paths: readonly (readonly string[])[]): unknown {
  if (paths.some((p) => p.length === 0)) return value;
  if (Array.isArray(value)) return value.map((v) => projectValue(v, paths));
  if (value instanceof Date || !isPlainObject(value)) return value;

  const byHead = new Map<string, string[][]>();
  for (const [head, ...rest] of paths) {
    if (head === undefined) continue;
    byHead.set(head, [...(byHead.get(head) ?? []), rest]);
  }

  const out: Record<string, unknown> = {};
  for (const [head, rest] of byHead) {
    if (Object.hasOwn(value, head)) out[head] = projectValue(value[head], rest);
  }
  return out;
}

/** Keep only the selected dot paths of an item, like a real adapter would. */
export function projectItem(item: unknown, select: readonly string[]): unknown {
  return projectValue(
    item,
    select.map((p) => p.split('.')),
  );
}

/** Values found at a dot path, arrays flattened (`posts.id` gives every post id). */
export function readPathValues(value: unknown, path: string): unknown[] {
  let current: unknown[] = [value];
  for (const key of path.split('.')) {
    current = current
      .flatMap((v) => (Array.isArray(v) ? v : [v]))
      .flatMap((v) =>
        isPlainObject(v) && !(v instanceof Date) && Object.hasOwn(v, key) ? [v[key]] : [],
      );
  }
  return current;
}
