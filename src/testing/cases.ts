import {
  collectLeafObjects,
  type FilterFieldType,
  isPathCoveredBySelection,
  type Operator,
  type PaginateRuntimeConfig,
  type SelectableRuntimeConfig,
  type SelectRuntimeConfig,
} from '../main';
import {
  ALL_OPERATORS,
  type FilterValues,
  filterValuesForField,
  validFilterSample,
} from './filters';
import {
  type DiscriminatorInfo,
  inferFilterFieldType,
  isUnderPath,
  listDiscriminators,
  listDtoLeafPaths,
  literalValuesAt,
  pathExists,
  schemasAtPath,
} from './schema';

/** Querystring object, as produced by a typical parser (`?a=1&a=2` gives `{ a: ['1', '2'] }`). */
export type QueryInput = Record<string, string | string[]>;

/** Built-in case groups; custom cases may use any other name. */
export type BuiltInCaseGroup = 'pagination' | 'select' | 'discriminator' | 'sortBy' | 'filter';

/** One generated query, and what the route must do with it. */
export interface QueryCase {
  /** A `BuiltInCaseGroup`, or any name for custom cases. */
  group: string;
  title: string;
  query: QueryInput;
  valid: boolean;
  /**
   * Subset of the parsed payload expected for a valid query (`parsed.pagination` for
   * `paginate()`, `parsed.select` for `select()`), compared like `toMatchObject`.
   */
  expected?: Record<string, unknown>;
  /** Extra assertion on the parsed payload of a valid query. */
  assert?: (payload: unknown) => void;
}

export interface MakeCaseOptions {
  reason?: string;
  expected?: Record<string, unknown>;
  assert?: (payload: unknown) => void;
}

export function formatQuery(query: QueryInput): string {
  const parts = Object.entries(query).flatMap(([key, value]) =>
    (Array.isArray(value) ? value : [value]).map((v) => `${key}=${v}`),
  );
  return parts.length > 0 ? `?${parts.join('&')}` : 'an empty query';
}

/** Build a case whose title says what is checked, e.g. `rejects ?limit=101 (above maxLimit)`. */
export function makeCase(
  group: string,
  query: QueryInput,
  valid: boolean,
  options: MakeCaseOptions = {},
): QueryCase {
  const reason = options.reason ? ` (${options.reason})` : '';
  return {
    group,
    title: `${valid ? 'accepts' : 'rejects'} ${formatQuery(query)}${reason}`,
    query,
    valid,
    ...(options.expected ? { expected: options.expected } : {}),
    ...(options.assert ? { assert: options.assert } : {}),
  };
}

/* ---------------------------------- */
/* Select (shared)                    */
/* ---------------------------------- */

/** Where the select output lives in the parsed payload. */
export interface SelectOutputKeys {
  fields: string;
  decorative: string;
}

export const PAGINATE_SELECT_KEYS: SelectOutputKeys = {
  fields: 'select',
  decorative: 'decorativeSelect',
};

export const SELECT_SELECT_KEYS: SelectOutputKeys = {
  fields: 'fields',
  decorative: 'decorativeFields',
};

export function expectedDefaultSelect(config: SelectableRuntimeConfig): string[] {
  return config.defaultSelect === '*' ? [...config.selectable] : [...new Set(config.defaultSelect)];
}

/** Add the discriminator paths a selection needs (unions only), discriminators first. */
export function withRequiredDiscriminators(
  discriminators: readonly DiscriminatorInfo[],
  fields: readonly string[],
): string[] {
  const out = [...fields];
  for (const { prefix, path } of discriminators) {
    const concerned = out.some((f) => isUnderPath(f, prefix));
    if (concerned && !isPathCoveredBySelection(out, path)) out.unshift(path);
  }
  return [...new Set(out)];
}

function selectExpectation(
  config: SelectableRuntimeConfig,
  keys: SelectOutputKeys,
  fields: string[],
): Record<string, unknown> {
  const decorative = fields.filter((f) => config.decorative.includes(f));
  return {
    [keys.fields]: fields,
    ...(decorative.length > 0 ? { [keys.decorative]: decorative } : {}),
  };
}

/** `select=*`, each selectable field alone, and every field that must be refused. */
export function selectCases(config: SelectableRuntimeConfig, keys: SelectOutputKeys): QueryCase[] {
  const discriminators = listDiscriminators(config.dataSchema);
  const cases = [
    makeCase('select', { select: '*' }, true, {
      expected: selectExpectation(config, keys, [...config.selectable]),
    }),
    makeCase('select', { select: '' }, false, { reason: 'empty select' }),
  ];

  for (const field of config.selectable) {
    const fields = withRequiredDiscriminators(discriminators, [field]);
    cases.push(
      makeCase('select', { select: fields.join(',') }, true, {
        expected: selectExpectation(config, keys, fields),
      }),
    );
  }

  const leaves = listDtoLeafPaths(config.dataSchema);
  const refused = ['__unknown__', ...leaves.filter((leaf) => !config.selectable.includes(leaf))];
  for (const field of refused) {
    const fields = withRequiredDiscriminators(discriminators, [field]);
    cases.push(
      makeCase('select', { select: fields.join(',') }, false, {
        reason: `"${field}" is not selectable`,
      }),
    );
  }

  return cases;
}

function variantLabel(config: SelectableRuntimeConfig, index: number): string {
  const member = collectLeafObjects(config.dataSchema)[index];
  const [top] = listDiscriminators(config.dataSchema).filter((d) => d.prefix === '');
  if (!member || !top) return `variant #${index + 1}`;
  const values = literalValuesAt(member, top.path).map(String);
  return `variant ${top.path}=${values.join('|')}`;
}

/**
 * Discriminated unions: every field of each variant at once, each discriminator value, and
 * a selection missing a required discriminator.
 */
export function discriminatorCases(
  config: SelectableRuntimeConfig,
  keys: SelectOutputKeys,
): QueryCase[] {
  const discriminators = listDiscriminators(config.dataSchema);
  if (discriminators.length === 0) return [];

  const cases: QueryCase[] = [];
  const members = collectLeafObjects(config.dataSchema);

  if (members.length > 1) {
    for (const [index, member] of members.entries()) {
      const own = config.selectable.filter((field) => pathExists(member, field));
      const fields = withRequiredDiscriminators(discriminators, own);
      cases.push(
        makeCase('discriminator', { select: fields.join(',') }, true, {
          reason: `every field of ${variantLabel(config, index)}`,
          expected: selectExpectation(config, keys, fields),
        }),
      );
    }
  }

  for (const discriminator of discriminators) {
    const field = config.selectable.find(
      (f) =>
        f !== discriminator.path &&
        isUnderPath(f, discriminator.prefix) &&
        !isPathCoveredBySelection([f], discriminator.path),
    );
    if (field === undefined) continue;
    const fields = withRequiredDiscriminators(discriminators, [field]).filter(
      (f) => f !== discriminator.path,
    );
    cases.push(
      makeCase('discriminator', { select: fields.join(',') }, false, {
        reason: `missing discriminator "${discriminator.path}"`,
      }),
    );
  }

  return cases;
}

/** Cases for a `select()` route. */
export function buildSelectCases(config: SelectRuntimeConfig): QueryCase[] {
  return [
    makeCase('select', {}, true, {
      reason: 'defaults',
      expected: { fields: expectedDefaultSelect(config), responseType: config.responseType },
    }),
    ...selectCases(config, SELECT_SELECT_KEYS),
    ...discriminatorCases(config, SELECT_SELECT_KEYS),
  ];
}

/* ---------------------------------- */
/* Paginate                           */
/* ---------------------------------- */

export function paginationCases(config: PaginateRuntimeConfig): QueryCase[] {
  const { maxLimit } = config;
  const cases = [
    makeCase('pagination', {}, true, {
      reason: 'defaults',
      expected: {
        type: config.paginationType,
        limit: config.defaultLimit,
        select: expectedDefaultSelect(config),
        sortBy: config.defaultSortBy.length > 0 ? config.defaultSortBy : undefined,
      },
    }),
    makeCase('pagination', { limit: String(maxLimit) }, true, { expected: { limit: maxLimit } }),
    makeCase('pagination', { limit: String(maxLimit + 1) }, false, { reason: 'above maxLimit' }),
    makeCase('pagination', { limit: 'abc' }, false),
  ];

  if (config.paginationType === 'LIMIT_OFFSET') {
    cases.push(
      makeCase('pagination', { page: '2' }, true, { expected: { page: 2 } }),
      makeCase('pagination', { page: '0' }, false),
      makeCase('pagination', { cursor: '1' }, false, { reason: 'cursor in LIMIT_OFFSET mode' }),
    );
    return cases;
  }

  cases.push(makeCase('pagination', { page: '2' }, false, { reason: 'page in CURSOR mode' }));
  const cursorProperty = config.cursorProperty ?? '';
  const [cursorSchema] = schemasAtPath(config.dataSchema, cursorProperty);
  const cursorType = inferFilterFieldType(cursorSchema);
  if (cursorType === 'number') {
    cases.push(
      makeCase('pagination', { cursor: '10' }, true, { expected: { cursor: 10, cursorProperty } }),
      makeCase('pagination', { cursor: 'abc' }, false),
    );
  } else if (cursorType === 'date') {
    cases.push(
      makeCase('pagination', { cursor: '2024-01-15' }, true, {
        expected: { cursor: '2024-01-15', cursorProperty },
      }),
      makeCase('pagination', { cursor: 'not-a-date' }, false),
    );
  } else {
    cases.push(
      makeCase('pagination', { cursor: 'abc' }, true, {
        expected: { cursor: 'abc', cursorProperty },
      }),
    );
  }
  return cases;
}

export function sortCases(config: PaginateRuntimeConfig): QueryCase[] {
  const leaves = listDtoLeafPaths(config.dataSchema);
  const [firstSortable] = config.sortable;
  if (firstSortable === undefined) {
    return [
      makeCase('sortBy', { sortBy: `${leaves[0] ?? 'id'}:ASC` }, false, {
        reason: 'no sortable field',
      }),
    ];
  }

  const cases: QueryCase[] = [];
  for (const property of config.sortable) {
    for (const direction of ['ASC', 'DESC'] as const) {
      cases.push(
        makeCase('sortBy', { sortBy: `${property}:${direction}` }, true, {
          expected: { sortBy: [{ property, direction }] },
        }),
      );
    }
  }

  if (config.sortable.length > 1) {
    cases.push(
      makeCase('sortBy', { sortBy: config.sortable.map((p) => `${p}:DESC`) }, true, {
        expected: { sortBy: config.sortable.map((property) => ({ property, direction: 'DESC' })) },
      }),
    );
  }

  cases.push(makeCase('sortBy', { sortBy: `${firstSortable}:UP` }, false));
  const refused = ['__unknown__', ...leaves.filter((leaf) => !config.sortable.includes(leaf))];
  for (const property of refused) {
    cases.push(
      makeCase('sortBy', { sortBy: `${property}:ASC` }, false, {
        reason: `"${property}" is not sortable`,
      }),
    );
  }
  return cases;
}

function filterNode(
  field: string,
  condition: Record<string, unknown>,
  group = '0',
): Record<string, unknown> {
  return { type: 'filter', field, condition: { group, ...condition } };
}

export interface FilterCaseOptions {
  /** Raw filter values by field, e.g. `{ slug: { scalar: 'my-slug' } }`. */
  filterValues?: Readonly<Record<string, Partial<FilterValues>>>;
}

/** Cases of one filterable field: each operator (plain, `$not`, shorthand), bad values, refused ops. */
function fieldFilterCases(
  field: string,
  type: FilterFieldType,
  ops: readonly Operator[],
  values: FilterValues,
): QueryCase[] {
  const cases: QueryCase[] = [];

  for (const op of ops) {
    const sample = validFilterSample(type, op, values);
    if (!sample) continue;

    cases.push(
      makeCase('filter', { filter: `${field}:${sample.dsl}` }, true, {
        expected: { filters: filterNode(field, sample.condition) },
      }),
      makeCase('filter', { filter: `${field}:$not:${sample.dsl}` }, true, {
        expected: { filters: filterNode(field, { ...sample.condition, not: true }) },
      }),
    );

    if (op === '$eq') {
      cases.push(
        makeCase('filter', { filter: `${field}:${values.scalar}` }, true, {
          reason: 'shorthand for $eq',
          expected: { filters: filterNode(field, sample.condition) },
        }),
      );
      for (const value of values.eqValues) {
        const extra = validFilterSample(type, op, { ...values, scalar: value });
        if (!extra) continue;
        cases.push(
          makeCase('filter', { filter: `${field}:${extra.dsl}` }, true, {
            expected: { filters: filterNode(field, extra.condition) },
          }),
        );
      }
    }

    const invalid = values.invalid[op];
    if (invalid !== undefined) {
      cases.push(
        makeCase('filter', { filter: `${field}:${op}:${invalid}` }, false, {
          reason: `invalid ${type} value`,
        }),
      );
    }
  }

  for (const op of ALL_OPERATORS.filter((o) => !ops.includes(o))) {
    const sample = validFilterSample('any', op);
    if (!sample) continue;
    cases.push(
      makeCase('filter', { filter: `${field}:${sample.dsl}` }, false, {
        reason: `"${op}" is not allowed on "${field}"`,
      }),
    );
  }

  return cases;
}

export function filterCases(
  config: PaginateRuntimeConfig,
  options: FilterCaseOptions = {},
): QueryCase[] {
  const leaves = listDtoLeafPaths(config.dataSchema);
  const entries = Object.entries(config.filterable);
  if (entries.length === 0) {
    return [
      makeCase('filter', { filter: `${leaves[0] ?? 'id'}:$null` }, false, {
        reason: 'no filterable field',
      }),
    ];
  }

  const cases: QueryCase[] = [];
  const firstPerField: { field: string; dsl: string; condition: Record<string, unknown> }[] = [];

  for (const [field, { type, ops }] of entries) {
    const values = filterValuesForField(
      config.dataSchema,
      field,
      type,
      options.filterValues?.[field],
    );
    cases.push(...fieldFilterCases(field, type, ops, values));

    const first = ops.map((op) => validFilterSample(type, op, values)).find(Boolean);
    if (first) firstPerField.push({ field, ...first });
  }

  const refused = [
    '__unknown__',
    ...leaves.filter((leaf) => !Object.hasOwn(config.filterable, leaf)),
  ];
  for (const field of refused) {
    cases.push(
      makeCase('filter', { filter: `${field}:$null` }, false, {
        reason: `"${field}" is not filterable`,
      }),
    );
  }

  const [a, b] = firstPerField;
  if (a && b) {
    cases.push(
      makeCase('filter', { filter: firstPerField.map((f) => `${f.field}:${f.dsl}`) }, true, {
        reason: 'every filterable field at once',
        expected: {
          filters: {
            type: 'and',
            items: firstPerField.map((f) => filterNode(f.field, f.condition)),
          },
        },
      }),
      makeCase(
        'filter',
        { filter: [`${a.field}:$g:1:${a.dsl}`, `${b.field}:$g:1:$or:${b.dsl}`] },
        true,
        {
          reason: 'OR group',
          expected: {
            filters: {
              type: 'or',
              items: [
                filterNode(a.field, a.condition, '1'),
                filterNode(b.field, { ...b.condition, combinator: '$or' }, '1'),
              ],
            },
          },
        },
      ),
      makeCase('filter', { filter: `${a.field}:$g:1:${a.dsl}`, group: '1:parent:9' }, false, {
        reason: 'unknown parent group',
      }),
    );
  }

  return cases;
}

/** Cases for a `paginate()` route. */
export function buildPaginateCases(
  config: PaginateRuntimeConfig,
  options: FilterCaseOptions = {},
): QueryCase[] {
  return [
    ...paginationCases(config),
    ...selectCases(config, PAGINATE_SELECT_KEYS),
    ...discriminatorCases(config, PAGINATE_SELECT_KEYS),
    ...sortCases(config),
    ...filterCases(config, options),
  ];
}
