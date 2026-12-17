import { type z } from 'zod';
import {
  type AllowedSelectablePath,
  type DataSchema,
  getProp,
  isPlainObject,
  type PaginateResult,
  type PaginateRuntimeConfig,
  type PaginationPayload,
  type PaginationQueryParams,
  type PaginationType,
  type SelectableRuntimeConfig,
  type SelectQueryParams,
  type SelectQueryPayload,
  type SelectResponseType,
  type SelectResult,
  type SelectRuntimeConfig,
} from '../main';
import {
  assertDeepEqual,
  assertEmpty,
  assertMatches,
  fail,
  formatValue,
  formatZodError,
} from './assert';
import {
  buildPaginateCases,
  buildSelectCases,
  expectedDefaultSelect,
  type FilterCaseOptions,
  formatQuery,
  type QueryCase,
  type QueryInput,
} from './cases';
import {
  type ConfigRule,
  findUncoveredLeaves,
  type LeafRequirement,
  paginateConfigRules,
  selectConfigRules,
} from './checks';
import { projectItem, readPathValues, type SampleOptions, sampleItemsFromDto } from './samples';
import { listAllDiscriminatedUnions } from './schema';

/* ---------------------------------- */
/* Runner                             */
/* ---------------------------------- */

/** The two functions of a test framework the suites need (vitest, jest, mocha, node:test...). */
export interface TestRunner {
  describe: (name: string, fn: () => void) => void;
  it: (name: string, fn: () => void | Promise<void>) => void;
}

let defaultRunner: TestRunner | undefined;

/** Set the runner once, e.g. in a vitest `setupFiles`: `configureTesting({ runner: { describe, it } })`. */
export function configureTesting(options: { runner?: TestRunner }): void {
  defaultRunner = options.runner;
}

function globalRunner(): TestRunner | undefined {
  const describe = getProp(globalThis, 'describe');
  const it = getProp(globalThis, 'it');
  if (typeof describe !== 'function' || typeof it !== 'function') return undefined;
  return {
    describe: (name, fn): void => {
      Reflect.apply(describe, undefined, [name, fn]);
    },
    it: (name, fn): void => {
      Reflect.apply(it, undefined, [name, fn]);
    },
  };
}

function resolveRunner(runner: TestRunner | undefined): TestRunner {
  const resolved = runner ?? defaultRunner ?? globalRunner();
  if (!resolved) {
    throw new Error(
      'zod-paginate/testing: no test runner. Pass `runner: { describe, it }`, call ' +
        '`configureTesting({ runner })`, or enable your framework globals.',
    );
  }
  return resolved;
}

/* ---------------------------------- */
/* Options                            */
/* ---------------------------------- */

export interface RouteResponse {
  status: number;
  body: unknown;
}

export type SuiteSection = 'config' | 'query' | 'response' | 'route';

export interface SuiteOptions<TConfig> {
  /** Test framework functions; see `configureTesting` for a global default. */
  runner?: TestRunner;
  /** Merged into every generated query, e.g. params the route requires (`{ locale: 'fr' }`). */
  baseQuery?: QueryInput;
  /** How response items are built from the DTO. */
  samples?: SampleOptions;
  /** Fail when a DTO leaf is not in these lists (decorative fields excluded). */
  requireAllLeaves?: readonly LeafRequirement[];
  /** Edit the generated cases: filter some out, change them, or add your own. */
  cases?: (cases: QueryCase[], config: TConfig) => QueryCase[];
  /** Edit the config rules: remove some, or add your own. */
  configRules?: (rules: ConfigRule<TConfig>[]) => ConfigRule<TConfig>[];
  /**
   * Call the real route. Every case is sent: accepted queries must answer a non-error status
   * with a body matching `validatorSchema` and no unselected field; rejected ones a 4xx.
   */
  request?: (query: QueryInput) => Promise<RouteResponse>;
  /** Status expected for rejected queries (default: any 4xx). */
  isRejectedStatus?: (status: number) => boolean;
  /** Sections not to register. */
  skip?: readonly SuiteSection[];
}

/* ---------------------------------- */
/* Engine                             */
/* ---------------------------------- */

type ParseOutcome =
  | { success: true; payload: unknown; validate: (body: unknown) => z.ZodSafeParseResult<unknown> }
  | { success: false; error: z.ZodError };

interface SuiteSpec<TConfig extends SelectableRuntimeConfig> {
  name: string;
  config: TConfig;
  rules: ConfigRule<TConfig>[];
  cases: QueryCase[];
  parse: (query: QueryInput) => ParseOutcome;
  /** Fields selected by a parsed payload. */
  selectedFields: (payload: unknown) => string[];
  /** Response bodies a correct route sends for a parsed payload. */
  bodies: (payload: unknown, items: readonly unknown[]) => unknown[];
  responseSchema: z.ZodType;
}

function stringList(value: unknown): string[] | undefined {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : undefined;
}

function responseItems(body: unknown): unknown[] {
  const data = isPlainObject(body) ? body.data : undefined;
  if (Array.isArray(data)) return data;
  return data === undefined ? [] : [data];
}

function zodFailure(message: string, error: z.ZodError): never {
  return fail(`${message}\n${formatZodError(error)}`);
}

function registerSuite<TConfig extends SelectableRuntimeConfig>(
  spec: SuiteSpec<TConfig>,
  options: SuiteOptions<TConfig>,
): void {
  const { describe, it } = resolveRunner(options.runner);
  const { config } = spec;
  const skip = new Set(options.skip ?? []);
  const rules = options.configRules ? options.configRules(spec.rules) : spec.rules;
  const cases = options.cases ? options.cases(spec.cases, config) : spec.cases;
  const items = sampleItemsFromDto(config.dataSchema, options.samples);
  const withBase = (query: QueryInput): QueryInput => ({ ...options.baseQuery, ...query });

  const parseValid = (testCase: QueryCase): Extract<ParseOutcome, { success: true }> => {
    const outcome = spec.parse(withBase(testCase.query));
    if (!outcome.success) return zodFailure('expected the query to be accepted', outcome.error);
    return outcome;
  };

  describe(spec.name, () => {
    if (!skip.has('config')) {
      describe('config vs DTO', () => {
        for (const rule of rules) {
          it(rule.title, () => {
            assertEmpty(rule.check(config), `${rule.id}: the config does not match the DTO`);
          });
        }
        for (const requirement of options.requireAllLeaves ?? []) {
          it(`every DTO leaf is ${requirement}`, () => {
            assertEmpty(findUncoveredLeaves(config, requirement), `DTO leaves not ${requirement}`);
          });
        }
      });
    }

    if (!skip.has('query')) {
      for (const group of new Set(cases.map((c) => c.group))) {
        describe(`query: ${group}`, () => {
          for (const testCase of cases.filter((c) => c.group === group)) {
            it(testCase.title, () => {
              if (!testCase.valid) {
                const outcome = spec.parse(withBase(testCase.query));
                if (outcome.success) {
                  fail(
                    `expected the query to be rejected, parsed as ${formatValue(outcome.payload)}`,
                  );
                }
                return;
              }
              const { payload } = parseValid(testCase);
              if (testCase.expected) {
                assertMatches(payload, testCase.expected, 'unexpected parsed payload');
              }
              testCase.assert?.(payload);
            });
          }
        });
      }
    }

    if (!skip.has('response')) {
      describe('response', () => {
        it('sample items match the DTO', () => {
          for (const item of items) {
            const result = config.dataSchema.safeParse(item);
            if (result.success) continue;
            const paths = result.error.issues.map((issue) => issue.path.join('.'));
            zodFailure(
              `sample item ${formatValue(item)} does not match the DTO; set ` +
                `\`samples.overrides\` for ${paths.map((p) => `"${p}"`).join(', ')}`,
              result.error,
            );
          }
        });

        it('sample items cover every union variant', () => {
          const missing = listAllDiscriminatedUnions(config.dataSchema).flatMap(
            ({ path, values }) =>
              values
                .filter(
                  (value) => !items.some((item) => readPathValues(item, path).includes(value)),
                )
                .map((value) => `${path} = ${formatValue(value)}`),
          );
          assertEmpty(missing, 'no sample item for these variants');
        });

        it('responseSchema accepts every selectable field', () => {
          for (const body of spec.bodies(undefined, items)) {
            const result = spec.responseSchema.safeParse(body);
            if (!result.success) zodFailure('responseSchema rejected the body', result.error);
          }
        });

        for (const testCase of cases.filter((c) => c.valid)) {
          it(`validatorSchema accepts the response to ${formatQuery(testCase.query)}`, () => {
            const { payload, validate } = parseValid(testCase);
            for (const body of spec.bodies(payload, items)) {
              const result = validate(body);
              if (!result.success) zodFailure('validatorSchema rejected the body', result.error);
            }
          });
        }
      });
    }

    const { request } = options;
    if (!request || skip.has('route')) return;
    const isRejectedStatus =
      options.isRejectedStatus ?? ((status: number): boolean => status >= 400 && status < 500);

    describe('route', () => {
      for (const testCase of cases) {
        it(testCase.title, async () => {
          const response = await request(withBase(testCase.query));
          if (!testCase.valid) {
            if (!isRejectedStatus(response.status)) {
              fail(`expected a rejection status, got ${response.status}`);
            }
            return;
          }
          if (response.status >= 400) {
            fail(
              `expected a success status, got ${response.status}: ${formatValue(response.body)}`,
            );
          }

          const { payload, validate } = parseValid(testCase);
          const result = validate(response.body);
          if (!result.success) zodFailure('the route answered an invalid body', result.error);

          // Zod strips unknown keys, so check separately that no unselected field leaks.
          const select = spec.selectedFields(payload);
          for (const item of responseItems(response.body)) {
            assertDeepEqual(
              item,
              projectItem(item, select),
              'the route returned unselected fields',
            );
          }
        });
      }
    });
  });
}

/* ---------------------------------- */
/* paginate()                         */
/* ---------------------------------- */

export interface PaginateSuiteOptions<TSchema extends DataSchema, TType extends PaginationType>
  extends SuiteOptions<PaginateRuntimeConfig>, FilterCaseOptions {
  /** Parse with the schema the route really uses, e.g. `queryParamsSchema({ locale })`. */
  parse?: (query: QueryInput) => z.ZodSafeParseResult<{
    pagination: PaginationPayload<TSchema, TType>;
  }>;
}

/** Response body a correct `paginate()` route sends (`payload` undefined: every selectable). */
export function paginateResponseBody(
  config: PaginateRuntimeConfig,
  payload: unknown,
  items: readonly unknown[],
): Record<string, unknown> {
  const p = isPlainObject(payload) ? payload : { select: [...config.selectable] };
  const select = stringList(p.select) ?? expectedDefaultSelect(config);
  const limit = typeof p.limit === 'number' ? p.limit : config.defaultLimit;
  const data = items.map((item) => projectItem(item, select));
  const meta = { sortBy: p.sortBy, filter: p.filters };

  if (config.paginationType === 'LIMIT_OFFSET') {
    return {
      data,
      pagination: {
        itemsPerPage: limit,
        totalItems: items.length,
        currentPage: typeof p.page === 'number' ? p.page : 1,
        totalPages: 1,
        ...meta,
      },
    };
  }

  const [cursor] = readPathValues(items[0], config.cursorProperty ?? '');
  return { data, pagination: { itemsPerPage: limit, cursor, ...meta } };
}

/**
 * Register a test suite for a `paginate()` route: config vs DTO, every select / sort /
 * filter / pagination query (accepted or rejected), responses and, with `request`, the route.
 */
export function describePaginate<TSchema extends DataSchema, TType extends PaginationType>(
  name: string,
  paginator: PaginateResult<TSchema, TType>,
  options: PaginateSuiteOptions<TSchema, TType> = {},
): void {
  const { config } = paginator;
  const parse =
    options.parse ??
    ((query: QueryInput): z.ZodSafeParseResult<PaginationQueryParams<TSchema, TType>> =>
      paginator.queryParamsSchema().safeParse(query));

  registerSuite(
    {
      name,
      config,
      rules: paginateConfigRules(),
      cases: buildPaginateCases(config, options),
      parse: (query): ParseOutcome => {
        const result = parse(query);
        if (!result.success) return { success: false, error: result.error };
        const { pagination } = result.data;
        return {
          success: true,
          payload: pagination,
          validate: (body) => paginator.validatorSchema(pagination).safeParse(body),
        };
      },
      selectedFields: (payload) =>
        stringList(isPlainObject(payload) ? payload.select : undefined) ??
        expectedDefaultSelect(config),
      bodies: (payload, items) => [paginateResponseBody(config, payload, items)],
      responseSchema: paginator.responseSchema,
    },
    options,
  );
}

/* ---------------------------------- */
/* select()                           */
/* ---------------------------------- */

export interface SelectSuiteOptions<
  TSchema extends DataSchema,
  TSelectable extends AllowedSelectablePath<TSchema>,
  TResponseType extends SelectResponseType,
> extends SuiteOptions<SelectRuntimeConfig> {
  /** Parse with the schema the route really uses, e.g. `queryParamsSchema({ locale })`. */
  parse?: (query: QueryInput) => z.ZodSafeParseResult<{
    select: SelectQueryPayload<TSchema, TSelectable, TResponseType>;
  }>;
}

/** Response bodies a correct `select()` route sends: one per item when `responseType` is `one`. */
export function selectResponseBodies(
  config: SelectRuntimeConfig,
  payload: unknown,
  items: readonly unknown[],
): Record<string, unknown>[] {
  const fields = isPlainObject(payload)
    ? (stringList(payload.fields) ?? expectedDefaultSelect(config))
    : [...config.selectable];
  if (config.responseType === 'one') {
    return items.map((item) => ({ data: projectItem(item, fields) }));
  }
  return [{ data: items.map((item) => projectItem(item, fields)) }];
}

/** Register a test suite for a `select()` route (see `describePaginate`). */
export function describeSelect<
  TSchema extends DataSchema,
  TSelectable extends AllowedSelectablePath<TSchema>,
  TResponseType extends SelectResponseType,
>(
  name: string,
  selector: SelectResult<TSchema, TSelectable, TResponseType>,
  options: SelectSuiteOptions<TSchema, TSelectable, TResponseType> = {},
): void {
  const { config } = selector;
  const parse =
    options.parse ??
    ((
      query: QueryInput,
    ): z.ZodSafeParseResult<SelectQueryParams<TSchema, TSelectable, TResponseType>> =>
      selector.queryParamsSchema().safeParse(query));

  registerSuite(
    {
      name,
      config,
      rules: selectConfigRules(),
      cases: buildSelectCases(config),
      parse: (query): ParseOutcome => {
        const result = parse(query);
        if (!result.success) return { success: false, error: result.error };
        const payload = result.data.select;
        return {
          success: true,
          payload,
          validate: (body) => selector.validatorSchema(payload).safeParse(body),
        };
      },
      selectedFields: (payload) =>
        stringList(isPlainObject(payload) ? payload.fields : undefined) ??
        expectedDefaultSelect(config),
      bodies: (payload, items) => selectResponseBodies(config, payload, items),
      responseSchema: selector.responseSchema,
    },
    options,
  );
}
