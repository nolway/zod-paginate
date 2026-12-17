import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { paginate, type PaginateRuntimeConfig, select } from '../main';
import {
  checkConfig,
  describePaginate,
  describeSelect,
  findUncoveredLeaves,
  paginateConfigRules,
  projectItem,
  type QueryInput,
  type RouteResponse,
  sampleItemsFromDto,
  type TestRunner,
} from './index';

interface CollectedTest {
  title: string;
  run: () => void | Promise<void>;
}

/** A runner that records the generated tests instead of registering them. */
function collect(register: (runner: TestRunner) => void): CollectedTest[] {
  const tests: CollectedTest[] = [];
  const stack: string[] = [];
  register({
    describe: (name, fn) => {
      stack.push(name);
      fn();
      stack.pop();
    },
    it: (name, fn) => {
      tests.push({ title: [...stack, name].join(' > '), run: fn });
    },
  });
  return tests;
}

/** Titles of the collected tests that fail, with their error message. */
async function failures(
  tests: readonly CollectedTest[],
): Promise<{ title: string; error: string }[]> {
  const results = await Promise.all(
    tests.map(async (test) => {
      try {
        await test.run();
        return undefined;
      } catch (error) {
        return { title: test.title, error: error instanceof Error ? error.message : String(error) };
      }
    }),
  );
  return results.filter((r) => r !== undefined);
}

const Dto = z.discriminatedUnion('type', [
  z.object({ type: z.literal('a'), id: z.number(), secret: z.string(), name: z.string() }),
  z.object({ type: z.literal('b'), id: z.number(), secret: z.string(), size: z.number() }),
]);

const paginator = paginate({
  paginationType: 'LIMIT_OFFSET',
  dataSchema: Dto,
  selectable: ['type', 'id', 'name', 'size'],
  filterable: { id: { type: 'number', ops: ['$eq'] } },
  defaultSelect: '*',
  defaultLimit: 10,
  maxLimit: 10,
});

const ITEMS = sampleItemsFromDto(Dto);

function route(
  respond: (select: string[]) => RouteResponse,
): (query: QueryInput) => Promise<RouteResponse> {
  return (query) => {
    const parsed = paginator.queryParamsSchema().safeParse(query);
    if (!parsed.success) return Promise.resolve({ status: 400, body: null });
    return Promise.resolve(respond(parsed.data.pagination.select ?? []));
  };
}

function body(data: unknown[]): unknown {
  return { data, pagination: { itemsPerPage: 10, totalItems: 1, currentPage: 1, totalPages: 1 } };
}

describe('generated suites catch broken routes', () => {
  it('passes for a correct route', async () => {
    const tests = collect((runner) => {
      describePaginate('ok', paginator, {
        runner,
        request: route((fields) => ({
          status: 200,
          body: body(ITEMS.map((item) => projectItem(item, fields))),
        })),
      });
    });
    expect(tests.length).toBeGreaterThan(50);
    expect(await failures(tests)).toEqual([]);
  });

  it('fails when the route leaks unselected fields', async () => {
    const tests = collect((runner) => {
      describePaginate('leak', paginator, {
        runner,
        request: route(() => ({ status: 200, body: body(ITEMS) })),
      });
    });
    const failed = await failures(tests);
    expect(failed.length).toBeGreaterThan(0);
    expect(failed.every((f) => f.title.includes('> route >'))).toBe(true);
    expect(failed[0]?.error).toContain('the route returned unselected fields');
  });

  it('fails when the route drops the discriminator', async () => {
    const tests = collect((runner) => {
      describePaginate('no discriminator', paginator, {
        runner,
        request: route((fields) => ({
          status: 200,
          body: body(
            ITEMS.map((item) =>
              projectItem(
                item,
                fields.filter((f) => f !== 'type'),
              ),
            ),
          ),
        })),
      });
    });
    const failed = await failures(tests);
    expect(failed.some((f) => f.error.includes('the route answered an invalid body'))).toBe(true);
  });

  it('fails when the route accepts invalid queries', async () => {
    const tests = collect((runner) => {
      describePaginate('lenient', paginator, {
        runner,
        request: () => Promise.resolve({ status: 200, body: body([]) }),
      });
    });
    const failed = await failures(tests);
    expect(failed.map((f) => f.title)).toContain(
      'lenient > route > rejects ?filter=id:$eq:abc (invalid number value)',
    );
    expect(failed.every((f) => f.title.includes('> route > rejects'))).toBe(true);
  });

  it('honors a custom rejection status', async () => {
    const tests = collect((runner) => {
      describePaginate('status', paginator, {
        runner,
        skip: ['config', 'query', 'response'],
        isRejectedStatus: (status) => status === 422,
        request: route((fields) => ({
          status: 200,
          body: body(ITEMS.map((item) => projectItem(item, fields))),
        })),
      });
    });
    const failed = await failures(tests);
    expect(failed.length).toBeGreaterThan(0);
    expect(failed[0]?.error).toContain('expected a rejection status, got 400');
  });

  it('fails with a hint when a sample item cannot be generated', async () => {
    const selector = select({
      dataSchema: z.object({ id: z.number(), slug: z.string().regex(/^[a-z]+-[a-z]+$/) }),
      selectable: ['id', 'slug'],
      defaultSelect: '*',
    });
    const tests = collect((runner) => {
      describeSelect('regex', selector, { runner });
    });
    const failed = await failures(tests);
    expect(failed.map((f) => f.title)).toContain('regex > response > sample items match the DTO');
    expect(failed[0]?.error).toContain('`samples.overrides` for "slug"');

    const fixed = collect((runner) => {
      describeSelect('regex', selector, { runner, samples: { overrides: { slug: 'a-b' } } });
    });
    expect(await failures(fixed)).toEqual([]);
  });

  it('fails when samples miss a variant', async () => {
    const tests = collect((runner) => {
      describePaginate('variants', paginator, {
        runner,
        skip: ['config', 'query'],
        samples: { items: ITEMS.slice(0, 1) },
      });
    });
    const failed = await failures(tests);
    expect(failed.map((f) => f.title)).toEqual([
      'variants > response > sample items cover every union variant',
    ]);
    expect(failed[0]?.error).toContain('type = "b"');
  });

  it('reports DTO leaves that are not exposed', async () => {
    const tests = collect((runner) => {
      describePaginate('coverage', paginator, {
        runner,
        skip: ['query', 'response'],
        requireAllLeaves: ['selectable', 'filterable'],
      });
    });
    const failed = await failures(tests);
    expect(failed.map((f) => f.title)).toEqual([
      'coverage > config vs DTO > every DTO leaf is selectable',
      'coverage > config vs DTO > every DTO leaf is filterable',
    ]);
    expect(findUncoveredLeaves(paginator.config, 'selectable')).toEqual(['secret']);
  });

  it('throws a helpful error without a runner', () => {
    const selector = select({
      dataSchema: z.object({ id: z.number() }),
      selectable: ['id'],
      defaultSelect: '*',
    });
    expect(() => {
      describeSelect('no runner', selector);
    }).toThrow(/no test runner/);
  });
});

describe('config rules', () => {
  it('report a config that drifted from its DTO', () => {
    const MediaDto = z.discriminatedUnion('type', [
      z.object({ type: z.literal('video'), id: z.number(), duration: z.number() }),
      z.object({ type: z.literal('audio'), id: z.number(), duration: z.string() }),
    ]);
    // Built by hand: the typed `paginate()` config cannot express these mistakes.
    const config: PaginateRuntimeConfig = {
      paginationType: 'CURSOR',
      cursorProperty: 'uuid',
      dataSchema: MediaDto,
      selectable: ['id', 'removed'],
      decorative: ['id'],
      sortable: ['id'],
      filterable: {
        duration: { type: 'boolean', ops: ['$eq', '$gt'] },
        id: { type: 'string', ops: ['$eq'] },
      },
      defaultSortBy: [],
      defaultSelect: ['id'],
      defaultLimit: 10,
      maxLimit: 10,
    };

    expect(checkConfig(config, paginateConfigRules())).toEqual([
      'path-exists: selectable: "removed" does not exist in the DTO',
      'path-exists: cursorProperty: "uuid" does not exist in the DTO',
      'decorative: decorative: "id" must not be sortable or filterable',
      'discriminators: selectable: discriminator "type" is required to select fields of "(root)"',
      'discriminators: defaultSelect: missing discriminator "type"',
      'filter-type: filterable: "duration" is declared as boolean but the DTO field is number | string',
      'filter-type: filterable: "id" is declared as string but the DTO field is number',
      'filter-ops: filterable: "$gt" on "duration" (boolean) is always rejected',
    ]);
  });
});
