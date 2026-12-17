import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { paginate } from './paginate';
import {
  select,
  type SelectResult,
  findNestedDiscriminators,
  resolveToZodObject,
  collectLeafObjects,
  getZodAtPath,
  projectDataSchema,
  projectDataSchemaPreservingUnion,
  expandSelect,
  computeSelect,
} from './select';

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function expectObj(v: unknown): asserts v is Record<string, unknown> {
  expect(v).toBeDefined();
  expect(typeof v).toBe('object');
  expect(v).not.toBeNull();
}
function expectArray(v: unknown): asserts v is unknown[] {
  expect(Array.isArray(v)).toBe(true);
}

const ModelSchema = z.object({
  id: z.number(),
  status: z.string(),
  createdAt: z.date(),
  meta: z.object({
    score: z.number(),
  }),
});

function makeSelect(): SelectResult<typeof ModelSchema, 'id' | 'status' | 'meta.score'> {
  return select({
    dataSchema: ModelSchema,
    selectable: ['id', 'status', 'meta.score'],
    defaultSelect: '*',
  });
}

function makeSelectWithPartialDefault(): SelectResult<
  typeof ModelSchema,
  'id' | 'status' | 'meta.score'
> {
  return select({
    dataSchema: ModelSchema,
    selectable: ['id', 'status', 'meta.score'],
    defaultSelect: ['id', 'status'],
  });
}

describe('select', () => {
  /* ---------------------------------- */
  /* Parsing */
  /* ---------------------------------- */

  it('parses select into typed array', () => {
    const { queryParamsSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({ select: 'id,status' });

    expect(parsed.select.fields).toEqual(['id', 'status']);
  });

  it('trims whitespace and ignores empty segments', () => {
    const { queryParamsSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({ select: ' id , status , ' });

    expect(parsed.select.fields).toEqual(['id', 'status']);
  });

  it('supports nested paths (dot notation)', () => {
    const { queryParamsSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({ select: 'id,meta.score' });

    expect(parsed.select.fields).toEqual(['id', 'meta.score']);
  });

  it('expands "*" to all selectable fields', () => {
    const { queryParamsSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({ select: '*' });

    expect(parsed.select.fields).toEqual(['id', 'status', 'meta.score']);
  });

  it('falls back to defaultSelect when select is missing', () => {
    const { queryParamsSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({});

    // defaultSelect: ["*"] expands to full selectable
    expect(parsed.select.fields).toEqual(['id', 'status', 'meta.score']);
  });

  it('falls back to partial defaultSelect when select is missing', () => {
    const { queryParamsSchema } = makeSelectWithPartialDefault();

    const parsed = queryParamsSchema().parse({});

    expect(parsed.select.fields).toEqual(['id', 'status']);
  });

  /* ---------------------------------- */
  /* Rejections */
  /* ---------------------------------- */

  it('rejects empty select (select=)', () => {
    const { queryParamsSchema } = makeSelect();

    expect(() => queryParamsSchema().parse({ select: '' })).toThrow();
  });

  it('rejects unknown fields not in selectable allowlist', () => {
    const { queryParamsSchema } = makeSelect();

    expect(() => queryParamsSchema().parse({ select: 'id,unknownField' })).toThrow();
  });

  it('rejects non-string values for select', () => {
    const { queryParamsSchema } = makeSelect();

    // select must be a string (query params are always strings in HTTP)
    expect(() => queryParamsSchema().parse({ select: 123 })).toThrow();
  });

  /* ---------------------------------- */
  /* Validator schema tests */
  /* ---------------------------------- */

  it('validator: defaultSelect "*" projects to all selectable fields', () => {
    const { queryParamsSchema, validatorSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({});
    const v = validatorSchema(parsed.select);

    // All fields present => valid
    expect(() =>
      v.parse({
        data: [
          {
            id: 1,
            status: 'active',
            createdAt: new Date('2022-01-01T00:00:00Z'),
            meta: { score: 42 },
          },
        ],
      }),
    ).not.toThrow();

    // Missing meta => invalid (meta.score is projected)
    expect(() =>
      v.parse({
        data: [
          {
            id: 1,
            status: 'active',
            createdAt: new Date('2022-01-01T00:00:00Z'),
          },
        ],
      }),
    ).toThrow();
  });

  it('validator: explicit select narrows the expected data shape', () => {
    const { queryParamsSchema, validatorSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({ select: 'id,status' });
    const v = validatorSchema(parsed.select);

    // id + status present => valid
    expect(() =>
      v.parse({
        data: [{ id: 1, status: 'active' }],
      }),
    ).not.toThrow();

    // status missing => invalid
    expect(() =>
      v.parse({
        data: [{ id: 1 }],
      }),
    ).toThrow();
  });

  it('validator: nested path projection works correctly', () => {
    const { queryParamsSchema, validatorSchema } = makeSelect();

    const parsed = queryParamsSchema().parse({ select: 'id,meta.score' });
    const v = validatorSchema(parsed.select);

    // id + meta.score present => valid
    expect(() =>
      v.parse({
        data: [{ id: 1, meta: { score: 42 } }],
      }),
    ).not.toThrow();

    // meta missing => invalid
    expect(() =>
      v.parse({
        data: [{ id: 1 }],
      }),
    ).toThrow();

    // meta.score missing => invalid
    expect(() =>
      v.parse({
        data: [{ id: 1, meta: {} }],
      }),
    ).toThrow();
  });

  it('validator: called without parsed uses defaultSelect', () => {
    const { validatorSchema } = makeSelect();

    const v = validatorSchema();

    // defaultSelect ["*"] => all fields expected
    expect(() =>
      v.parse({
        data: [
          {
            id: 1,
            status: 'active',
            createdAt: new Date('2022-01-01T00:00:00Z'),
            meta: { score: 42 },
          },
        ],
      }),
    ).not.toThrow();
  });

  it('validator: partial defaultSelect projects only those fields', () => {
    const { queryParamsSchema, validatorSchema } = makeSelectWithPartialDefault();

    const parsed = queryParamsSchema().parse({});
    const v = validatorSchema(parsed.select);

    // id + status present => valid
    expect(() =>
      v.parse({
        data: [{ id: 1, status: 'active' }],
      }),
    ).not.toThrow();

    // status missing => invalid
    expect(() =>
      v.parse({
        data: [{ id: 1 }],
      }),
    ).toThrow();
  });

  it('validator: data must be an array', () => {
    const { validatorSchema } = makeSelect();

    const v = validatorSchema();

    expect(() => v.parse({ data: 'not an array' })).toThrow();
    expect(() => v.parse({})).toThrow();
  });

  it('validator: empty data array is valid', () => {
    const { validatorSchema } = makeSelect();

    const v = validatorSchema();

    expect(() => v.parse({ data: [] })).not.toThrow();
  });

  /* ---------------------------------- */
  /* responseSchema tests */
  /* ---------------------------------- */

  it('responseSchema: validates using defaultSelect without parsed params', () => {
    const { responseSchema } = makeSelect();

    // Array => valid
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1, status: 'active', meta: { score: 42 } }],
      }),
    ).not.toThrow();
  });

  it('responseSchema: accepts partial fields (only a subset of selectable)', () => {
    const { responseSchema } = makeSelect();

    // meta.score missing => valid (responseSchema is partial)
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1, status: 'active' }],
      }),
    ).not.toThrow();

    // Only id => also valid
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1 }],
      }),
    ).not.toThrow();
  });

  it('responseSchema: accepts empty data array', () => {
    const { responseSchema } = makeSelect();

    expect(() => responseSchema.parse({ data: [] })).not.toThrow();
  });

  it('responseSchema: accepts full payload that validatorSchema() also accepts', () => {
    const { responseSchema, validatorSchema } = makeSelect();

    const v = validatorSchema();
    const payload = {
      data: [{ id: 1, status: 'active', meta: { score: 42 } }],
    };

    // Both accept the same full payload
    expect(() => responseSchema.parse(payload)).not.toThrow();
    expect(() => v.parse(payload)).not.toThrow();
  });

  it('responseSchema: accepts partial data that validatorSchema() rejects', () => {
    const { responseSchema, validatorSchema } = makeSelect();

    const v = validatorSchema();
    const payload = {
      data: [{ id: 1 }],
    };

    // responseSchema is partial => accepts
    expect(() => responseSchema.parse(payload)).not.toThrow();
    // validatorSchema() uses defaultSelect "*" => requires all fields => rejects
    expect(() => v.parse(payload)).toThrow();
  });

  it('responseSchema: uses all selectable fields as partial regardless of defaultSelect', () => {
    const { responseSchema } = makeSelectWithPartialDefault();

    // id + status present => valid
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1, status: 'active' }],
      }),
    ).not.toThrow();

    // only id => valid (responseSchema is partial)
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1 }],
      }),
    ).not.toThrow();

    // meta.score alone => valid (it's a selectable field)
    expect(() =>
      responseSchema.parse({
        data: [{ meta: { score: 42 } }],
      }),
    ).not.toThrow();
  });

  it('responseSchema: deep partial — nested object fields are also optional', () => {
    const { responseSchema } = makeSelect();

    // meta present but score missing → valid (deep partial makes nested fields optional)
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1, meta: {} }],
      }),
    ).not.toThrow();

    // meta present with score → also valid
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1, meta: { score: 42 } }],
      }),
    ).not.toThrow();
  });

  /* ---------------------------------- */
  /* queryParamsSchema with extra shape  */
  /* ---------------------------------- */

  it('queryParamsSchema(extra): parses extra fields alongside select', () => {
    const { queryParamsSchema } = makeSelect();

    const extended = queryParamsSchema({
      search: z.string().optional(),
      locale: z.enum(['en', 'fr']).default('en'),
    });

    const parsed = extended.parse({ select: 'id,status', search: 'alice', locale: 'fr' });

    expect(parsed.select.fields).toEqual(['id', 'status']);
    expect(parsed.search).toBe('alice');
    expect(parsed.locale).toBe('fr');
  });

  it('queryParamsSchema(extra): applies defaults for extra fields when omitted', () => {
    const { queryParamsSchema } = makeSelect();

    const extended = queryParamsSchema({
      search: z.string().optional(),
      locale: z.enum(['en', 'fr']).default('en'),
    });

    const parsed = extended.parse({});

    expect(parsed.select.fields).toEqual(['id', 'status', 'meta.score']);
    expect(parsed.search).toBeUndefined();
    expect(parsed.locale).toBe('en');
  });

  it('queryParamsSchema(extra): collects errors from both select and extra fields', () => {
    const { queryParamsSchema } = makeSelect();

    const extended = queryParamsSchema({
      search: z.string().min(3),
    });

    expect(() =>
      extended.parse({
        select: 'unknownField',
        search: 'ab',
      }),
    ).toThrow();
  });

  it('queryParamsSchema(extra): preserves select validation with extra fields', () => {
    const { queryParamsSchema } = makeSelect();

    const extended = queryParamsSchema({
      search: z.string().optional(),
    });

    const parsed = extended.parse({
      select: 'id,meta.score',
      search: 'test',
    });

    expect(parsed.select.fields).toEqual(['id', 'meta.score']);
    expect(parsed.search).toBe('test');
  });

  it('queryParamsSchema(extra): runs extra field transforms only once', () => {
    const { queryParamsSchema } = makeSelect();

    const parsed = queryParamsSchema({ count: z.string().transform(Number) }).parse({
      count: '5',
    });

    expect(parsed.count).toBe(5);
  });

  it('queryParamsSchema(extra): does not duplicate extra field issues', () => {
    const { queryParamsSchema } = makeSelect();

    const result = queryParamsSchema({ search: z.string().min(3) }).safeParse({
      select: 'unknownField',
      search: 'ab',
    });

    expect(result.success).toBe(false);
    const paths = result.error?.issues.map((i) => i.path.join('.'));
    expect(paths?.filter((p) => p === 'search')).toHaveLength(1);
    expect(paths?.some((p) => p.startsWith('select'))).toBe(true);
  });

  it('reports an empty resolved select as a Zod issue instead of throwing', () => {
    const { queryParamsSchema } = select({
      dataSchema: z.object({ id: z.number(), name: z.string() }),
      selectable: ['id', 'name'],
      defaultSelect: [],
    });

    const result = queryParamsSchema().safeParse({});

    expect(result.success).toBe(false);
    expect(result.error?.issues.map((i) => i.path)).toContainEqual(['select']);
  });

  describe('decorative fields', () => {
    it('decorativeFields is undefined when no decorative config is set', () => {
      const { queryParamsSchema } = select({
        dataSchema: ModelSchema,
        selectable: ['id', 'status', 'meta.score'],
        defaultSelect: '*',
      });

      const parsed = queryParamsSchema().parse({ select: '*' });

      expect(parsed.select.decorativeFields).toBeUndefined();
    });

    it('decorativeFields is undefined when no decorative field is in the select', () => {
      const { queryParamsSchema } = select({
        dataSchema: ModelSchema,
        selectable: ['id', 'status', 'meta.score'],
        defaultSelect: '*',
        decorative: ['status'],
      });

      const parsed = queryParamsSchema().parse({ select: 'id,meta.score' });

      expect(parsed.select.decorativeFields).toBeUndefined();
    });

    it('includes decorativeFields when decorative fields are selected', () => {
      const { queryParamsSchema } = select({
        dataSchema: ModelSchema,
        selectable: ['id', 'status', 'meta.score'],
        defaultSelect: '*',
        decorative: ['status'],
      });

      const parsed = queryParamsSchema().parse({ select: '*' });

      expect(parsed.select.decorativeFields).toEqual(['status']);
    });

    it('includes only the subset of decorative fields that are actually selected', () => {
      const { queryParamsSchema } = select({
        dataSchema: ModelSchema,
        selectable: ['id', 'status', 'meta.score'],
        defaultSelect: '*',
        decorative: ['status', 'meta.score'],
      });

      const parsed = queryParamsSchema().parse({ select: 'id,status' });

      expect(parsed.select.decorativeFields).toEqual(['status']);
    });

    it('decorativeFields in defaultSelect', () => {
      const { queryParamsSchema } = select({
        dataSchema: ModelSchema,
        selectable: ['id', 'status', 'meta.score'],
        defaultSelect: ['id', 'status'],
        decorative: ['status'],
      });

      const parsed = queryParamsSchema().parse({});

      expect(parsed.select.decorativeFields).toEqual(['status']);
    });
  });
});

/* ---------------------------------- */
/* Discriminated union support       */
/* ---------------------------------- */

describe('select with ZodDiscriminatedUnion', () => {
  const VideoSchema = z.object({
    type: z.literal('video'),
    id: z.number(),
    name: z.string(),
    duration: z.number(),
  });

  const AudioSchema = z.object({
    type: z.literal('audio'),
    id: z.number(),
    name: z.string(),
    bitrate: z.number(),
  });

  const MediaSchema = z.discriminatedUnion('type', [VideoSchema, AudioSchema]);

  function makeUnionSelect(): SelectResult<typeof MediaSchema, 'id' | 'name' | 'type'> {
    return select({
      dataSchema: MediaSchema,
      selectable: ['id', 'name', 'type'],
      defaultSelect: ['id', 'type'],
    });
  }

  it('parses select with a discriminated union dataSchema', () => {
    const { queryParamsSchema } = makeUnionSelect();
    const parsed = queryParamsSchema().parse({ select: 'id,name,type' });
    expect(parsed.select.fields).toEqual(['id', 'name', 'type']);
  });

  it('validates response against discriminated union', () => {
    const { validatorSchema } = makeUnionSelect();
    const schema = validatorSchema({
      fields: ['id', 'name', 'type'],
      responseType: 'one',
    });
    const result = schema.safeParse({ data: [{ id: 1, name: 'test', type: 'video' }] });
    expect(result.success).toBe(true);
  });

  it('builds responseSchema from discriminated union', () => {
    const { responseSchema } = makeUnionSelect();
    const result = responseSchema.safeParse({ data: [{ id: 1 }] });
    expect(result.success).toBe(true);
  });

  it('defaults select with discriminated union', () => {
    const { queryParamsSchema } = makeUnionSelect();
    const parsed = queryParamsSchema().parse({});
    expect(parsed.select.fields).toEqual(['id', 'type']);
  });

  it('rejects select without discriminator field', () => {
    const { queryParamsSchema } = makeUnionSelect();
    const result = queryParamsSchema().safeParse({ select: 'id,name' });
    expect(result.success).toBe(false);
  });

  it('allows select=* with discriminated union', () => {
    const { queryParamsSchema } = makeUnionSelect();
    const parsed = queryParamsSchema().parse({ select: '*' });
    expect(parsed.select.fields).toContain('type');
  });

  it('validatorSchema preserves union structure (accepts option-specific data)', () => {
    const s = select({
      dataSchema: MediaSchema,
      selectable: ['id', 'type', 'duration', 'bitrate'],
      defaultSelect: '*',
    });

    const schema = s.validatorSchema({
      fields: ['id', 'type', 'duration', 'bitrate'],
      responseType: 'many',
    });

    // Video item has duration but no bitrate → valid (matches Video option)
    expect(schema.safeParse({ data: [{ id: 1, type: 'video', duration: 120 }] }).success).toBe(
      true,
    );

    // Audio item has bitrate but no duration → valid (matches Audio option)
    expect(schema.safeParse({ data: [{ id: 2, type: 'audio', bitrate: 320 }] }).success).toBe(true);
  });

  it('responseSchema preserves union structure with partial per option', () => {
    const s = select({
      dataSchema: MediaSchema,
      selectable: ['id', 'type', 'duration', 'bitrate'],
      defaultSelect: '*',
    });

    // Video-like partial → valid
    expect(s.responseSchema.safeParse({ data: [{ type: 'video', duration: 120 }] }).success).toBe(
      true,
    );

    // Audio-like partial → valid
    expect(s.responseSchema.safeParse({ data: [{ type: 'audio', bitrate: 320 }] }).success).toBe(
      true,
    );

    // Partial with only id → valid (matches either option since partial)
    expect(s.responseSchema.safeParse({ data: [{ id: 1 }] }).success).toBe(true);
  });

  it('validatorSchema rejects data that matches no union option', () => {
    const s = select({
      dataSchema: MediaSchema,
      selectable: ['id', 'type', 'duration', 'bitrate'],
      defaultSelect: '*',
    });

    const schema = s.validatorSchema({
      fields: ['id', 'type', 'duration', 'bitrate'],
      responseType: 'many',
    });

    // Object with wrong type value → rejected by both options
    expect(schema.safeParse({ data: [{ id: 1, type: 'unknown', duration: 10 }] }).success).toBe(
      false,
    );
  });
});

/* ---------------------------------------- */
/* Nested discriminated union enforcement  */
/* ---------------------------------------- */

describe('select with nested discriminated union', () => {
  const Codec1 = z.object({ id: z.number(), name: z.string() });
  const Codec2 = z.object({ id: z.number(), title: z.string() });
  const CodecSchema = z.discriminatedUnion('type', [
    Codec1.extend({ type: z.literal('codec1') }),
    Codec2.extend({ type: z.literal('codec2') }),
  ]);

  const VideoWithCodec = z.object({
    type: z.literal('video'),
    id: z.number(),
    duration: z.number(),
    codec: CodecSchema,
  });
  const AudioOnly = z.object({
    type: z.literal('audio'),
    id: z.number(),
    bitrate: z.number(),
  });
  const MediaWithCodec = z.discriminatedUnion('type', [VideoWithCodec, AudioOnly]);

  it('rejects select with codec.id but without codec.type', () => {
    const s = select({
      dataSchema: MediaWithCodec,
      selectable: ['id', 'type', 'duration', 'bitrate', 'codec.id', 'codec.name', 'codec.type'],
      defaultSelect: ['id', 'type'],
    });
    const result = s.queryParamsSchema().safeParse({ select: 'id,type,codec.id' });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues.some((i) => i.message.includes('codec.type'))).toBe(true);
    }
  });

  it('allows select with codec.id and codec.type', () => {
    const s = select({
      dataSchema: MediaWithCodec,
      selectable: ['id', 'type', 'duration', 'bitrate', 'codec.id', 'codec.name', 'codec.type'],
      defaultSelect: ['id', 'type'],
    });
    const parsed = s.queryParamsSchema().parse({ select: 'id,type,codec.id,codec.type' });
    expect(parsed.select.fields).toContain('codec.id');
    expect(parsed.select.fields).toContain('codec.type');
  });

  it('allows select without any codec fields (no nested check triggered)', () => {
    const s = select({
      dataSchema: MediaWithCodec,
      selectable: ['id', 'type', 'duration', 'bitrate', 'codec.id', 'codec.name', 'codec.type'],
      defaultSelect: ['id', 'type'],
    });
    const parsed = s.queryParamsSchema().parse({ select: 'id,type,duration' });
    expect(parsed.select.fields).toEqual(['id', 'type', 'duration']);
  });

  it('allows select=* with nested discriminated union', () => {
    const s = select({
      dataSchema: MediaWithCodec,
      selectable: ['id', 'type', 'duration', 'bitrate', 'codec.id', 'codec.name', 'codec.type'],
      defaultSelect: ['id', 'type'],
    });
    const parsed = s.queryParamsSchema().parse({ select: '*' });
    expect(parsed.select.fields).toContain('codec.type');
  });
});

/* ---------------------------------- */
/* responseType: 'one' support    */
/* ---------------------------------- */

describe('select with responseType object', () => {
  function makeObjectSelect(): SelectResult<typeof ModelSchema, 'id' | 'status' | 'meta.score'> {
    return select({
      dataSchema: ModelSchema,
      selectable: ['id', 'status', 'meta.score'],
      defaultSelect: '*',
      responseType: 'one',
    });
  }

  it('responseSchema: accepts a single object', () => {
    const { responseSchema } = makeObjectSelect();

    expect(() =>
      responseSchema.parse({
        data: { id: 1, status: 'active', meta: { score: 42 } },
      }),
    ).not.toThrow();
  });

  it('responseSchema: rejects an array', () => {
    const { responseSchema } = makeObjectSelect();

    expect(() =>
      responseSchema.parse({
        data: [{ id: 1, status: 'active', meta: { score: 42 } }],
      }),
    ).toThrow();
  });

  it('validatorSchema: validates a single object', () => {
    const { validatorSchema } = makeObjectSelect();

    const v = validatorSchema({ fields: ['id', 'status'], responseType: 'one' });

    expect(() => v.parse({ data: { id: 1, status: 'active' } })).not.toThrow();
  });

  it('validatorSchema: rejects an array', () => {
    const { validatorSchema } = makeObjectSelect();

    const v = validatorSchema({ fields: ['id', 'status'], responseType: 'one' });

    expect(() => v.parse({ data: [{ id: 1, status: 'active' }] })).toThrow();
  });

  it('default responseType is array', () => {
    const { responseSchema } = makeSelect();

    // Array => valid
    expect(() =>
      responseSchema.parse({
        data: [{ id: 1 }],
      }),
    ).not.toThrow();

    // Object => rejected
    expect(() =>
      responseSchema.parse({
        data: { id: 1 },
      }),
    ).toThrow();
  });
});

/* ---------------------------------- */
/* Plain z.union() support            */
/* ---------------------------------- */

describe('select with plain z.union()', () => {
  const SchemaA = z.object({ id: z.number(), name: z.string() });
  const SchemaB = z.object({ id: z.number(), title: z.string() });
  const UnionSchema = z.union([SchemaA, SchemaB]);

  it('parses select with a plain z.union() dataSchema', () => {
    const s = select({
      dataSchema: UnionSchema,
      selectable: ['id', 'name', 'title'],
      defaultSelect: ['id'],
    });
    const parsed = s.queryParamsSchema().parse({ select: 'id,name' });
    expect(parsed.select.fields).toEqual(['id', 'name']);
  });

  it('does not require a discriminator (plain union has none)', () => {
    const s = select({
      dataSchema: UnionSchema,
      selectable: ['id', 'name'],
      defaultSelect: ['id'],
    });
    const parsed = s.queryParamsSchema().parse({ select: 'id' });
    expect(parsed.select.fields).toEqual(['id']);
  });

  it('validatorSchema preserves union structure for plain union', () => {
    const s = select({
      dataSchema: UnionSchema,
      selectable: ['id', 'name', 'title'],
      defaultSelect: '*',
    });

    const schema = s.validatorSchema({ fields: ['id', 'name', 'title'], responseType: 'many' });

    // SchemaA match → valid
    expect(schema.safeParse({ data: [{ id: 1, name: 'test' }] }).success).toBe(true);
    // SchemaB match → valid
    expect(schema.safeParse({ data: [{ id: 2, title: 'test' }] }).success).toBe(true);
  });

  it('responseSchema works with plain union (partial per option)', () => {
    const s = select({
      dataSchema: UnionSchema,
      selectable: ['id', 'name', 'title'],
      defaultSelect: '*',
    });

    expect(s.responseSchema.safeParse({ data: [{ id: 1 }] }).success).toBe(true);
    expect(s.responseSchema.safeParse({ data: [{ name: 'x' }] }).success).toBe(true);
    expect(s.responseSchema.safeParse({ data: [{ title: 'x' }] }).success).toBe(true);
  });
});

/* ---------------------------------- */
/* Helper function unit tests         */
/* ---------------------------------- */

describe('findNestedDiscriminators', () => {
  it('finds a nested discriminated union', () => {
    const CodecSchema = z.discriminatedUnion('type', [
      z.object({ type: z.literal('a'), id: z.number() }),
      z.object({ type: z.literal('b'), id: z.number() }),
    ]);
    const Schema = z.object({ id: z.number(), codec: CodecSchema });

    const result = findNestedDiscriminators(Schema);
    expect(result).toEqual([{ prefix: 'codec', discriminatorPath: 'codec.type' }]);
  });

  it('returns empty array for plain ZodObject without nested unions', () => {
    const result = findNestedDiscriminators(ModelSchema);
    expect(result).toEqual([]);
  });

  it('walks into union options to find nested discriminated unions', () => {
    const InnerUnion = z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('x'), val: z.number() }),
      z.object({ kind: z.literal('y'), val: z.string() }),
    ]);
    const Opt1 = z.object({ type: z.literal('a'), nested: InnerUnion });
    const Opt2 = z.object({ type: z.literal('b'), id: z.number() });
    const TopUnion = z.discriminatedUnion('type', [Opt1, Opt2]);

    const result = findNestedDiscriminators(TopUnion);
    expect(result.some((r) => r.discriminatorPath === 'nested.kind')).toBe(true);
  });
});

describe('resolveToZodObject', () => {
  it('returns the schema directly for a ZodObject', () => {
    const result = resolveToZodObject(ModelSchema);
    expect(result.shape).toBeDefined();
    expect(result.shape.id).toBeDefined();
  });

  it('merges union options into a single ZodObject', () => {
    const A = z.object({ id: z.number(), name: z.string() });
    const B = z.object({ id: z.number(), title: z.string() });
    const result = resolveToZodObject(z.union([A, B]));
    expect(result.shape.id).toBeDefined();
    expect(result.shape.name).toBeDefined();
    expect(result.shape.title).toBeDefined();
  });
});

describe('getZodAtPath', () => {
  it('resolves a simple path', () => {
    const result = getZodAtPath(ModelSchema, 'id');
    expect(result).toBeDefined();
  });

  it('resolves a nested path', () => {
    const result = getZodAtPath(ModelSchema, 'meta.score');
    expect(result).toBeDefined();
  });

  it('throws for invalid path (missing key)', () => {
    expect(() => getZodAtPath(ModelSchema, 'nonexistent')).toThrow(/missing key/);
  });

  it('throws for invalid path (intermediate not ZodObject)', () => {
    expect(() => getZodAtPath(ModelSchema, 'id.nested')).toThrow(/not inside a ZodObject/);
  });
});

describe('projectDataSchema', () => {
  it('projects selected paths into a new ZodObject', () => {
    const result = projectDataSchema(ModelSchema, ['id', 'meta.score']);
    expect(result.shape.id).toBeDefined();
    expect(result.shape.meta).toBeDefined();
  });

  it('skips empty path segments', () => {
    const result = projectDataSchema(ModelSchema, ['id', '']);
    expect(result.shape.id).toBeDefined();
  });
});

describe('projectDataSchemaPreservingUnion', () => {
  it('projects a plain ZodObject', () => {
    const result = projectDataSchemaPreservingUnion(ModelSchema, ['id', 'status']);
    expect(result).toBeDefined();
  });

  it('projects each union option independently', () => {
    const A = z.object({ id: z.number(), name: z.string() });
    const B = z.object({ id: z.number(), title: z.string() });
    const union = z.union([A, B]);

    const result = projectDataSchemaPreservingUnion(union, ['id', 'name', 'title']);
    // Should parse SchemaA-like data
    expect(result.safeParse({ id: 1, name: 'test' }).success).toBe(true);
    // Should parse SchemaB-like data
    expect(result.safeParse({ id: 1, title: 'test' }).success).toBe(true);
  });

  it('applies deep partial when partial option is true', () => {
    const result = projectDataSchemaPreservingUnion(ModelSchema, ['id', 'meta.score'], {
      partial: true,
    });
    // All fields optional in partial mode
    expect(result.safeParse({}).success).toBe(true);
    expect(result.safeParse({ id: 1 }).success).toBe(true);
  });
});

describe('expandSelect', () => {
  it('returns undefined when selectable is empty', () => {
    const result = expandSelect(['id'], { selectable: [], defaultSelect: '*' });
    expect(result).toBeUndefined();
  });

  it('returns undefined when selectable is undefined', () => {
    const result = expandSelect(['id'], { selectable: undefined, defaultSelect: '*' });
    expect(result).toBeUndefined();
  });

  it('expands wildcard to all selectable fields', () => {
    const result = expandSelect(['*'], { selectable: ['id', 'name'], defaultSelect: '*' });
    expect(result).toEqual(['id', 'name']);
  });

  it('filters out fields not in selectable', () => {
    const result = expandSelect(['id', 'unknown'], {
      selectable: ['id', 'name'],
      defaultSelect: '*',
    });
    expect(result).toEqual(['id']);
  });
});

describe('computeSelect', () => {
  it('returns undefined when expandSelect returns undefined', () => {
    const result = computeSelect(['id'], { selectable: [], defaultSelect: '*' });
    expect(result).toBeUndefined();
  });

  it('uses defaultSelect when select is undefined', () => {
    const result = computeSelect(undefined, {
      selectable: ['id', 'name'],
      defaultSelect: ['id'],
    });
    expect(result).toEqual(['id']);
  });

  it('expands defaultSelect="*"', () => {
    const result = computeSelect(undefined, { selectable: ['id', 'name'], defaultSelect: '*' });
    expect(result).toEqual(['id', 'name']);
  });
});

/* ---------------------------------- */
/* Whole-object selection             */
/* ---------------------------------- */

describe('select whole nested objects', () => {
  const ConfigSchema = z.object({
    distribution: z.string(),
    catalog: z.object({
      genres: z.record(z.enum(['action', 'drama']), z.string()),
      audioLocales: z.array(z.string()),
      subtitleLocales: z.array(z.string()),
    }),
    user: z.object({
      preferences: z.object({ defaultLocale: z.string(), theme: z.string() }),
    }),
  });

  const catalog = {
    genres: { action: 'Action', drama: 'Drama' },
    audioLocales: ['fr'],
    subtitleLocales: ['en'],
  };

  it('selects an intermediate object as a whole', () => {
    const s = select({
      dataSchema: ConfigSchema,
      selectable: ['distribution', 'catalog', 'catalog.genres', 'user.preferences'],
      defaultSelect: ['distribution'],
      responseType: 'one',
    });

    const parsed = s.queryParamsSchema().parse({ select: 'catalog' });
    expect(parsed.select.fields).toEqual(['catalog']);

    const validator = s.validatorSchema(parsed.select);
    expect(validator.safeParse({ data: { catalog } }).success).toBe(true);
    // The whole object is required, not just a subset of its fields
    expect(validator.safeParse({ data: { catalog: { genres: catalog.genres } } }).success).toBe(
      false,
    );

    const prefs = s.validatorSchema(
      s.queryParamsSchema().parse({ select: 'user.preferences' }).select,
    );
    expect(
      prefs.safeParse({ data: { user: { preferences: { defaultLocale: 'fr', theme: 'dark' } } } })
        .success,
    ).toBe(true);
  });

  it('lets a parent selection cover its children regardless of order', () => {
    for (const paths of [
      ['catalog', 'catalog.audioLocales'],
      ['catalog.audioLocales', 'catalog'],
    ]) {
      const projected = projectDataSchema(ConfigSchema, paths);
      expect(projected.safeParse({ catalog }).success).toBe(true);
      expect(projected.safeParse({ catalog: { audioLocales: ['fr'] } }).success).toBe(false);
    }
  });

  it('builds the response schema when selectable mixes a parent and its children', () => {
    const s = select({
      dataSchema: ConfigSchema,
      selectable: ['distribution', 'catalog', 'catalog.audioLocales'],
      defaultSelect: ['distribution'],
    });
    expect(s.responseSchema.safeParse({ data: [{ catalog }] }).success).toBe(true);
  });

  it('treats a nested discriminator as selected when its parent object is selected', () => {
    const Schema = z.object({
      id: z.number(),
      codec: z.discriminatedUnion('type', [
        z.object({ type: z.literal('a'), name: z.string() }),
        z.object({ type: z.literal('b'), title: z.string() }),
      ]),
    });
    const s = select({
      dataSchema: Schema,
      selectable: ['id', 'codec', 'codec.type', 'codec.name'],
      defaultSelect: ['id'],
    });

    expect(s.queryParamsSchema().safeParse({ select: 'codec' }).success).toBe(true);
    expect(s.queryParamsSchema().safeParse({ select: 'codec.name' }).success).toBe(false);
  });

  it('selects whole objects in paginate but keeps sort/filter leaf-only', () => {
    const p = paginate({
      paginationType: 'LIMIT_OFFSET',
      dataSchema: ConfigSchema,
      selectable: ['distribution', 'catalog', 'user.preferences.theme'],
      sortable: ['distribution', 'user.preferences.theme'],
      defaultSelect: ['distribution'],
      defaultLimit: 10,
      maxLimit: 100,
    });
    expect(p.queryParamsSchema().parse({ select: 'catalog' }).pagination.select).toEqual([
      'catalog',
    ]);

    paginate({
      paginationType: 'LIMIT_OFFSET',
      dataSchema: ConfigSchema,
      selectable: ['distribution', 'catalog'],
      // @ts-expect-error whole objects are not sortable
      sortable: ['catalog'],
      defaultSelect: ['distribution'],
      defaultLimit: 10,
      maxLimit: 100,
    });
  });
});

/* ---------------------------------- */
/* Nested discriminated unions        */
/* ---------------------------------- */

describe('nested discriminated unions (union of unions)', () => {
  const VideoScheduled = z.object({
    status: z.literal('scheduled'),
    materialType: z.literal('video'),
    uuid: z.string(),
    videoId: z.number(),
    duration: z.number(),
  });
  const AudioScheduled = z.object({
    status: z.literal('scheduled'),
    materialType: z.literal('audio'),
    uuid: z.string(),
    videoId: z.number(),
    bitrate: z.number(),
  });
  const VideoCompleted = z.object({
    status: z.literal('completed'),
    materialType: z.literal('video'),
    uuid: z.string(),
    videoId: z.number(),
    duration: z.number(),
    outputPath: z.string(),
  });
  const AudioCompleted = z.object({
    status: z.literal('completed'),
    materialType: z.literal('audio'),
    uuid: z.string(),
    videoId: z.number(),
    bitrate: z.number(),
    outputPath: z.string(),
  });

  const ScheduledUnion = z.discriminatedUnion('materialType', [VideoScheduled, AudioScheduled]);
  const CompletedUnion = z.discriminatedUnion('materialType', [VideoCompleted, AudioCompleted]);
  const NestedUnion = z.discriminatedUnion('status', [ScheduledUnion, CompletedUnion]);

  describe('collectLeafObjects', () => {
    it('collects all leaf ZodObjects from nested unions', () => {
      const leaves = collectLeafObjects(NestedUnion);
      expect(leaves).toHaveLength(4);
    });

    it('returns single object for ZodObject input', () => {
      const leaves = collectLeafObjects(VideoScheduled);
      expect(leaves).toHaveLength(1);
    });
  });

  describe('resolveToZodObject', () => {
    it('merges all leaf shapes from nested unions', () => {
      const merged = resolveToZodObject(NestedUnion);
      const keys = Object.keys(merged.shape);
      expect(keys).toContain('status');
      expect(keys).toContain('materialType');
      expect(keys).toContain('uuid');
      expect(keys).toContain('videoId');
      expect(keys).toContain('duration');
      expect(keys).toContain('bitrate');
      expect(keys).toContain('outputPath');
    });
  });

  describe('findNestedDiscriminators', () => {
    it('finds both top-level and nested discriminator keys', () => {
      const discs = findNestedDiscriminators(NestedUnion);
      const paths = discs.map((d) => d.discriminatorPath);
      expect(paths).toContain('status');
      expect(paths).toContain('materialType');
    });
  });

  describe('projectDataSchemaPreservingUnion', () => {
    it('preserves nested union structure during projection', () => {
      const projected = projectDataSchemaPreservingUnion(NestedUnion, [
        'status',
        'materialType',
        'uuid',
        'videoId',
      ]);

      expect(
        projected.safeParse({ status: 'scheduled', materialType: 'video', uuid: 'a', videoId: 1 })
          .success,
      ).toBe(true);
      expect(
        projected.safeParse({ status: 'scheduled', materialType: 'audio', uuid: 'b', videoId: 2 })
          .success,
      ).toBe(true);
      expect(
        projected.safeParse({ status: 'completed', materialType: 'video', uuid: 'c', videoId: 3 })
          .success,
      ).toBe(true);
      expect(
        projected.safeParse({ status: 'completed', materialType: 'audio', uuid: 'd', videoId: 4 })
          .success,
      ).toBe(true);
    });

    it('projects only selected paths per leaf', () => {
      const projected = projectDataSchemaPreservingUnion(NestedUnion, [
        'status',
        'materialType',
        'uuid',
        'duration',
      ]);

      expect(
        projected.safeParse({
          status: 'scheduled',
          materialType: 'video',
          uuid: 'a',
          duration: 120,
        }).success,
      ).toBe(true);
      expect(
        projected.safeParse({ status: 'scheduled', materialType: 'audio', uuid: 'b' }).success,
      ).toBe(true);
    });

    it('applies deep partial to nested unions', () => {
      const projected = projectDataSchemaPreservingUnion(
        NestedUnion,
        ['status', 'materialType', 'uuid'],
        { partial: true },
      );

      expect(projected.safeParse({}).success).toBe(true);
      expect(projected.safeParse({ status: 'scheduled' }).success).toBe(true);
    });
  });

  describe('select() with nested unions', () => {
    it('accepts nested discriminated union as dataSchema', () => {
      const s = select({
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId', 'duration', 'bitrate'],
        defaultSelect: ['status', 'materialType', 'uuid'],
      });

      const parsed = s.queryParamsSchema().parse({ select: 'status,materialType,uuid,videoId' });
      expect(parsed.select.fields).toEqual(['status', 'materialType', 'uuid', 'videoId']);
    });

    it('enforces both discriminator keys in select', () => {
      const s = select({
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId'],
        defaultSelect: ['status', 'materialType', 'uuid'],
      });

      const r1 = s.queryParamsSchema().safeParse({ select: 'status,uuid' });
      expect(r1.success).toBe(false);

      const r2 = s.queryParamsSchema().safeParse({ select: 'materialType,uuid' });
      expect(r2.success).toBe(false);

      const r3 = s.queryParamsSchema().safeParse({ select: 'status,materialType,uuid' });
      expect(r3.success).toBe(true);
    });

    it('wildcard select works with nested unions', () => {
      const s = select({
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId'],
        defaultSelect: '*',
      });

      const parsed = s.queryParamsSchema().parse({});
      expect(parsed.select.fields).toEqual(['status', 'materialType', 'uuid', 'videoId']);
    });

    it('validatorSchema validates against nested union structure', () => {
      const s = select({
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId', 'duration', 'bitrate'],
        defaultSelect: ['status', 'materialType', 'uuid'],
      });

      const parsed = s
        .queryParamsSchema()
        .parse({ select: 'status,materialType,uuid,videoId,duration,bitrate' });
      const schema = s.validatorSchema(parsed.select);

      expect(
        schema.safeParse({
          data: [
            { status: 'scheduled', materialType: 'video', uuid: 'a', videoId: 1, duration: 120 },
          ],
        }).success,
      ).toBe(true);

      expect(
        schema.safeParse({
          data: [
            {
              status: 'completed',
              materialType: 'audio',
              uuid: 'b',
              videoId: 2,
              bitrate: 320,
              outputPath: 'path',
            },
          ],
        }).success,
      ).toBe(true);
    });

    it('responseSchema works with nested unions (partial)', () => {
      const s = select({
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId'],
        defaultSelect: '*',
      });

      expect(s.responseSchema.safeParse({ data: [{ status: 'scheduled' }] }).success).toBe(true);
      expect(s.responseSchema.safeParse({ data: [{ uuid: 'x' }] }).success).toBe(true);
    });
  });

  describe('paginate() with nested unions', () => {
    it('accepts nested discriminated union as dataSchema', () => {
      const p = paginate({
        paginationType: 'LIMIT_OFFSET',
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId'],
        defaultSelect: ['status', 'materialType', 'uuid'],
        defaultLimit: 20,
        maxLimit: 100,
      });

      const parsed = p.queryParamsSchema().parse({
        select: 'status,materialType,uuid,videoId',
        limit: '10',
      });
      expect(parsed.pagination.select).toEqual(['status', 'materialType', 'uuid', 'videoId']);
    });

    it('enforces nested discriminator keys in paginate select', () => {
      const p = paginate({
        paginationType: 'LIMIT_OFFSET',
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId'],
        defaultSelect: ['status', 'materialType', 'uuid'],
        defaultLimit: 20,
        maxLimit: 100,
      });

      const r = p.queryParamsSchema().safeParse({ select: 'status,uuid', limit: '10' });
      expect(r.success).toBe(false);
    });

    it('responseSchema validates with nested union', () => {
      const p = paginate({
        paginationType: 'LIMIT_OFFSET',
        dataSchema: NestedUnion,
        selectable: ['status', 'materialType', 'uuid', 'videoId'],
        defaultSelect: '*',
        defaultLimit: 20,
        maxLimit: 100,
      });

      expect(
        p.responseSchema.safeParse({
          data: [{ status: 'scheduled', materialType: 'video' }],
          pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
        }).success,
      ).toBe(true);
    });
  });
});

/* ---------------------------------- */
/* Array element path support          */
/* ---------------------------------- */

describe('array element path support', () => {
  const ArraySchema = z.object({
    id: z.number(),
    tags: z.array(
      z.object({
        name: z.string(),
        color: z.string(),
        meta: z.object({ score: z.number() }),
      }),
    ),
    versions: z.array(z.object({ version: z.number(), label: z.string() })).optional(),
  });

  describe('getZodAtPath through arrays', () => {
    it('resolves a field inside an array element', () => {
      const schema = getZodAtPath(ArraySchema, 'tags.name');
      expect(schema).toBeDefined();
      expect(schema.safeParse('hello').success).toBe(true);
    });

    it('resolves a nested field inside an array element', () => {
      const schema = getZodAtPath(ArraySchema, 'tags.meta.score');
      expect(schema).toBeDefined();
      expect(schema.safeParse(42).success).toBe(true);
    });

    it('resolves a field inside an optional array element', () => {
      const schema = getZodAtPath(ArraySchema, 'versions.version');
      expect(schema).toBeDefined();
      expect(schema.safeParse(1).success).toBe(true);
    });

    it('returns the array schema when the path ends at the array', () => {
      const schema = getZodAtPath(ArraySchema, 'tags');
      expect(schema.safeParse([{ name: 'a', color: 'b', meta: { score: 1 } }]).success).toBe(true);
    });
  });

  describe('projectDataSchema with array paths', () => {
    it('projects fields inside array elements, wrapping result in z.array()', () => {
      const projected = projectDataSchema(ArraySchema, ['id', 'tags.name', 'tags.color']);
      const result = projected.safeParse({ id: 1, tags: [{ name: 'a', color: 'red' }] });
      expect(result.success).toBe(true);
    });

    it('projects nested fields inside array elements', () => {
      const projected = projectDataSchema(ArraySchema, ['id', 'tags.meta.score']);
      const result = projected.safeParse({ id: 1, tags: [{ meta: { score: 5 } }] });
      expect(result.success).toBe(true);
    });

    it('projects optional array element fields, preserving optionality', () => {
      const projected = projectDataSchema(ArraySchema, ['id', 'versions.version']);
      expect(projected.safeParse({ id: 1 }).success).toBe(true);
      expect(projected.safeParse({ id: 1, versions: [{ version: 2 }] }).success).toBe(true);
    });

    it('rejects invalid data inside projected array', () => {
      const projected = projectDataSchema(ArraySchema, ['id', 'tags.name']);
      expect(projected.safeParse({ id: 1, tags: [{ name: 123 }] }).success).toBe(false);
    });
  });

  describe('select() with array element paths', () => {
    it('parses select with array element fields', () => {
      const s = select({
        dataSchema: ArraySchema,
        selectable: ['id', 'tags.name', 'tags.color', 'tags.meta.score'] as const,
        defaultSelect: ['id', 'tags.name'],
      });
      const parsed = s.queryParamsSchema().parse({ select: 'id,tags.name,tags.color' });
      expect(parsed.select.fields).toEqual(['id', 'tags.name', 'tags.color']);
    });

    it('validatorSchema produces a schema that validates array element projections', () => {
      const s = select({
        dataSchema: ArraySchema,
        selectable: ['id', 'tags.name', 'tags.meta.score'] as const,
        defaultSelect: ['id', 'tags.name'],
      });
      const parsed = s.queryParamsSchema().parse({ select: 'id,tags.meta.score' });
      const schema = s.validatorSchema(parsed.select);
      expect(schema.safeParse({ data: [{ id: 1, tags: [{ meta: { score: 5 } }] }] }).success).toBe(
        true,
      );
    });
  });

  describe('paginate() with array element paths', () => {
    it('parses and validates array element fields', () => {
      const p = paginate({
        dataSchema: ArraySchema,
        paginationType: 'LIMIT_OFFSET',
        selectable: ['id', 'tags.name', 'tags.color', 'tags.meta.score'] as const,
        defaultSelect: ['id', 'tags.name'],
        defaultLimit: 20,
        maxLimit: 100,
      });
      const parsed = p.queryParamsSchema().parse({ select: 'id,tags.name,tags.meta.score' });
      expect(parsed.pagination.select).toEqual(['id', 'tags.name', 'tags.meta.score']);

      const vSchema = p.validatorSchema(parsed.pagination);
      expect(vSchema).toBeDefined();
    });
  });

  describe('union + array element paths', () => {
    const UnionArraySchema = z.discriminatedUnion('type', [
      z.object({
        type: z.literal('A'),
        items: z.array(z.object({ name: z.string(), value: z.number() })),
      }),
      z.object({
        type: z.literal('B'),
        items: z.array(z.object({ name: z.string(), label: z.string() })),
      }),
    ]);

    it('projects array element paths across union variants', () => {
      const s = select({
        dataSchema: UnionArraySchema,
        selectable: ['type', 'items.name'] as const,
        defaultSelect: ['type', 'items.name'],
      });
      const parsed = s.queryParamsSchema().parse({});
      expect(parsed.select.fields).toEqual(['type', 'items.name']);

      const schema = s.validatorSchema(parsed.select);
      expect(schema).toBeDefined();
    });

    it('projectDataSchemaPreservingUnion handles array element paths', () => {
      const projected = projectDataSchemaPreservingUnion(UnionArraySchema, ['type', 'items.name']);
      expect(projected).toBeDefined();
      expect(projected.safeParse({ type: 'A', items: [{ name: 'hello' }] }).success).toBe(true);
    });
  });

  describe('discriminatedUnion inside array field', () => {
    const BaseOutput = z.object({
      quality: z.string(),
      format: z.string(),
    });

    const ExtendedOutput = BaseOutput.extend({
      bandwidth: z.number(),
      outputPath: z.string(),
    });

    const ParentSchema = z.discriminatedUnion('materialType', [
      z.object({
        materialType: z.literal('VIDEO'),
        outputVideos: z
          .discriminatedUnion('status', [
            BaseOutput.extend({
              status: z.enum(['PREPARED', 'TRANSCODING']),
            }),
            ExtendedOutput.extend({
              status: z.literal('TRANSCODED'),
            }),
          ])
          .array(),
      }),
      z.object({
        materialType: z.literal('AUDIO'),
        outputAudios: z.object({ locale: z.string() }).array(),
      }),
    ]);

    it('getZodAtPath resolves paths through discriminatedUnion.array()', () => {
      const schema = getZodAtPath(ParentSchema, 'outputVideos.quality');
      expect(schema).toBeDefined();
    });

    it('projectDataSchema projects paths through discriminatedUnion.array()', () => {
      const projected = projectDataSchema(ParentSchema, [
        'materialType',
        'outputVideos.quality',
        'outputVideos.format',
      ]);
      expect(projected).toBeDefined();
      const result = projected.safeParse({
        materialType: 'VIDEO',
        outputVideos: [{ quality: 'HD', format: 'HLS' }],
      });
      expect(result.success).toBe(true);
    });

    it('select().validatorSchema returns schema for discriminatedUnion.array() fields', () => {
      const s = select({
        dataSchema: ParentSchema,
        selectable: [
          'materialType',
          'outputVideos.quality',
          'outputVideos.format',
          'outputAudios.locale',
        ] as const,
        defaultSelect: '*',
      });
      const parsed = s
        .queryParamsSchema()
        .parse({ select: 'materialType,outputVideos.quality,outputVideos.format' });
      const vSchema = s.validatorSchema(parsed.select);
      expect(vSchema).toBeDefined();

      const result = vSchema.safeParse({
        data: [
          {
            materialType: 'VIDEO',
            outputVideos: [{ quality: 'HD', format: 'HLS' }],
          },
        ],
      });
      expect(result.success).toBe(true);
    });
  });

  /* ------------------------------------------------------------------ */
  /* Nested union/discriminatedUnion inside array: variant preservation  */
  /* ------------------------------------------------------------------ */

  describe('nested union inside array preserves variants', () => {
    const OutputBase = z.object({ quality: z.string(), format: z.string() });
    const OutputExtended = OutputBase.extend({ bandwidth: z.number(), outputPath: z.string() });

    /* --- z.union --- */
    const UnionInArraySchema = z.object({
      name: z.string(),
      outputs: z
        .union([
          OutputBase.extend({ status: z.literal('prepared') }),
          OutputExtended.extend({ status: z.literal('transcoded') }),
        ])
        .array(),
    });

    /* --- z.discriminatedUnion --- */
    const DiscUnionInArraySchema = z.object({
      name: z.string(),
      outputs: z
        .discriminatedUnion('status', [
          OutputBase.extend({ status: z.literal('prepared') }),
          OutputExtended.extend({ status: z.literal('transcoded') }),
        ])
        .array(),
    });

    /* --- top-level union with nested union arrays --- */
    const TopLevelUnionSchema = z.discriminatedUnion('kind', [
      z.object({
        kind: z.literal('video'),
        outputs: z
          .union([
            OutputBase.extend({ status: z.literal('prepared') }),
            OutputExtended.extend({ status: z.literal('transcoded') }),
          ])
          .array(),
      }),
      z.object({
        kind: z.literal('audio'),
        tracks: z.object({ locale: z.string() }).array(),
      }),
    ]);

    describe('projectDataSchema with z.union inside array', () => {
      it('preserves union variants when projecting sub-fields', () => {
        const projected = projectDataSchema(UnionInArraySchema, [
          'name',
          'outputs.status',
          'outputs.quality',
          'outputs.format',
        ]);

        // The "prepared" variant has only quality + format + status
        expect(
          projected.safeParse({
            name: 'test',
            outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }],
          }).success,
        ).toBe(true);

        // The "transcoded" variant has extra bandwidth + outputPath
        expect(
          projected.safeParse({
            name: 'test',
            outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }],
          }).success,
        ).toBe(true);
      });
    });

    describe('projectDataSchema with z.discriminatedUnion inside array', () => {
      it('preserves discriminated union variants when projecting sub-fields', () => {
        const projected = projectDataSchema(DiscUnionInArraySchema, [
          'name',
          'outputs.status',
          'outputs.quality',
          'outputs.format',
        ]);

        expect(
          projected.safeParse({
            name: 'test',
            outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }],
          }).success,
        ).toBe(true);

        expect(
          projected.safeParse({
            name: 'test',
            outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }],
          }).success,
        ).toBe(true);
      });
    });

    describe('select() preserves nested union variants in validatorSchema', () => {
      it('z.union inside array', () => {
        const s = select({
          dataSchema: UnionInArraySchema,
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
        });
        const parsed = s.queryParamsSchema().parse({});
        const vSchema = s.validatorSchema(parsed.select);

        expect(
          vSchema.safeParse({
            data: [{ name: 'a', outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }] }],
          }).success,
        ).toBe(true);

        expect(
          vSchema.safeParse({
            data: [
              { name: 'a', outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }] },
            ],
          }).success,
        ).toBe(true);
      });

      it('z.discriminatedUnion inside array', () => {
        const s = select({
          dataSchema: DiscUnionInArraySchema,
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
        });
        const parsed = s.queryParamsSchema().parse({});
        const vSchema = s.validatorSchema(parsed.select);

        expect(
          vSchema.safeParse({
            data: [{ name: 'a', outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }] }],
          }).success,
        ).toBe(true);

        expect(
          vSchema.safeParse({
            data: [
              { name: 'a', outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }] },
            ],
          }).success,
        ).toBe(true);
      });
    });

    describe('select() with top-level union + nested union array', () => {
      it('preserves nested union variants inside each top-level variant', () => {
        const s = select({
          dataSchema: TopLevelUnionSchema,
          selectable: [
            'kind',
            'outputs.status',
            'outputs.quality',
            'outputs.format',
            'tracks.locale',
          ] as const,
          defaultSelect: '*',
        });
        const parsed = s.queryParamsSchema().parse({});
        const vSchema = s.validatorSchema(parsed.select);

        // Video variant with mixed output statuses
        expect(
          vSchema.safeParse({
            data: [
              {
                kind: 'video',
                outputs: [
                  { status: 'prepared', quality: 'HD', format: 'HLS' },
                  { status: 'transcoded', quality: 'SD', format: 'DASH' },
                ],
              },
            ],
          }).success,
        ).toBe(true);

        // Audio variant
        expect(
          vSchema.safeParse({
            data: [{ kind: 'audio', tracks: [{ locale: 'en' }] }],
          }).success,
        ).toBe(true);
      });
    });

    describe('paginate() preserves nested union variants', () => {
      it('z.union inside array with LIMIT_OFFSET', () => {
        const p = paginate({
          paginationType: 'LIMIT_OFFSET',
          dataSchema: UnionInArraySchema,
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
          defaultLimit: 20,
          maxLimit: 100,
        });
        const parsed = p.queryParamsSchema().parse({});
        const vSchema = p.validatorSchema(parsed.pagination);

        expect(
          vSchema.safeParse({
            data: [{ name: 'a', outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }] }],
            pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
          }).success,
        ).toBe(true);

        expect(
          vSchema.safeParse({
            data: [
              { name: 'a', outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }] },
            ],
            pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
          }).success,
        ).toBe(true);
      });

      it('z.discriminatedUnion inside array with CURSOR', () => {
        const p = paginate({
          paginationType: 'CURSOR',
          dataSchema: DiscUnionInArraySchema,
          cursorProperty: 'name',
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
          defaultLimit: 10,
          maxLimit: 50,
        });
        const parsed = p.queryParamsSchema().parse({});
        const vSchema = p.validatorSchema(parsed.pagination);

        expect(
          vSchema.safeParse({
            data: [{ name: 'a', outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }] }],
            pagination: { itemsPerPage: 10, cursor: 'a' },
          }).success,
        ).toBe(true);

        expect(
          vSchema.safeParse({
            data: [
              { name: 'a', outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }] },
            ],
            pagination: { itemsPerPage: 10, cursor: 'a' },
          }).success,
        ).toBe(true);
      });

      it('top-level union + nested union array with LIMIT_OFFSET', () => {
        const p = paginate({
          paginationType: 'LIMIT_OFFSET',
          dataSchema: TopLevelUnionSchema,
          selectable: [
            'kind',
            'outputs.status',
            'outputs.quality',
            'outputs.format',
            'tracks.locale',
          ] as const,
          defaultSelect: '*',
          defaultLimit: 20,
          maxLimit: 100,
        });
        const parsed = p.queryParamsSchema().parse({});
        const vSchema = p.validatorSchema(parsed.pagination);

        expect(
          vSchema.safeParse({
            data: [
              {
                kind: 'video',
                outputs: [
                  { status: 'prepared', quality: 'HD', format: 'HLS' },
                  { status: 'transcoded', quality: 'SD', format: 'DASH' },
                ],
              },
            ],
            pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
          }).success,
        ).toBe(true);
      });
    });

    describe('responseSchema preserves nested union variants', () => {
      it('z.union inside array — responseSchema validates both variants', () => {
        const s = select({
          dataSchema: UnionInArraySchema,
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
        });

        // "prepared" variant
        expect(
          s.responseSchema.safeParse({
            data: [{ name: 'a', outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }] }],
          }).success,
        ).toBe(true);

        // "transcoded" variant
        expect(
          s.responseSchema.safeParse({
            data: [
              { name: 'a', outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }] },
            ],
          }).success,
        ).toBe(true);

        // mixed variants in one array
        expect(
          s.responseSchema.safeParse({
            data: [
              {
                name: 'a',
                outputs: [
                  { status: 'prepared', quality: 'HD', format: 'HLS' },
                  { status: 'transcoded', quality: 'SD', format: 'DASH' },
                ],
              },
            ],
          }).success,
        ).toBe(true);
      });

      it('z.discriminatedUnion inside array — responseSchema validates both variants', () => {
        const s = select({
          dataSchema: DiscUnionInArraySchema,
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
        });

        expect(
          s.responseSchema.safeParse({
            data: [{ name: 'a', outputs: [{ status: 'prepared', quality: 'HD', format: 'HLS' }] }],
          }).success,
        ).toBe(true);

        expect(
          s.responseSchema.safeParse({
            data: [
              { name: 'a', outputs: [{ status: 'transcoded', quality: 'HD', format: 'HLS' }] },
            ],
          }).success,
        ).toBe(true);
      });

      it('top-level union + nested union array — responseSchema validates all variants', () => {
        const s = select({
          dataSchema: TopLevelUnionSchema,
          selectable: [
            'kind',
            'outputs.status',
            'outputs.quality',
            'outputs.format',
            'tracks.locale',
          ] as const,
          defaultSelect: '*',
        });

        // Video variant with mixed output statuses
        expect(
          s.responseSchema.safeParse({
            data: [
              {
                kind: 'video',
                outputs: [
                  { status: 'prepared', quality: 'HD', format: 'HLS' },
                  { status: 'transcoded', quality: 'SD', format: 'DASH' },
                ],
              },
            ],
          }).success,
        ).toBe(true);

        // Audio variant
        expect(
          s.responseSchema.safeParse({
            data: [{ kind: 'audio', tracks: [{ locale: 'en' }] }],
          }).success,
        ).toBe(true);
      });

      it('responseSchema internal structure has union inside array, not a flat merge', () => {
        const s = select({
          dataSchema: UnionInArraySchema,
          selectable: ['name', 'outputs.status', 'outputs.quality', 'outputs.format'] as const,
          defaultSelect: '*',
        });

        // Verify via JSON Schema that outputs array items use anyOf (union), not a flat object merge
        const jsonSchema = z.toJSONSchema(s.responseSchema);
        expectObj(jsonSchema.properties);
        const properties = jsonSchema.properties;
        expectObj(properties.data);
        const data = properties.data;
        expectObj(data.items);
        const items = data.items;
        expectObj(items.properties);
        const itemProps = items.properties;
        expectObj(itemProps.outputs);
        const outputs = itemProps.outputs;
        expectObj(outputs.items);
        const outputItems = outputs.items;

        // The array element must be an anyOf with 2 options, NOT a flat object
        expectArray(outputItems.anyOf);
        expect(outputItems.anyOf.length).toBe(2);
      });

      it('top-level union — responseSchema has union inside outputs array for each variant', () => {
        const s = select({
          dataSchema: TopLevelUnionSchema,
          selectable: [
            'kind',
            'outputs.status',
            'outputs.quality',
            'outputs.format',
            'tracks.locale',
          ] as const,
          defaultSelect: '*',
        });

        // Verify via JSON Schema
        const jsonSchema = z.toJSONSchema(s.responseSchema);
        expectObj(jsonSchema.properties);
        const properties = jsonSchema.properties;
        expectObj(properties.data);
        const data = properties.data;
        expectObj(data.items);
        const items = data.items;

        // Top-level: data items should be anyOf with 2 variants
        expectArray(items.anyOf);
        const topLevelAnyOf = items.anyOf;
        expect(topLevelAnyOf.length).toBe(2);

        // Find the "video" variant (has "outputs" property)
        const videoVariant = topLevelAnyOf.find(
          (opt: unknown) => isObj(opt) && isObj(opt.properties) && 'outputs' in opt.properties,
        );
        expectObj(videoVariant);
        expectObj(videoVariant.properties);
        const videoProps = videoVariant.properties;
        expectObj(videoProps.outputs);
        const outputs = videoProps.outputs;
        expectObj(outputs.items);
        const outputItems = outputs.items;

        // The nested array element must be an anyOf with 2 options
        expectArray(outputItems.anyOf);
        expect(outputItems.anyOf.length).toBe(2);
      });
    });
  });
});

/* ------------------------------------------------------------------ */
/* deepPartial through arrays / wrappers + nullable projection         */
/* ------------------------------------------------------------------ */

describe('responseSchema deep partial and nullable projection', () => {
  const Item = z.object({ id: z.number(), label: z.string() });
  const Data = z.object({
    name: z.string(),
    opt: z.object({ a: z.string(), b: z.string() }).optional(),
    nul: z.object({ a: z.string(), b: z.string() }).nullable(),
    nsh: z.object({ a: z.string(), b: z.string() }).nullish(),
    items: Item.array(),
    optItems: Item.array().optional(),
    nulItems: Item.array().nullable(),
    nested: z.object({ list: Item.array() }),
    matrix: Item.array().array(),
    tags: z.string().array(),
  });
  const selectable = [
    'name',
    'opt.a',
    'opt.b',
    'nul.a',
    'nul.b',
    'nsh.a',
    'nsh.b',
    'items.id',
    'items.label',
    'optItems.id',
    'optItems.label',
    'nulItems.id',
    'nulItems.label',
    'nested.list.id',
    'nested.list.label',
    'matrix.id',
    'matrix.label',
    'tags',
  ] as const;

  const { responseSchema, validatorSchema, queryParamsSchema } = select({
    dataSchema: Data,
    responseType: 'one',
    selectable: [...selectable],
    defaultSelect: ['name'],
  });
  const ok = (data: unknown): boolean => responseSchema.safeParse({ data }).success;
  const v = (s: string, data: unknown): boolean =>
    validatorSchema(queryParamsSchema().parse({ select: s }).select).safeParse({ data }).success;

  describe('responseSchema accepts any subset of the selectable fields', () => {
    it.each([
      ['optional object', { opt: { a: 'x' } }],
      ['nullable object', { nul: { a: 'x' } }],
      ['nullable object set to null', { nul: null }],
      ['nullish object', { nsh: { a: 'x' } }],
      ['nullish object set to null', { nsh: null }],
      ['array of objects', { items: [{ id: 1 }] }],
      ['optional array of objects', { optItems: [{ id: 1 }] }],
      ['nullable array of objects', { nulItems: [{ id: 1 }] }],
      ['nullable array set to null', { nulItems: null }],
      ['array nested in an object', { nested: { list: [{ id: 1 }] } }],
      ['array of arrays', { matrix: [[{ id: 1 }]] }],
      ['full items', { items: [{ id: 1, label: 'a' }] }],
      ['array of primitives', { tags: ['a'] }],
      ['missing nullable field', { nul: undefined }],
      ['empty object', {}],
    ])('%s', (label, data) => {
      expect(ok(data), label).toBe(true);
    });

    it.each([
      ['wrong primitive in array', { tags: [1] }],
      ['wrong leaf type in array element', { items: [{ id: 'x' }] }],
      ['wrong leaf type in array of arrays', { matrix: [[{ id: 'x' }]] }],
      ['null for a non-nullable array', { items: null }],
      ['null for a non-nullable object', { opt: null }],
      ['flat array for an array of arrays', { matrix: [{ id: 1 }] }],
    ])('still rejects %s', (label, data) => {
      expect(ok(data), label).toBe(false);
    });
  });

  describe('validatorSchema keeps the nullability of nested paths', () => {
    it('accepts null for a nullable object when one of its children is selected', () => {
      expect(v('nul.a', { nul: null })).toBe(true);
      expect(v('nul.a', { nul: { a: 'x' } })).toBe(true);
      expect(v('nul.a', { nul: {} })).toBe(false);
    });

    it('accepts null and undefined for a nullish object', () => {
      expect(v('nsh.a', { nsh: null })).toBe(true);
      expect(v('nsh.a', {})).toBe(true);
    });

    it('accepts null for a nullable array of objects', () => {
      expect(v('nulItems.id', { nulItems: null })).toBe(true);
      expect(v('nulItems.id', { nulItems: [{ id: 1 }] })).toBe(true);
    });

    it('stays strict for non-nullable paths', () => {
      expect(v('items.id', { items: null })).toBe(false);
      expect(v('items.id', { items: [{}] })).toBe(false);
      expect(v('opt.a', { opt: null })).toBe(false);
      expect(v('opt.a', {})).toBe(true);
    });

    it('preserves nesting depth of arrays of arrays', () => {
      expect(v('matrix.id', { matrix: [[{ id: 1 }]] })).toBe(true);
      expect(v('matrix.id', { matrix: [{ id: 1 }] })).toBe(false);
    });
  });

  describe('unions inside fields', () => {
    const Base = z.object({ quality: z.string(), format: z.string() });
    const UnionData = z.object({
      name: z.string(),
      outputs: z
        .discriminatedUnion('status', [
          Base.extend({ status: z.literal('prepared') }),
          Base.extend({ status: z.literal('transcoded'), bandwidth: z.number() }),
        ])
        .array(),
      media: z
        .union([
          z.object({ kind: z.literal('video'), duration: z.number() }),
          z.object({ kind: z.literal('audio'), bitrate: z.number() }),
        ])
        .nullable(),
    });
    const s = select({
      dataSchema: UnionData,
      responseType: 'one',
      selectable: [
        'name',
        'outputs.status',
        'outputs.quality',
        'outputs.bandwidth',
        'media.kind',
        'media.duration',
        'media.bitrate',
      ],
      defaultSelect: '*',
    });
    const okU = (data: unknown): boolean => s.responseSchema.safeParse({ data }).success;
    const vU = (sel: string, data: unknown): boolean =>
      s.validatorSchema(s.queryParamsSchema().parse({ select: sel }).select).safeParse({ data })
        .success;

    it('partials each option of a union inside an array', () => {
      expect(okU({ outputs: [{ quality: 'HD' }] })).toBe(true);
      expect(okU({ outputs: [{ status: 'transcoded', bandwidth: 3 }] })).toBe(true);
      expect(okU({ outputs: [{ quality: 1 }] })).toBe(false);
    });

    it('partials a nullable union and keeps it nullable', () => {
      expect(okU({ media: { duration: 3 } })).toBe(true);
      expect(okU({ media: null })).toBe(true);
      expect(okU({ media: { kind: 'video', duration: 'x' } })).toBe(false);
    });

    it('validatorSchema accepts null for a nullable union path', () => {
      expect(vU('media.kind', { media: null })).toBe(true);
      expect(vU('media.kind', { media: { kind: 'video' } })).toBe(true);
      expect(vU('media.kind', { media: {} })).toBe(false);
    });
  });

  describe('metadata', () => {
    it('keeps descriptions of rebuilt fields in the JSON schema', () => {
      const Described = z.object({
        products: z
          .object({ id: z.number().meta({ description: 'Product ID' }), name: z.string() })
          .array()
          .meta({ description: 'Products' }),
        owner: z.object({ id: z.number() }).nullable().meta({ description: 'Owner' }),
      });
      const d = select({
        dataSchema: Described,
        responseType: 'one',
        selectable: ['products.id', 'products.name', 'owner.id'],
        defaultSelect: '*',
      });
      const json = JSON.stringify(z.toJSONSchema(d.responseSchema));
      expect(json).toContain('"Product ID"');
      expect(json).toContain('"Products"');
      expect(json).toContain('"Owner"');
    });
  });
});

describe('select queryParamsSchema with an extra shape', () => {
  it('reports errors from both the extra fields and select', () => {
    const s = select({
      dataSchema: z.object({ id: z.number(), name: z.string(), secret: z.string() }),
      selectable: ['id', 'name'],
      defaultSelect: ['id'],
    });
    const result = s
      .queryParamsSchema({ locale: z.enum(['en', 'fr']) })
      .safeParse({ select: 'secret', locale: 'de' });
    const paths = result.error?.issues.map((issue) => issue.path[0]) ?? [];
    expect(paths).toContain('locale');
    expect(paths).toContain('select');
  });
});

describe('select runtime config', () => {
  it('exposes the config with defaults filled in', () => {
    const dataSchema = z.object({ id: z.number(), name: z.string() });
    const s = select({ dataSchema, selectable: ['id', 'name'], defaultSelect: ['id'] });

    expect(s.config).toEqual({
      dataSchema,
      selectable: ['id', 'name'],
      decorative: [],
      defaultSelect: ['id'],
      responseType: 'many',
    });
  });

  it('keeps decorative fields and the response type', () => {
    const s = select({
      dataSchema: z.object({ id: z.number(), image: z.string() }),
      selectable: ['id', 'image'],
      decorative: ['image'],
      defaultSelect: '*',
      responseType: 'one',
    });

    expect(s.config.decorative).toEqual(['image']);
    expect(s.config.defaultSelect).toBe('*');
    expect(s.config.responseType).toBe('one');
  });
});
