import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { paginate } from '../main';
import {
  buildPaginateCases,
  expectedCondition,
  fieldTypesAt,
  filterValuesForField,
  listAllDiscriminatedUnions,
  listDiscriminators,
  listDtoLeafPaths,
  projectItem,
  readPathValues,
  sampleFromSchema,
  sampleItemsFromDto,
  STRING_FORMAT_SAMPLES,
} from './index';

const FORMAT_SCHEMAS: Record<string, z.ZodType> = {
  email: z.email(),
  url: z.url(),
  uuid: z.uuid(),
  guid: z.guid(),
  // eslint-disable-next-line @typescript-eslint/no-deprecated -- still in use in DTOs
  cuid: z.cuid(),
  cuid2: z.cuid2(),
  ulid: z.ulid(),
  nanoid: z.nanoid(),
  xid: z.xid(),
  ksuid: z.ksuid(),
  datetime: z.iso.datetime(),
  date: z.iso.date(),
  time: z.iso.time(),
  duration: z.iso.duration(),
  ipv4: z.ipv4(),
  ipv6: z.ipv6(),
  cidrv4: z.cidrv4(),
  cidrv6: z.cidrv6(),
  base64: z.base64(),
  base64url: z.base64url(),
  e164: z.e164(),
  emoji: z.emoji(),
  hostname: z.hostname(),
  hex: z.hex(),
  jwt: z.jwt(),
  mac: z.mac(),
};

describe('sampleFromSchema', () => {
  it('has a valid sample for every string format', () => {
    expect(Object.keys(STRING_FORMAT_SAMPLES).sort()).toEqual(Object.keys(FORMAT_SCHEMAS).sort());
    for (const [format, schema] of Object.entries(FORMAT_SCHEMAS)) {
      expect(schema.safeParse(sampleFromSchema(schema)).success, format).toBe(true);
    }
  });

  it.each([
    ['uuid versions', z.uuidv7()],
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- the check style is still common
    ['uuid check', z.string().uuid()],
    // eslint-disable-next-line @typescript-eslint/no-deprecated -- the check style is still common
    ['email check', z.string().email()],
    ['min length', z.string().min(12)],
    ['max length', z.string().max(3)],
    ['exact length', z.string().length(2)],
    ['affixes', z.string().startsWith('ab').endsWith('yz').includes('mm').min(10)],
    ['uppercase', z.string().uppercase()],
    ['positive int', z.int().positive()],
    ['bounds', z.number().gt(100).lt(101)],
    ['multipleOf', z.number().min(7).multipleOf(5)],
    ['negative', z.number().negative()],
    ['bigint', z.bigint().min(10n)],
    ['date bounds', z.date().min(new Date('2030-01-01'))],
    ['array length', z.array(z.number()).min(3)],
    ['tuple', z.tuple([z.string(), z.number()])],
    ['intersection', z.intersection(z.object({ a: z.string() }), z.object({ b: z.number() }))],
    ['record', z.record(z.string(), z.number())],
    ['default', z.string().min(4).default('abcd')],
    ['lazy', z.lazy(() => z.object({ id: z.number() }))],
    ['pipe', z.string().pipe(z.string().min(2))],
    ['nullable enum', z.enum(['x', 'y']).nullable()],
  ])('honors %s', (name, schema) => {
    expect(schema.safeParse(sampleFromSchema(schema)).success, name).toBe(true);
  });

  it('uses overrides by path, then the custom hook', () => {
    const schema = z.object({
      slug: z.string().regex(/^[a-z]+-[a-z]+$/),
      tags: z.array(z.object({ code: z.string().refine((s) => s.startsWith('T')) })),
    });
    const item = sampleFromSchema(schema, {
      overrides: { slug: 'a-b' },
      custom: (schema, context) => (context.path === 'tags.code' ? { value: 'T1' } : undefined),
    });
    expect(item).toEqual({ slug: 'a-b', tags: [{ code: 'T1' }] });
    expect(schema.safeParse(item).success).toBe(true);
  });
});

describe('sampleItemsFromDto', () => {
  it('covers every variant, including nested and literal-array ones', () => {
    const Dto = z.discriminatedUnion('type', [
      z.object({
        type: z.literal('video'),
        codec: z.discriminatedUnion('kind', [
          z.object({ kind: z.literal('h264') }),
          z.object({ kind: z.literal(['aac', 'opus']), channels: z.enum(['mono', 'stereo']) }),
        ]),
      }),
      z.object({ type: z.literal('audio') }),
    ]);
    const items = sampleItemsFromDto(Dto);

    expect(items.flatMap((item) => readPathValues(item, 'codec.kind')).sort()).toEqual(
      expect.arrayContaining(['aac', 'h264', 'opus']),
    );
    expect(new Set(items.flatMap((item) => readPathValues(item, 'codec.channels')))).toEqual(
      new Set(['mono', 'stereo']),
    );
    expect(items.flatMap((item) => readPathValues(item, 'type'))).toContain('audio');
    for (const item of items) expect(Dto.safeParse(item).success).toBe(true);
  });

  it('covers unions inside arrays and optional fields', () => {
    const Attachment = z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('image'), url: z.url() }),
      z.object({ kind: z.literal('file'), size: z.number() }),
    ]);
    const Dto = z.object({ attachments: z.array(Attachment), pinned: Attachment.optional() });
    const items = sampleItemsFromDto(Dto);

    expect(new Set(items.flatMap((i) => readPathValues(i, 'attachments.kind')))).toEqual(
      new Set(['image', 'file']),
    );
    expect(new Set(items.flatMap((i) => readPathValues(i, 'pinned.kind')))).toEqual(
      new Set(['image', 'file']),
    );
  });

  it('returns the given items as-is', () => {
    expect(sampleItemsFromDto(z.object({ id: z.number() }), { items: [{ id: 7 }] })).toEqual([
      { id: 7 },
    ]);
  });
});

describe('item helpers', () => {
  const item = {
    id: 1,
    createdAt: new Date(0),
    meta: { a: 1, b: 2 },
    posts: [
      { id: 1, title: 't' },
      { id: 2, title: 'u' },
    ],
  };

  it('projects dot paths, through arrays and whole objects', () => {
    expect(projectItem(item, ['createdAt', 'meta', 'posts.id'])).toEqual({
      createdAt: new Date(0),
      meta: { a: 1, b: 2 },
      posts: [{ id: 1 }, { id: 2 }],
    });
  });

  it('reads values through arrays', () => {
    expect(readPathValues(item, 'posts.id')).toEqual([1, 2]);
    expect(readPathValues(item, 'meta.missing')).toEqual([]);
  });
});

describe('DTO introspection', () => {
  const Dto = z.discriminatedUnion('type', [
    z.object({ type: z.literal('a'), value: z.number(), nested: z.object({ x: z.string() }) }),
    z.object({ type: z.literal('b'), value: z.string(), list: z.array(z.object({ y: z.date() })) }),
  ]);

  it('lists leaf paths of every union member', () => {
    expect(listDtoLeafPaths(Dto)).toEqual(['type', 'value', 'nested.x', 'list.y']);
  });

  it('reads field types from every union member', () => {
    expect(fieldTypesAt(Dto, 'value')).toEqual(new Set(['number', 'string']));
    expect(fieldTypesAt(Dto, 'list.y')).toEqual(new Set(['date']));
  });

  it('lists the discriminators the library requires, and every union for coverage', () => {
    const Attachment = z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('image') }),
      z.object({ kind: z.literal('file') }),
    ]);
    const Message = z.object({
      codec: Attachment,
      attachments: z.array(Attachment),
      pinned: Attachment.optional(),
    });

    expect(listDiscriminators(Message).map((d) => d.path)).toEqual(['codec.kind']);
    expect(listAllDiscriminatedUnions(Message)).toEqual([
      { prefix: 'codec', path: 'codec.kind', values: ['image', 'file'] },
      { prefix: 'attachments', path: 'attachments.kind', values: ['image', 'file'] },
      { prefix: 'pinned', path: 'pinned.kind', values: ['image', 'file'] },
    ]);
  });
});

describe('filter cases', () => {
  const Dto = z.object({
    id: z.number(),
    role: z.enum(['admin', 'editor', 'viewer']),
    createdAt: z.date(),
    active: z.boolean(),
  });
  const paginator = paginate({
    paginationType: 'LIMIT_OFFSET',
    dataSchema: Dto,
    selectable: ['id', 'role', 'createdAt', 'active'],
    filterable: {
      id: { type: 'number', ops: ['$eq', '$btw', '$in'] },
      role: { type: 'string', ops: ['$eq', '$in'] },
      createdAt: { type: 'date', ops: ['$gte', '$btw'] },
      active: { type: 'boolean', ops: ['$eq'] },
    },
    defaultSelect: '*',
    defaultLimit: 10,
    maxLimit: 10,
  });
  const filters = (valid: boolean): unknown[] =>
    buildPaginateCases(paginator.config)
      .filter((c) => c.valid === valid && c.group === 'filter')
      .map((c) => c.query.filter);

  it('accepts each allowed operator, negated too', () => {
    for (const [field, { ops }] of Object.entries(paginator.config.filterable)) {
      for (const op of ops) {
        expect(filters(true)).toContainEqual(expect.stringMatching(`^${field}:\\${op}`));
        expect(filters(true)).toContainEqual(expect.stringMatching(`^${field}:\\$not:\\${op}`));
      }
    }
  });

  it('tests every enum value and both booleans', () => {
    expect(filters(true)).toEqual(
      expect.arrayContaining([
        'role:$eq:admin',
        'role:$eq:editor',
        'role:$eq:viewer',
        'role:$in:admin,editor',
        'active:$eq:true',
        'active:$eq:false',
      ]),
    );
  });

  it('rejects refused operators, bad values and unknown fields', () => {
    expect(filters(false)).toEqual(
      expect.arrayContaining([
        'id:$ilike:abc',
        'id:$eq:abc',
        'id:$btw:1,abc',
        'createdAt:$gte:not-a-date',
        'active:$eq:maybe',
        'active:$null',
        '__unknown__:$null',
      ]),
    );
  });

  it('uses per-field value overrides', () => {
    const values = filterValuesForField(Dto, 'id', 'number', { scalar: '7', between: ['5', '9'] });
    expect(values.scalar).toBe('7');
    expect(expectedCondition('number', '$btw', values.between.join(','))).toEqual({
      op: '$btw',
      value: [5, 9],
    });
  });

  it('computes parsed values like paginate()', () => {
    expect(expectedCondition('date', '$btw', '2024-01-01,2024-02-01')).toEqual({
      op: '$btw',
      value: [new Date('2024-01-01'), new Date('2024-02-01')],
    });
    expect(expectedCondition('any', '$eq', '007')).toEqual({ op: '$eq', value: 7 });
    expect(expectedCondition('string', '$eq', '007')).toEqual({ op: '$eq', value: '007' });
    expect(expectedCondition('boolean', '$eq', 'false')).toEqual({ op: '$eq', value: false });
    expect(expectedCondition('number', '$in', '1, 2')).toEqual({ op: '$in', value: ['1', '2'] });
  });
});
