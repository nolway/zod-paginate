import { describe, expect, expectTypeOf, it } from 'vitest';
import { z } from 'zod';
import {
  paginate,
  type CursorPaginationResponse,
  type LimitOffsetPaginationResponse,
} from './paginate';
import { select, type DeepPartial, type SelectResponse, type TypedProjectedData } from './select';

/**
 * Response types must mirror the runtime response schema, which deep-partials
 * the projected data: the data schema never needs `.partial()`.
 */

const Video = z.object({
  videoId: z.number(),
  createdAt: z.date(),
  tags: z.array(z.string()),
  rating: z.number().optional(),
  meta: z.object({ score: z.number(), source: z.string().nullable() }),
  editorials: z.array(
    z.object({
      locale: z.string(),
      title: z.string().nullable(),
      synopsis: z.string().nullable(),
    }),
  ),
});

const Media = z.discriminatedUnion('type', [
  z.object({ type: z.literal('video'), duration: z.number(), meta: z.object({ a: z.string() }) }),
  z.object({ type: z.literal('article'), words: z.number() }),
]);

const Shape = z.union([
  z.object({ id: z.number(), circle: z.object({ r: z.number() }) }),
  z.object({ id: z.number(), square: z.object({ side: z.number() }) }),
]);

const Feed = z.object({
  blocks: z.array(
    z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('text'), body: z.string() }),
      z.object({ kind: z.literal('image'), url: z.string(), alt: z.string().nullable() }),
    ]),
  ),
});

describe('DeepPartial', () => {
  it('makes nested objects and array items optional', () => {
    type T = DeepPartial<{ a: { b: number }; items: { id: number; name: string }[] }>;
    expectTypeOf<T>().toEqualTypeOf<{
      a?: { b?: number };
      items?: { id?: number; name?: string }[];
    }>();
  });

  it('goes through arrays of arrays, nullable and optional objects', () => {
    type T = DeepPartial<{
      matrix: { id: number }[][];
      nul: { a: number } | null;
      opt?: { a: number } | undefined;
    }>;
    expectTypeOf<T>().toEqualTypeOf<{
      matrix?: { id?: number }[][];
      nul?: { a?: number } | null;
      opt?: { a?: number } | undefined;
    }>();
  });

  it('keeps null without adding undefined to the value type', () => {
    type T = DeepPartial<{ title: string | null }>;
    expectTypeOf<T>().toEqualTypeOf<{ title?: string | null }>();
  });

  it('distributes over unions', () => {
    type T = DeepPartial<{ kind: 'a'; a: { x: number } } | { kind: 'b'; b: string }>;
    expectTypeOf<T>().toEqualTypeOf<
      { kind?: 'a'; a?: { x?: number } } | { kind?: 'b'; b?: string }
    >();
  });

  it('leaves atoms, tuples and records untouched', () => {
    expectTypeOf<DeepPartial<Date>>().toEqualTypeOf<Date>();
    expectTypeOf<DeepPartial<string[]>>().toEqualTypeOf<string[]>();
    expectTypeOf<DeepPartial<bigint>>().toEqualTypeOf<bigint>();
    expectTypeOf<DeepPartial<Map<string, { a: number }>>>().toEqualTypeOf<
      Map<string, { a: number }>
    >();
    expectTypeOf<DeepPartial<Set<{ a: number }>>>().toEqualTypeOf<Set<{ a: number }>>();
    expectTypeOf<DeepPartial<Uint8Array>>().toEqualTypeOf<Uint8Array>();
    expectTypeOf<DeepPartial<() => { a: number }>>().toEqualTypeOf<() => { a: number }>();
    expectTypeOf<DeepPartial<[{ a: number }, string]>>().toEqualTypeOf<[{ a: number }, string]>();
    expectTypeOf<DeepPartial<Record<string, { a: number }>>>().toEqualTypeOf<
      Record<string, { a: number }>
    >();
  });
});

describe('TypedProjectedData', () => {
  it('deep-partials every selectable key by default', () => {
    type Item = TypedProjectedData<typeof Video>;
    expectTypeOf<Item>().toEqualTypeOf<{
      videoId?: number;
      createdAt?: Date;
      tags?: string[];
      rating?: number | undefined;
      meta?: { score?: number; source?: string | null };
      editorials?: { locale?: string; title?: string | null; synopsis?: string | null }[];
    }>();
  });

  it('restricts nested keys to the selected paths', () => {
    type Item = TypedProjectedData<
      typeof Video,
      'videoId' | 'editorials.locale' | 'editorials.title' | 'meta.score'
    >;
    expectTypeOf<Item>().toEqualTypeOf<{
      videoId?: number;
      meta?: { score?: number };
      editorials?: { locale?: string; title?: string | null }[];
    }>();
  });

  it('keeps the whole sub-tree when an intermediate key is selected', () => {
    type Item = TypedProjectedData<typeof Video, 'meta' | 'meta.score'>;
    expectTypeOf<Item>().toEqualTypeOf<{ meta?: { score?: number; source?: string | null } }>();
  });

  it('projects discriminated unions per variant, keeping variant-only keys', () => {
    type Item = TypedProjectedData<typeof Media, 'type' | 'duration' | 'meta.a' | 'words'>;
    expectTypeOf<Item>().toEqualTypeOf<
      | { type?: 'video'; duration?: number; meta?: { a?: string } }
      | { type?: 'article'; words?: number }
    >();
  });

  it('projects plain unions per variant', () => {
    type Item = TypedProjectedData<typeof Shape>;
    expectTypeOf<Item>().toEqualTypeOf<
      { id?: number; circle?: { r?: number } } | { id?: number; square?: { side?: number } }
    >();
  });

  it('projects nested unions inside arrays per variant', () => {
    type Item = TypedProjectedData<typeof Feed, 'blocks.kind' | 'blocks.url'>;
    expectTypeOf<Item>().toEqualTypeOf<{
      blocks?: ({ kind?: 'text' } | { kind?: 'image'; url?: string })[];
    }>();
  });
});

describe('response types without .partial() on the data schema', () => {
  const serialized = { videoId: 1, editorials: [{ locale: 'fr' }] };

  it('accepts a serializer returning only selected nested fields', () => {
    expectTypeOf(serialized).toExtend<
      LimitOffsetPaginationResponse<typeof Video>['data'][number]
    >();
    expectTypeOf(serialized).toExtend<CursorPaginationResponse<typeof Video>['data'][number]>();
    expectTypeOf(serialized).toExtend<
      LimitOffsetPaginationResponse<
        typeof Video,
        'videoId' | 'editorials.locale' | 'editorials.title'
      >['data'][number]
    >();
    expectTypeOf({ data: [serialized] }).toExtend<SelectResponse<typeof Video>>();
    expectTypeOf({ data: serialized }).toExtend<
      SelectResponse<typeof Video, 'videoId' | 'editorials.locale', 'one'>
    >();
  });

  it('rejects unselected nested keys and wrong value types', () => {
    type Item = LimitOffsetPaginationResponse<typeof Video, 'editorials.locale'>['data'][number];
    expectTypeOf({ editorials: [{ title: 'x' }] }).not.toExtend<Item>();
    expectTypeOf({ editorials: [{ locale: 1 }] }).not.toExtend<Item>();
  });

  it('matches the runtime response schema', () => {
    const p = paginate({
      paginationType: 'LIMIT_OFFSET',
      dataSchema: Video,
      selectable: ['videoId', 'editorials.locale', 'editorials.title'],
      defaultSelect: '*',
      defaultLimit: 10,
      maxLimit: 50,
    });
    const body: LimitOffsetPaginationResponse<
      typeof Video,
      'videoId' | 'editorials.locale' | 'editorials.title'
    > = {
      data: [serialized],
      pagination: { itemsPerPage: 10, totalItems: 1, currentPage: 1, totalPages: 1 },
    };
    expect(p.responseSchema.safeParse(body).success).toBe(true);

    const s = select({
      dataSchema: Video,
      selectable: ['videoId', 'editorials.locale'],
      defaultSelect: '*',
    });
    const one: SelectResponse<typeof Video, 'videoId' | 'editorials.locale'> = {
      data: [serialized],
    };
    expect(s.responseSchema.safeParse(one).success).toBe(true);
  });

  it('matches the runtime response schema for unions', () => {
    const media = select({
      dataSchema: Media,
      selectable: ['type', 'duration', 'meta.a', 'words'],
      defaultSelect: '*',
    });
    const mediaBody: SelectResponse<typeof Media, 'type' | 'duration' | 'meta.a' | 'words'> = {
      data: [{ type: 'video', meta: {} }, { type: 'article' }],
    };
    expect(media.responseSchema.safeParse(mediaBody).success).toBe(true);

    const shape = select({ dataSchema: Shape, selectable: ['id', 'circle.r'], defaultSelect: '*' });
    const shapeBody: SelectResponse<typeof Shape, 'id' | 'circle.r'> = {
      data: [{ id: 1, circle: {} }, { id: 2 }],
    };
    expect(shape.responseSchema.safeParse(shapeBody).success).toBe(true);

    const feed = select({
      dataSchema: Feed,
      selectable: ['blocks.kind', 'blocks.url'],
      defaultSelect: '*',
    });
    const feedBody: SelectResponse<typeof Feed, 'blocks.kind' | 'blocks.url'> = {
      data: [{ blocks: [{ kind: 'text' }, { kind: 'image', url: 'u' }, {}] }],
    };
    expect(feed.responseSchema.safeParse(feedBody).success).toBe(true);
  });
});
