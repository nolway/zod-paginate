import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { paginate, select } from '../main';
import {
  configureTesting,
  describePaginate,
  describeSelect,
  makeCase,
  projectItem,
  type QueryInput,
  type RouteResponse,
  sampleItemsFromDto,
} from './index';

configureTesting({ runner: { describe, it } });

/* ========================================================================= */
/*  DTOs                                                                     */
/* ========================================================================= */

const UserDto = z.object({
  id: z.int().positive(),
  username: z.string().min(3).max(20),
  email: z.email(),
  slug: z.string().regex(/^[a-z]+-[a-z]+$/),
  age: z.number().int().min(18).nullable(),
  active: z.boolean(),
  role: z.enum(['admin', 'editor', 'viewer']),
  createdAt: z.date(),
  tags: z.array(z.string()).min(1),
  profile: z.object({ bio: z.string().max(5), avatar: z.url() }),
  posts: z.array(z.object({ id: z.number(), title: z.string().startsWith('#') })),
});

const MediaDto = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('video'),
    id: z.number(),
    externalId: z.uuidv7(),
    title: z.string(),
    duration: z.number().multipleOf(30),
    codec: z.discriminatedUnion('kind', [
      z.object({ kind: z.literal('h264'), profile: z.enum(['baseline', 'high']) }),
      z.object({ kind: z.literal(['aac', 'opus']), bitrate: z.number() }),
    ]),
  }),
  z.object({
    type: z.literal('audio'),
    id: z.number(),
    externalId: z.uuidv7(),
    title: z.string(),
    duration: z.string(),
  }),
]);

/** A union of unions: `status` then `materialType`. */
const MaterialDto = z.discriminatedUnion('status', [
  z.discriminatedUnion('materialType', [
    z.object({ status: z.literal('draft'), materialType: z.literal('wood'), hardness: z.number() }),
    z.object({ status: z.literal('draft'), materialType: z.literal('metal'), alloy: z.string() }),
  ]),
  z.object({ status: z.literal('published'), materialType: z.literal('wood'), url: z.url() }),
]);

const Attachment = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('image'), url: z.url() }),
  z.object({ kind: z.literal('file'), size: z.number() }),
]);

/** Unions inside an array and an optional field. */
const MessageDto = z.object({
  id: z.number(),
  attachments: z.array(Attachment),
  pinned: Attachment.optional(),
});

/* ========================================================================= */
/*  Routes                                                                   */
/* ========================================================================= */

const usersPaginator = paginate({
  paginationType: 'LIMIT_OFFSET',
  dataSchema: UserDto,
  selectable: [
    'id',
    'username',
    'email',
    'slug',
    'age',
    'active',
    'role',
    'createdAt',
    'tags',
    'profile.bio',
    'profile.avatar',
    'posts.id',
    'posts.title',
  ],
  decorative: ['profile.avatar'],
  sortable: ['id', 'username', 'createdAt', 'age'],
  filterable: {
    id: { type: 'number', ops: ['$eq', '$in', '$gt', '$gte', '$lt', '$lte', '$btw'] },
    username: { type: 'string', ops: ['$eq', '$in', '$ilike', '$sw'] },
    age: { type: 'number', ops: ['$null', '$gt', '$btw'] },
    active: { type: 'boolean', ops: ['$eq', '$null'] },
    role: { type: 'string', ops: ['$eq', '$in'] },
    createdAt: { type: 'date', ops: ['$eq', '$gte', '$lte', '$btw'] },
    tags: { type: 'any', ops: ['$contains'] },
    'posts.title': { type: 'string', ops: ['$ilike'] },
  },
  defaultSortBy: [{ property: 'createdAt', direction: 'DESC' }],
  defaultSelect: ['id', 'username'],
  defaultLimit: 20,
  maxLimit: 100,
});

/** The route requires an extra `locale` param. */
const usersQuerySchema = usersPaginator.queryParamsSchema({ locale: z.enum(['en', 'fr']) });
const USERS = sampleItemsFromDto(UserDto, { overrides: { slug: 'john-doe' } });

function usersRoute(query: QueryInput): Promise<RouteResponse> {
  const parsed = usersQuerySchema.safeParse(query);
  if (!parsed.success) return Promise.resolve({ status: 400, body: parsed.error.issues });

  const { pagination } = parsed.data;
  return Promise.resolve({
    status: 200,
    body: {
      data: USERS.map((user) => projectItem(user, pagination.select ?? [])),
      pagination: {
        itemsPerPage: pagination.limit,
        totalItems: USERS.length,
        currentPage: pagination.page ?? 1,
        totalPages: 1,
        sortBy: pagination.sortBy,
        filter: pagination.filters,
      },
    },
  });
}

const mediaPaginator = paginate({
  paginationType: 'CURSOR',
  dataSchema: MediaDto,
  cursorProperty: 'id',
  selectable: [
    'type',
    'id',
    'externalId',
    'title',
    'duration',
    'codec.kind',
    'codec.profile',
    'codec.bitrate',
  ],
  sortable: ['id', 'title'],
  filterable: {
    type: { type: 'string', ops: ['$eq', '$in'] },
    'codec.kind': { type: 'string', ops: ['$eq'] },
    title: { type: 'string', ops: ['$ilike'] },
  },
  defaultSelect: '*',
  defaultLimit: 10,
  maxLimit: 50,
});

const MEDIA = sampleItemsFromDto(MediaDto);

function mediaRoute(query: QueryInput): Promise<RouteResponse> {
  const parsed = mediaPaginator.queryParamsSchema().safeParse(query);
  if (!parsed.success) return Promise.resolve({ status: 422, body: null });

  const { pagination } = parsed.data;
  return Promise.resolve({
    status: 200,
    body: {
      data: MEDIA.map((media) => projectItem(media, pagination.select ?? [])),
      pagination: { itemsPerPage: pagination.limit, cursor: 1, sortBy: pagination.sortBy },
    },
  });
}

const materialSelector = select({
  dataSchema: MaterialDto,
  selectable: ['status', 'materialType', 'hardness', 'alloy', 'url'],
  defaultSelect: '*',
  responseType: 'one',
});

const messageSelector = select({
  dataSchema: MessageDto,
  selectable: [
    'id',
    'attachments.kind',
    'attachments.url',
    'attachments.size',
    'pinned.kind',
    'pinned.url',
    'pinned.size',
  ],
  defaultSelect: ['id'],
});

const MESSAGES = sampleItemsFromDto(MessageDto);

function messagesRoute(query: QueryInput): Promise<RouteResponse> {
  const parsed = messageSelector.queryParamsSchema().safeParse(query);
  if (!parsed.success) return Promise.resolve({ status: 400, body: null });
  const { fields } = parsed.data.select;
  return Promise.resolve({
    status: 200,
    body: { data: MESSAGES.map((message) => projectItem(message, fields)) },
  });
}

/* ========================================================================= */
/*  Generated suites                                                         */
/* ========================================================================= */

describePaginate('GET /users', usersPaginator, {
  requireAllLeaves: ['selectable'],
  baseQuery: { locale: 'fr' },
  parse: (query) => usersQuerySchema.safeParse(query),
  request: usersRoute,
  samples: { overrides: { slug: 'john-doe' } },
  filterValues: { username: { scalar: 'john', text: 'jo', list: ['john', 'jane'] } },
  configRules: (rules) => [
    ...rules,
    {
      id: 'sortable-selectable',
      title: 'every sortable field is selectable',
      check: (config): string[] =>
        config.sortable
          .filter((field) => !config.selectable.includes(field))
          .map((field) => `"${field}" is sortable but not selectable`),
    },
  ],
  cases: (cases) => [
    ...cases,
    makeCase('custom', { filter: ['role:$in:admin', 'age:$null'], sortBy: 'id:ASC' }, true, {
      reason: 'admins without age',
      assert: (payload): void => {
        expect(payload).toMatchObject({ filters: { type: 'and' }, sortBy: [{ property: 'id' }] });
      },
    }),
  ],
});

describePaginate('GET /media (nested discriminated unions, cursor)', mediaPaginator, {
  request: mediaRoute,
});

describeSelect('GET /materials/:id (union of unions, one)', materialSelector);

describeSelect('GET /messages (unions in arrays and optional fields)', messageSelector, {
  request: messagesRoute,
});
