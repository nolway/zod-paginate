# zod-paginate

![Coverage](https://img.shields.io/badge/coverage-95.11%25-brightgreen)

A small utility to **parse and validate pagination + select + sort + filters** from querystring-like objects using **Zod v4**, and to generate a **response validator** that automatically projects your `dataSchema` based on the requested `select`.

It is designed for Node.js HTTP stacks where query parameters arrive as strings (or string arrays). It outputs a **typed, normalized** structure you can map to your ORM/query builder.

> This library does **not** bind DB queries automatically.
> It gives you a safe parsed structure; you decide how to map it to your data layer.

### Features

- **Field projection** using `select`, including wildcard expansion (`*`).
- **LIMIT/OFFSET pagination** (`limit` + `page`).
- **CURSOR pagination** with cursor coercion based on `cursorProperty` (number / string / ISO date string).
- **Sorting** with an allowlist of sortable fields.
- **Filter DSL** with `$` operators and **nested AND/OR grouping**.
- **Response validation** — `responseSchema` is a generic schema covering all possible responses based on your config; `validatorSchema(parsed.select)` validates outgoing data projected to the actual requested `select`. `z.infer<typeof responseSchema>` gives you **key autocompletion** narrowed to configured `selectable` paths.
- **Discriminated union support** — `z.discriminatedUnion()` and `z.union()` as `dataSchema`, with compile-time and runtime discriminator enforcement.
- **Decorative fields** — mark computed/manual fields as selectable-only (excluded from sort & filter)
- **Standalone `select()`** utility for field-projection-only use cases.
- Compatible with **OpenAPI tooling** ([zod-openapi](https://github.com/samchungy/zod-openapi) etc.).

## Installation

```bash
npm i zod-paginate
# or
pnpm add zod-paginate
# or
yarn add zod-paginate
```

## Quick start

### Field projection with `select()`

```ts
import { z } from "zod";
import { select } from "zod-paginate";

const ProductSchema = z.object({
  id: z.number(),
  name: z.string(),
  price: z.number(),
});

const { queryParamsSchema, validatorSchema, responseSchema } = select({
  dataSchema: ProductSchema,
  selectable: ["id", "name", "price"],
  defaultSelect: ["id", "name"],
});

const parsed = queryParamsSchema().parse({ select: "id,name,price" });
// parsed.select.fields → ["id", "name", "price"]

// Generic response schema — valid for all possible responses based on config
responseSchema.parse({
  data: [{ id: 1, name: "Widget" }],
});

// Outgoing data validator — projected to the actual requested select
const contextSchema = validatorSchema(parsed.select);
contextSchema.parse({
  data: [{ id: 1, name: "Widget", price: 9.99 }],
});
```

### Full pagination with `paginate()`

```ts
import { z } from "zod";
import { paginate } from "zod-paginate";

const ModelSchema = z.object({
  id: z.number(),
  status: z.string(),
  createdAt: z.date(),
  meta: z.object({
    score: z.number(),
  }),
});

const { queryParamsSchema, validatorSchema, responseSchema } = paginate({
  paginationType: "LIMIT_OFFSET",
  dataSchema: ModelSchema,

  selectable: ["id", "status", "createdAt", "meta.score"],
  sortable: ["createdAt", "id"],
  filterable: {
    status: { type: "string", ops: ["$eq", "$ilike"] },
    createdAt: { type: "date", ops: ["$btw", "$null", "$eq", "$gt", "$lte"] },
    id: { type: "number", ops: ["$gt", "$in", "$eq"] },
    "meta.score": { type: "number", ops: ["$gte", "$lte"] },
  },

  defaultSortBy: [{ property: "createdAt", direction: "DESC" }],
  defaultLimit: 20,
  maxLimit: 100,
  defaultSelect: '*',
});

const parsed = queryParamsSchema().parse({
  limit: "10",
  page: "2",
  sortBy: "createdAt:DESC",
  select: "id,status",
  filter: "status:$ilike:act",
});

console.log(parsed.pagination);

// Generic response schema — valid for all possible responses based on config
responseSchema.parse({
  data: [{ id: 1, status: "active", createdAt: new Date(), meta: { score: 42 } }],
  pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
});

// Outgoing data validator — projected to the actual requested select
const contextSchema = validatorSchema(parsed.pagination);
contextSchema.parse({
  data: [{ id: 1, status: "active" }],
  pagination: { itemsPerPage: 10, totalItems: 1, currentPage: 1, totalPages: 1 },
});
```

## Summary

- [select() API](#select)
  - [SelectConfig](#selectconfig)
  - [responseType: 'one'](#responsetype-one)
- [paginate() API](#paginate)
  - [PaginateConfig](#paginateconfig)
  - [PaginateResult](#paginateresulttschema-tselectable-ttype)
- [Query parameters](#query-parameters)
  - [limit](#limit) · [page](#page-limit_offset-only) · [cursor](#cursor-cursor-only) · [sortBy](#sortby) · [select](#select-1)
- [Response validation](#response-validation)
- [Filters](#filters)
  - [Operators](#operators) · [Negation](#negation-not) · [Multiple conditions](#multiple-conditions-for-the-same-field)
- [Filter groups](#filter-groups)
- [Discriminated unions](#discriminated-unions)
  - [Compile-time enforcement](#compile-time-enforcement-on-selectable) · [Runtime enforcement](#runtime-rejection-of-explicit-select-without-discriminator) · [Union-preserving validation](#union-preserving-response-validation)
- [Decorative fields](#decorative-fields)
- [Extending queryParamsSchema](#extending-queryparamsschema)
- [End-to-end examples](#end-to-end-examples)
- [TypeScript reference](#typescript-reference)
- [Adapters](#adapters)

## `select()`

Standalone **field projection** utility. Use it when you only need to parse a `select` query parameter and validate the response — no pagination, sorting, or filters.

```ts
import { select } from "zod-paginate";
```

Returns:

| Property | Description |
|---|---|
| `queryParamsSchema(extraShape?)` | Zod schema to parse `{ select: "id,name" }` into `{ select: ["id", "name"] }`. |
| `validatorSchema(parsed?)` | Validates outgoing data projected to the actual requested `select`. Shape: `{ data: ProjectedItem[] }` (or `{ data: ProjectedItem }` when `responseType: 'one'`). |
| `responseSchema` | Generic `ZodObject` covering all possible responses based on your config. `z.infer` types `data` items as `Record<string, unknown>`: use `SelectResponse` for typed data (see [Typing your responses](#typing-your-responses-no-partial-needed)). |
| `config` | Untyped snapshot of the config (`SelectRuntimeConfig`), defaults filled in. See [Testing routes](#testing-routes). |

### `SelectConfig`

| Option | Type | Description |
|---|---:|---|
| `dataSchema` | `z.ZodObject` \| `z.ZodDiscriminatedUnion` \| `z.ZodUnion` | Zod schema representing one data item. |
| `selectable` | `string[]` (typed paths) | Allowlist of selectable fields (dot paths supported). |
| `decorative?` | `string[]` (typed paths) | Subset of `selectable`. Fields that are added manually (not from DB). Included in `decorativeFields` output. |
| `defaultSelect` | `field[] \| "*"` | **Required.** Default when `select` is missing. `"*"` expands to `selectable`. |
| `responseType` | `"many" \| "one"` | Shape of `data` in the response (default: `"many"`). |

#### Example

```ts
import { z } from "zod";
import { select } from "zod-paginate";

const ProductSchema = z.object({
  id: z.number(),
  name: z.string(),
  price: z.number(),
  details: z.object({
    weight: z.number(),
    color: z.string(),
  }),
});

const { queryParamsSchema, validatorSchema, responseSchema } = select({
  dataSchema: ProductSchema,
  selectable: ["id", "name", "price", "details.weight", "details.color"],
  defaultSelect: ["id", "name", "price"],
});

// select=* expands to all selectable fields
const parsed = queryParamsSchema().parse({ select: "*" });
// parsed.select.fields → ["id", "name", "price", "details.weight", "details.color"]

// Specific fields
const parsed2 = queryParamsSchema().parse({ select: "id,name,details.color" });
// parsed2.select.fields → ["id", "name", "details.color"]

// Generic response schema (based on defaultSelect)
responseSchema.parse({
  data: [{ id: 1, name: "Widget", price: 9.99 }],
});

// Outgoing data validator projected to the actual requested select
const contextSchema = validatorSchema(parsed2.select);
contextSchema.parse({
  data: [
    { id: 1, name: "Widget", details: { color: "red" } },
    { id: 2, name: "Gadget", details: { color: "blue" } },
  ],
});

// Missing select → uses defaultSelect
const parsed3 = queryParamsSchema().parse({});
// parsed3.select.fields → ["id", "name", "price"]
```

Use `SelectResult<TSchema, TSelectable>` instead of `ReturnType<typeof select>` for explicit return types:

```ts
import { select, type SelectResult } from "zod-paginate";

function createSelector(): SelectResult<typeof ProductSchema, "id" | "name" | "price"> {
  return select({ dataSchema: ProductSchema, selectable: ["id", "name", "price"], /* … */ });
}
```

### `responseType: 'one'`

By default, `select()` validates `data` as an array. Pass `responseType: 'one'` to validate a single item instead:

```ts
const { responseSchema } = select({
  dataSchema: ProductSchema,
  selectable: ["id", "name", "price"],
  defaultSelect: ["id", "name"],
  responseType: "one",
});

// Single object → valid
responseSchema.parse({ data: { id: 1, name: "Widget" } });

// Array → rejected
responseSchema.parse({ data: [{ id: 1 }] }); // throws
```

## `paginate()`

Full pagination, sorting, filtering, and field projection. Extends everything `select()` does with pagination support.

```ts
import { paginate } from "zod-paginate";
```

Returns:

| Property | Description |
|---|---|
| `queryParamsSchema(extraShape?)` | Zod schema to parse query objects (strings / string arrays). |
| `validatorSchema(parsed?)` | Validates outgoing data projected to the actual requested `select`. |
| `responseSchema` | Generic `ZodObject` covering all possible responses based on your config. `z.infer` narrows the pagination metadata to the pagination type; `data` items are `Record<string, unknown>`: use `LimitOffsetPaginationResponse` / `CursorPaginationResponse` for typed data (see [Typing your responses](#typing-your-responses-no-partial-needed)). |
| `config` | Untyped snapshot of the config (`PaginateRuntimeConfig`), defaults filled in. See [Testing routes](#testing-routes). |

### `PaginateConfig`

| Option | Type | Description |
|---|---:|---|
| `paginationType` | `"LIMIT_OFFSET"` \| `"CURSOR"` | Pagination mode. |
| `dataSchema` | `z.ZodObject` \| `z.ZodDiscriminatedUnion` \| `z.ZodUnion` | Zod schema for one data item (used for projection + cursor inference). |
| `selectable` | `string[]` (typed paths) | **Required.** Allowlist of selectable fields (dot paths). Enables `select`. |
| `decorative?` | `string[]` (typed paths) | Subset of `selectable`. Fields added manually (not from DB). Cannot be sorted or filtered. Included in `decorativeSelect` output. |
| `sortable?` | `string[]` (typed paths) | Allowlist of sortable fields. Enables `sortBy`. |
| `filterable?` | object | Allowlist of filterable fields and allowed operators + field type. |
| `defaultSortBy?` | `{ property, direction }[]` | Default sort if `sortBy` missing/empty. |
| `defaultLimit` | `number` | **Required.** Default limit if `limit` missing. |
| `maxLimit` | `number` | **Required.** Rejects `limit` values above this. |
| `defaultSelect` | `field[] \| "*"` | **Required.** Default select if `select` missing. `"*"` expands to `selectable`. |
| `cursorProperty` | (CURSOR only) typed path | Field used for cursor paging. Cursor type is inferred from `dataSchema`. |

### `PaginateResult<TSchema, TSelectable?, TType?>`

Use `PaginateResult<TSchema, TSelectable, TType>` instead of `ReturnType<typeof paginate>` when you need an explicit return type — it preserves the generics so that `z.infer<typeof responseSchema>` correctly narrows the pagination metadata.

**`TType`** (`'LIMIT_OFFSET' | 'CURSOR'`): When specified, narrows the response types so you get `totalItems`/`totalPages` (LIMIT_OFFSET) or `cursor` (CURSOR) without manual narrowing.

```ts
import { paginate, type PaginateResult } from "zod-paginate";

function createPaginator(): PaginateResult<typeof ModelSchema, "id" | "status", "LIMIT_OFFSET"> {
  return paginate({
    paginationType: "LIMIT_OFFSET",
    dataSchema: ModelSchema,
    selectable: ["id", "status"],
    /* … */
  });
}

// Without TType — pagination metadata is a union, but data keys are still narrowed
function createPaginatorUnion(): PaginateResult<typeof ModelSchema, "id" | "status"> {
  return paginate({ dataSchema: ModelSchema, selectable: ["id", "status"], /* … */ });
}
```

## Query parameters

`queryParamsSchema()` accepts any `Record<string, unknown>` input. Typical querystring parsers produce `"10"` (string) or `["a", "b"]` (repeated params).

### `limit`

- **Input:** string numeric (e.g. `"10"`)
- **Output:** number
- Must be `<= maxLimit`; falls back to `defaultLimit` when missing.

### `page` (LIMIT_OFFSET only)

- **Input:** string numeric (e.g. `"2"`)
- **Output:** number
- Only valid when `paginationType: "LIMIT_OFFSET"`. Forbidden in CURSOR mode.

### `cursor` (CURSOR only)

- **Input:** string
- **Output:** `number | string` (coerced)
- Coerced based on the Zod type of `cursorProperty` in `dataSchema`:

| `cursorProperty` type | Input | Output |
|---|---|---|
| `z.number()` | `"123"` | `123` (integer) |
| `z.string()` | `"abc"` | `"abc"` |
| `z.date()` | `"2022-01-01"` | `"2022-01-01"` (ISO string) |

### `sortBy`

- **Input:** string or string[] — format: `field:ASC` or `field:DESC`
- **Output:** `[{ property, direction }]`
- Properties are matched against the `sortable` allowlist (unknown fields are **rejected**).
- Falls back to `defaultSortBy` when missing.

### `select`

- **Input:** comma-separated string (e.g. `"id,name,meta.score"`)
- **Output:** string[] (typed paths)
- `*` expands to the `selectable` allowlist.
- Falls back to `defaultSelect` when missing.
- `select=` (empty) is rejected. Unknown fields are rejected (strict allowlist).

## Response validation

Both `select()` and `paginate()` return tools to validate your API response.

### `responseSchema` — generic response schema

Covers all possible responses based on your config (uses `defaultSelect` or all selectable fields). Ideal for OpenAPI schema generation, static validation, or type inference:

```ts
const { responseSchema } = paginate({
  paginationType: "LIMIT_OFFSET",
  dataSchema: ModelSchema,
  selectable: ["id", "status", "createdAt", "meta.score"],
  defaultSelect: '*',
  defaultLimit: 20,
  maxLimit: 100,
});

responseSchema.parse({
  data: [{ id: 1, status: "active", createdAt: new Date(), meta: { score: 42 } }],
  pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
});

type Response = z.infer<typeof responseSchema>;
// Response["pagination"].totalItems → number  ✓ (narrowed to the pagination type)
// Response["data"][0] → Record<string, unknown>  (data items are not typed by z.infer)

// For typed data items, use the response types instead:
type Typed = LimitOffsetPaginationResponse<
  typeof ModelSchema,
  "id" | "status" | "createdAt" | "meta.score"
>;
// Typed["data"][0] → { id?: number; status?: string; createdAt?: Date; meta?: { score?: number } }
```

### `validatorSchema(parsed?)` — outgoing data validator

Validates outgoing data projected to the actual `select` requested by the client:

```ts
const parsed = queryParamsSchema().parse({ select: "id,status", limit: "10", page: "1" });
const contextSchema = validatorSchema(parsed.pagination);

contextSchema.parse({
  data: [{ id: 1, status: "active" }],
  pagination: { itemsPerPage: 10, totalItems: 1, currentPage: 1, totalPages: 1 },
});
```

### Typing your responses (no `.partial()` needed)

`responseSchema` deep-partials the projected data: every property, including those of nested objects and array items, is optional. The response types (`LimitOffsetPaginationResponse`, `CursorPaginationResponse`, `SelectResponse`) mirror it through `TypedProjectedData`, so **keep your data schema strict**: don't add `.partial()` to it just to type a serializer.

```ts
const Video = z.object({
  videoId: z.number(),
  editorials: z.array(
    z.object({ locale: z.string(), title: z.string().nullable(), synopsis: z.string().nullable() }),
  ),
});

// Item of every selectable path: all keys optional, recursively.
type Item = LimitOffsetPaginationResponse<typeof Video>["data"][number];
const item: Item = { videoId: 1, editorials: [{ locale: "fr" }] }; // ✓

// Pass the selectable paths to narrow nested keys too.
type Narrow = LimitOffsetPaginationResponse<
  typeof Video,
  "videoId" | "editorials.locale" | "editorials.title"
>["data"][number];
// → { videoId?: number; editorials?: { locale?: string; title?: string | null }[] }
```

Rules (same as the runtime):

- nullable fields keep `null` (`title?: string | null`); `undefined` only comes from the `?`;
- unions and discriminated unions are typed per variant;
- arrays (and arrays of arrays) are traversed; `Date`, `Map`, `Set`, primitive arrays (`string[]`), tuples and records (`z.record`) are left as-is.

> `validatorSchema(parsed)` is stricter: it requires every field of the actual `select` (only fields optional in your schema may be missing). The response types describe `responseSchema`.

The underlying `DeepPartial<T>` helper is exported too.

### Expected response shape

**LIMIT/OFFSET:**

```ts
{
  data: Array<ProjectedItem>,
  pagination: {
    itemsPerPage: number,
    totalItems: number,
    currentPage: number,
    totalPages: number,
    sortBy?: Array<{ property: string, direction: "ASC" | "DESC" }>,
    filter?: WhereNode
  }
}
```

**CURSOR:**

```ts
{
  data: Array<ProjectedItem>,
  pagination: {
    itemsPerPage: number,
    cursor: number | string | Date,
    sortBy?: Array<{ property: string, direction: "ASC" | "DESC" }>,
    filter?: WhereNode
  }
}
```

## Filters

Filters use a repeated `filter` query parameter with the format `field:$op:value`. Configure which fields and operators are allowed via the `filterable` option.

### Operators

| Operator | Meaning | Value format | Example |
|---|---|---|---|
| `$eq` | equals | number / string / ISO date / `true` \| `false` | `filter=status:$eq:active` |
| `$null` | is null | _(no value)_ | `filter=deletedAt:$null` |
| `$in` | in list | comma-separated | `filter=status:$in:active,pending` |
| `$contains` | contains values | comma-separated | `filter=tags:$contains:typescript,zod` |
| `$gt` | greater than | number or ISO date | `filter=id:$gt:100` |
| `$gte` | greater than or equal | number or ISO date | `filter=createdAt:$gte:2025-01-01` |
| `$lt` | less than | number or ISO date | `filter=id:$lt:500` |
| `$lte` | less than or equal | number or ISO date | `filter=id:$lte:500` |
| `$btw` | between (inclusive) | `a,b` (same type) | `filter=id:$btw:10,100` |
| `$ilike` | case-insensitive contains | string | `filter=name:$ilike:john` |
| `$sw` | starts with | string | `filter=name:$sw:Jon` |

If the filter value does **not** start with `$`, it is interpreted as `$eq:<value>`.

### Field types

Each `filterable` entry declares a `type`, inferred from the field in `dataSchema`. It restricts the operators you can configure and the values accepted at runtime:

| `type` | Operators | Accepted values |
|---|---|---|
| `string` | `$eq`, `$null`, `$in`, `$contains`, `$ilike`, `$sw` | any string |
| `number` | `$eq`, `$null`, `$in`, `$contains`, `$gt`, `$gte`, `$lt`, `$lte`, `$btw` | numbers |
| `date` | `$eq`, `$null`, `$in`, `$contains`, `$gt`, `$gte`, `$lt`, `$lte`, `$btw` | ISO dates |
| `boolean` | `$eq`, `$null` | `true` / `false` (lowercase) |
| `any` | all | anything (no type check) |

```ts
filterable: {
  active: { type: "boolean", ops: ["$eq"] },
}
// ?filter=active:true  or  ?filter=active:$not:$eq:true
```

### Value output types

When a field is configured with `type: "date"`, ISO date values (`$eq`, `$gt`, `$gte`, `$lt`, `$lte`, `$btw`) are **cast to `Date` objects** in the parsed output AST (`pagination.filters`). When a field is configured with `type: "boolean"`, `$eq` values are **cast to `true` / `false`**. Numeric fields keep numbers, and other fields keep strings.

```ts
queryParamsSchema().parse({ filter: "createdAt:$gt:2024-01-01" });
// pagination.filters.condition.value → Date(2024-01-01)  (not the string "2024-01-01")
```

> Note: the `filter` echoed back in the response metadata (`pagination.filter`) is a JSON-serializable `WhereNode`. You can pass the parsed AST (with `Date` objects) straight into your response — `responseSchema` and `validatorSchema` accept `Date` values and **normalize them back to ISO strings** automatically, so JSON Schema / OpenAPI generation stays intact.

### Negation: `$not`

Prefix any operator with `$not:` to negate the condition:

```txt
filter=deletedAt:$not:$null
filter=status:$not:$eq:active
```

### Multiple conditions for the same field

Repeat the `filter` param:

```txt
?filter=id:$gt:10&filter=id:$lt:100
```

```ts
{ filter: ["id:$gt:10", "id:$lt:100"] }
```

Runtime validation enforces: field allowlist (`filterable`), operator allowlist per field (`ops`), and value type compatibility (including every `$in` value). `$eq` values are cast from the field type: on a `string` field `name:$eq:007` stays `"007"`, on a `number` field `id:10` becomes `10`. Malformed entries are rejected, never ignored; issues point at the entry (`path: ["filter", index]` / `["group", index]`).

Conditions are combined in query order, left to right: `a`, `$or:b`, `c` gives `(a OR b) AND c`. Use groups to change the precedence.

## Filter groups

Groups let you build nested AND/OR boolean logic.

### Assigning conditions to a group: `$g:<id>`

Prefix any filter DSL with `$g:<groupId>:`:

```txt
filter=status:$g:1:$eq:active
```

Within a group, the **first** condition cannot have `$and`/`$or`. Following conditions may be prefixed with `$and` or `$or`.

### Group tree definitions: `group`

Define parent-child relationships between groups using the repeated `group` query parameter. Each entry has the format `id:key:value,key:value`.

Available keys:

- `parent` — parent group id (integer string)
- `join` — how this group joins its parent (`$and` or `$or`)
- `op` — default join for this group's children (optional)

Rules: root group id is always `"0"`. `parent` and `join` are forbidden on group `0`. A `parent` must be `0`, a defined group or a group used by a filter. A group without any condition is rejected. Cycles are rejected. Child groups are resolved in numeric order.

**Example:** `(status == active OR status == postponed) AND (id > 10)`

```txt
?filter=status:$g:1:$eq:active&filter=status:$g:1:$or:$eq:postponed&filter=id:$g:2:$gt:10&group=1:parent:0&group=2:parent:0,join:$and
```

```ts
const parsed = queryParamsSchema().parse({
  filter: ["status:$g:1:$eq:active", "status:$g:1:$or:$eq:postponed", "id:$g:2:$gt:10"],

  group: ["1:parent:0", "2:parent:0,join:$and"],
});

// parsed.pagination.filters
// {
//   type: "and",
//   items: [
//     { type: "or", items: [ ...status filters... ] },
//     { type: "filter", field: "id", condition: { op: "$gt", value: 10, ... } }
//   ]
// }
```

## Discriminated unions

Both `select()` and `paginate()` accept `z.discriminatedUnion()` (or `z.union()` of objects) as `dataSchema`. The `selectable` paths are typed as the union of all member paths.

```ts
const Codec1 = z.object({ id: z.number(), name: z.string() });
const Codec2 = z.object({ id: z.number(), title: z.string() });
const UnionSchema = z.discriminatedUnion("type", [
  Codec1.extend({ type: z.literal("codec1") }),
  Codec2.extend({ type: z.literal("codec2") }),
]);
const VideoSchema = z.object({ type: z.literal("video"), id: z.number(), duration: z.number(), codec: UnionSchema });
const AudioSchema = z.object({ type: z.literal("audio"), id: z.number(), bitrate: z.number() });
const MediaSchema = z.discriminatedUnion("type", [VideoSchema, AudioSchema]);
```

### Compile-time enforcement on `selectable`

The discriminator field **must** be present in `selectable`. Omitting it is a TypeScript error:

```ts
// ✗ Compile error — "type" is missing from selectable
select({
  dataSchema: MediaSchema,
  selectable: ["id", "name"],       // ← TypeScript error
  defaultSelect: "*",
});

// ✓ OK — "type" is included
select({
  dataSchema: MediaSchema,
  selectable: ["id", "name", "type"],
  defaultSelect: "*",
});
```

The same applies to `paginate()`:

```ts
// ✗ Compile error
paginate({
  paginationType: "LIMIT_OFFSET",
  dataSchema: MediaSchema,
  selectable: ["id", "duration"],   // ← missing "type"
  defaultSelect: "*",
  defaultLimit: 20,
  maxLimit: 100,
});

// ✓ OK
paginate({
  paginationType: "LIMIT_OFFSET",
  dataSchema: MediaSchema,
  selectable: ["id", "type", "duration"],
  defaultSelect: ["id", "type"],
  defaultLimit: 20,
  maxLimit: 100,
});
```

### Runtime rejection of explicit `select` without discriminator

Even though the type system ensures the discriminator is in `selectable`, a client could still send a `select` query that omits it. This is rejected at runtime:

```ts
const { queryParamsSchema } = select({
  dataSchema: MediaSchema,
  selectable: ["id", "type", "duration", "bitrate"],
  defaultSelect: ["id", "type"],
});

// ✗ Missing "type" → validation error
queryParamsSchema().safeParse({ select: "id,duration" });
// → 'select must include the discriminator field "type" when using a discriminated union'

// ✓ select=* always works — expands to all selectable fields including the discriminator
queryParamsSchema().parse({ select: "*" });
// → ["id", "type", "duration", "bitrate"]

// ✓ Including the discriminator explicitly
queryParamsSchema().parse({ select: "id,type,duration" });
// → ["id", "type", "duration"]
```

### Union-preserving response validation

When using a discriminated union, `validatorSchema` and `responseSchema` preserve the union structure — each option is projected independently. A response item only needs to match **one** of the union options:

```ts
const { queryParamsSchema, validatorSchema } = select({
  dataSchema: MediaSchema,
  selectable: ["id", "type", "duration", "bitrate"],
  defaultSelect: "*",
});

const parsed = queryParamsSchema().parse({ select: "id,type,duration,bitrate" });
const schema = validatorSchema(parsed.select);

// ✓ Video item — matches VideoSchema option
schema.parse({ data: [{ id: 1, type: "video", duration: 120 }] });

// ✓ Audio item — matches AudioSchema option
schema.parse({ data: [{ id: 2, type: "audio", bitrate: 320 }] });

// ✓ Mixed array — each item matches its own option
schema.parse({
  data: [
    { id: 1, type: "video", duration: 120 },
    { id: 2, type: "audio", bitrate: 320 },
  ],
});

// ✗ Invalid — type "video" with bitrate instead of duration
schema.safeParse({ data: [{ id: 1, type: "video", bitrate: 320 }] });
// → fails validation
```

## Decorative fields

Some fields in your schema may be computed or added manually at runtime (e.g. image URLs, aggregated values) rather than stored in and fetched from the database. Marking them as `decorative` tells zod-paginate that they are **selectable** but must **not be sorted or filtered**.

### Configuration

```ts
import { z } from "zod";
import { paginate } from "zod-paginate";

const ShowSummary = z.object({
  id: z.number(),
  title: z.string(),
  urlAlias: z.string(),
  image: z.string(),
  genres: z.string().nullable(),
});

const PublicFeed = z.object({
  id: z.number(),
  title: z.string(),
  shows: z.array(ShowSummary),
});

const { queryParamsSchema } = paginate({
  paginationType: "LIMIT_OFFSET",
  dataSchema: PublicFeed,
  selectable: ["id", "title", "shows.id", "shows.title", "shows.image", "shows.genres"],
  decorative: ["shows.image"],   // ← added at runtime, not from DB
  sortable: ["id", "title"],     // "shows.image" here would be a type error
  filterable: {
    id: { type: "number", ops: ["$eq"] },
    // "shows.image" here would be a type error
  },
  defaultSelect: "*",
  defaultLimit: 20,
  maxLimit: 100,
});
```

### Parsed output

The parsed payload includes `decorativeSelect` (or `decorativeFields` for `select()`), containing only the decorative fields that were actually requested:

```ts
const parsed = queryParamsSchema().parse({ select: "*" });

parsed.pagination.select;
// → ["id", "title", "shows.id", "shows.title", "shows.image", "shows.genres"]

parsed.pagination.decorativeSelect;
// → ["shows.image"]
```

When none of the requested fields are decorative, `decorativeSelect` is `undefined`.

### Usage in adapters

Your adapter can use `decorativeSelect` to skip those fields when building the database query:

```ts
const { select, decorativeSelect } = parsed.pagination;

// Only query real DB fields
const dbFields = select?.filter(f => !decorativeSelect?.includes(f));
// → ["id", "title", "shows.id", "shows.title", "shows.genres"]

const rows = await db.query(dbFields);

// Then enrich with decorative fields manually
const data = rows.map(row => ({
  ...row,
  shows: row.shows.map(s => ({ ...s, image: buildImageUrl(s) })),
}));
```

### With `select()` standalone

The same option works with `select()` — the output uses `decorativeFields` instead:

```ts
const { queryParamsSchema } = select({
  dataSchema: ShowSummary,
  selectable: ["id", "title", "urlAlias", "image", "genres"],
  decorative: ["image"],
  defaultSelect: "*",
});

const parsed = queryParamsSchema().parse({ select: "id,title,image" });
parsed.select.fields;           // → ["id", "title", "image"]
parsed.select.decorativeFields; // → ["image"]
```

## Extending `queryParamsSchema`

Both `select()` and `paginate()` support extending `queryParamsSchema` with additional fields:

```ts
// paginate()
const parsed = queryParamsSchema({
  search: z.string().optional(),
  locale: z.enum(["en", "fr"]).default("en"),
}).parse({ limit: "10", search: "alice", locale: "fr" });
// parsed.pagination → { type: "LIMIT_OFFSET", limit: 10, … }
// parsed.search     → "alice"
// parsed.locale     → "fr"

// select()
const parsed = queryParamsSchema({ search: z.string().optional() }).parse({
  select: "id,name",
  search: "widget",
});
// parsed.select.fields → ["id", "name"]
// parsed.search → "widget"
```

Extra fields are validated together — errors from both sides are collected in a single `ZodError`.

## End-to-end examples

### LIMIT/OFFSET

```txt
?limit=20&page=1&select=id,status,createdAt&sortBy=createdAt:DESC&filter=status:$ilike:act&filter=id:$gt:10
```

```ts
const parsed = queryParamsSchema().parse({
  limit: "20",
  page: "1",
  select: "id,status,createdAt",
  sortBy: "createdAt:DESC",
  filter: ["status:$ilike:act", "id:$gt:10"],
});

// parsed.pagination
// {
//   type: "LIMIT_OFFSET",
//   limit: 20,
//   page: 1,
//   select: ["id", "status", "createdAt"],
//   sortBy: [{ property: "createdAt", direction: "DESC" }],
//   filters: { type: "and", items: [...] }
// }
```

### CURSOR with coercion

```ts
const { queryParamsSchema } = paginate({
  paginationType: "CURSOR",
  dataSchema: ModelSchema,
  cursorProperty: "id", // z.number() → cursor is coerced to number
  selectable: ["id", "status", "createdAt"],
  defaultSelect: ["id", "createdAt"],
});

const parsed = queryParamsSchema().parse({ cursor: "123", limit: "10" });
// parsed.pagination.cursor → 123 (coerced from "123")
```

### Validating a response

```ts
const { responseSchema } = paginate({
  paginationType: "LIMIT_OFFSET",
  dataSchema: ModelSchema,
  selectable: ["id", "status", "createdAt", "meta.score"],
  defaultSelect: '*',
  defaultLimit: 20,
  maxLimit: 100,
});

responseSchema.parse({
  data: [{ id: 1, status: "active", createdAt: new Date(), meta: { score: 42 } }],
  pagination: { itemsPerPage: 20, totalItems: 1, currentPage: 1, totalPages: 1 },
});

type Response = z.infer<typeof responseSchema>;
// Response["data"][0] → { id?: number; status?: string; createdAt?: Date; meta?: { score: number } }
// Response["pagination"].totalItems → number  ✓
```

## TypeScript reference

<details>
<summary><code>paginate()</code> overloads</summary>

```ts
// Overload 1 — LIMIT_OFFSET
export function paginate<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedPath<TSchema>[],
>(
  config: CommonQueryConfigFromSchema<TSchema, TSelectable[number]> & { paginationType: "LIMIT_OFFSET" },
): PaginateResult<TSchema, TSelectable[number], "LIMIT_OFFSET">;

// Overload 2 — CURSOR
export function paginate<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedPath<TSchema>[],
>(
  config: CommonQueryConfigFromSchema<TSchema, TSelectable[number]> & CursorPaginationConfig<…>,
): PaginateResult<TSchema, TSelectable[number], "CURSOR">;
```

</details>

<details>
<summary><code>select()</code> overloads</summary>

```ts
// Overload 1 — responseType: 'one'
export function select<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedPath<TSchema>[],
>(
  config: SelectConfig<TSchema, TSelectable[number], 'one'> & { responseType: 'one' },
): SelectResult<TSchema, TSelectable[number], 'one'>;

// Overload 2 — responseType: 'many' (default)
export function select<
  TSchema extends DataSchema,
  const TSelectable extends readonly AllowedPath<TSchema>[],
>(
  config: SelectConfig<TSchema, TSelectable[number]> & { responseType?: 'many' },
): SelectResult<TSchema, TSelectable[number], 'many'>;
```

</details>

### Exported types

| Type | Description |
|---|---|
| `DataSchema` | `z.ZodObject \| z.ZodDiscriminatedUnion \| z.ZodUnion` |
| `AllowedPath<TSchema>` | All valid dot-notation paths for a given schema |
| `SelectConfig<TSchema, TSelectable>` | Configuration for `select()` |
| `SelectResult<TSchema, TSelectable, TResponseType?>` | Return type of `select()`. `TResponseType` narrows `validatorSchema` return and `responseType` property. |
| `SelectQueryParams<TSchema, TSelectable>` | Parsed output of `select()` — `{ select: SelectQueryPayload }` |
| `SelectQueryPayload<TSchema, TSelectable, TResponseType?>` | Inner select payload — `{ fields, decorativeFields?, responseType }`. Passed to `validatorSchema()`. |
| `SelectOneQueryPayload<TSchema, TSelectable?>` | Shorthand for `SelectQueryPayload<…, 'one'>` |
| `SelectManyQueryPayload<TSchema, TSelectable?>` | Shorthand for `SelectQueryPayload<…, 'many'>` |
| `SelectResponse<TSchema, TSelect, TResponseType?>` | Response type: `{ data: … }` — array when `'many'`, single object when `'one'` |
| `SelectOneResponse<TSchema, TSelect?>` | Shorthand for `SelectResponse<…, 'one'>` |
| `SelectManyResponse<TSchema, TSelect?>` | Shorthand for `SelectResponse<…, 'many'>` |
| `TypedProjectedData<TSchema, TSelect>` | Projected data item with real value types, deep partial and restricted to the `TSelect` paths (used in response types). See [Typing your responses](#typing-your-responses-no-partial-needed). |
| `DeepPartial<T>` | Recursive partial mirroring the runtime response schema (objects, arrays, unions; atoms, tuples and records untouched) |
| `ProjectedData<TSchema, TSelect>` | Projected data item with `unknown` values (key autocompletion only) |
| `PaginateResult<TSchema, TSelectable?, TType?>` | Return type of `paginate()` |

## Testing routes

`zod-paginate/testing` generates a test suite from a paginator (or a selector) and its DTO. It works with any test framework: pass its `describe` / `it`.

```ts
import { describe, it } from "vitest";
import { configureTesting, describePaginate, describeSelect } from "zod-paginate/testing";

configureTesting({ runner: { describe, it } }); // once, e.g. in a setup file

describePaginate("GET /users", usersPaginator, {
  // Optional: call the real route (e.g. Fastify `app.inject`).
  request: async (query) => {
    const res = await app.inject({ method: "GET", url: "/users", query });
    return { status: res.statusCode, body: res.json() };
  },
});

describeSelect("GET /users/:id", userSelector);
```

Generated tests:

| Section | What is checked |
|---|---|
| `config vs DTO` | Every configured path exists in the DTO; `filterable` types match the DTO field types (in every union member); operators are usable for their type; decorative fields are never sorted or filtered; union discriminators are selectable. |
| `query: pagination` | Defaults, `maxLimit`, `page` / `cursor` per mode, cursor coercion from the DTO type. |
| `query: select` | `*`, each selectable field alone (with the discriminators it needs), every non-selectable DTO leaf refused. |
| `query: discriminator` | Every field of each union variant at once, and a selection missing each required discriminator. |
| `query: sortBy` | Each sortable field `ASC` / `DESC`, multi-sort, every non-sortable DTO leaf refused. |
| `query: filter` | Each allowed operator (plain, `$not`, `field:value` shorthand) with the parsed AST, every enum / literal value, invalid values per type, refused operators, non-filterable fields, all fields combined, an OR group. |
| `response` | Sample items generated from the DTO match it and cover every union variant (nested, in arrays, optional); `responseSchema` and `validatorSchema` accept the responses. |
| `route` | With `request`: accepted queries answer a valid body without unselected fields, rejected ones a 4xx. |

Sample items honor common constraints (formats, lengths, bounds, `multipleOf`, `startsWith`...). For the rest (`refine`, `regex`), a failing test names the paths to fill in.

Options (both functions):

| Option | Description |
|---|---|
| `runner` | `{ describe, it }` of your test framework (defaults to `configureTesting`, then to framework globals). |
| `request` | Calls the real route with a query, returns `{ status, body }`. |
| `baseQuery` | Merged into every query, for params the route requires. |
| `parse` | Parser the route really uses, e.g. `(q) => queryParamsSchema({ locale }).safeParse(q)`. |
| `samples` | `{ items?, overrides?: { [path]: value }, custom?: (schema, context) => { value } \| undefined }`. |
| `filterValues` | (`describePaginate`) Raw filter values per field: `{ slug: { scalar: "my-slug" } }`. |
| `requireAllLeaves` | `["selectable" \| "sortable" \| "filterable"]`: fail when a DTO leaf is not exposed. |
| `cases` | `(cases, config) => cases`: remove, edit or add cases (`makeCase(group, query, valid, { expected, assert })`). |
| `configRules` | `(rules) => rules`: remove or add config rules (`{ id, title, check: (config) => string[] }`). |
| `isRejectedStatus` | Status expected for rejected queries (default: 4xx). |
| `skip` | Sections not to register: `"config"`, `"query"`, `"response"`, `"route"`. |

The building blocks (`buildPaginateCases`, `buildSelectCases`, `sampleItemsFromDto`, `checkConfig`, `listDtoLeafPaths`...) are exported too.

## Adapters

`zod-paginate` is ORM/query-builder agnostic by design. **Adapters** bridge the gap between the parsed output and your data layer.

| Adapter | Description | Link |
|---|---|---|
| **zod-paginate-drizzle** | Drizzle ORM adapter — maps parsed pagination, filters, sorting, and select to Drizzle queries. | [GitHub](https://github.com/nolway/zod-paginate-drizzle) |
