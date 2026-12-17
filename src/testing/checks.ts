import {
  isPathCoveredBySelection,
  type PaginateRuntimeConfig,
  type SelectableRuntimeConfig,
} from '../main';
import { OPS_BY_TYPE } from './filters';
import {
  fieldTypesAt,
  isUnderPath,
  listDiscriminators,
  listDtoLeafPaths,
  pathExists,
} from './schema';

/** A consistency rule between a route config and its DTO; returns one message per problem. */
export interface ConfigRule<TConfig> {
  id: string;
  title: string;
  check: (config: TConfig) => string[];
}

function missingPaths(
  config: SelectableRuntimeConfig,
  option: string,
  paths: readonly string[],
): string[] {
  return paths
    .filter((path) => !pathExists(config.dataSchema, path))
    .map((path) => `${option}: "${path}" does not exist in the DTO`);
}

function selectablePathsExist(config: SelectableRuntimeConfig): string[] {
  return [
    ...missingPaths(config, 'selectable', config.selectable),
    ...missingPaths(config, 'decorative', config.decorative),
    ...missingPaths(
      config,
      'defaultSelect',
      config.defaultSelect === '*' ? [] : config.defaultSelect,
    ),
  ];
}

function decorativeAreSelectable(config: SelectableRuntimeConfig): string[] {
  return config.decorative
    .filter((field) => !config.selectable.includes(field))
    .map((field) => `decorative: "${field}" is not selectable`);
}

/** Without a selectable discriminator, the fields of its union cannot be selected explicitly. */
function discriminatorsSelectable(config: SelectableRuntimeConfig): string[] {
  const issues: string[] = [];
  for (const { prefix, path } of listDiscriminators(config.dataSchema)) {
    const usesUnion = config.selectable.some((f) => isUnderPath(f, prefix));
    if (usesUnion && !isPathCoveredBySelection(config.selectable, path)) {
      issues.push(
        `selectable: discriminator "${path}" is required to select fields of "${prefix || '(root)'}"`,
      );
    }
  }
  if (config.defaultSelect !== '*') {
    for (const { prefix, path } of listDiscriminators(config.dataSchema)) {
      const usesUnion = config.defaultSelect.some((f) => isUnderPath(f, prefix));
      if (usesUnion && !isPathCoveredBySelection(config.defaultSelect, path)) {
        issues.push(`defaultSelect: missing discriminator "${path}"`);
      }
    }
  }
  return issues;
}

/** Rules shared by `select()` and `paginate()` configs. */
export function selectConfigRules(): ConfigRule<SelectableRuntimeConfig>[] {
  return [
    {
      id: 'path-exists',
      title: 'every configured path exists in the DTO',
      check: selectablePathsExist,
    },
    {
      id: 'decorative',
      title: 'decorative fields are selectable',
      check: decorativeAreSelectable,
    },
    {
      id: 'discriminators',
      title: 'union discriminators are selectable',
      check: discriminatorsSelectable,
    },
  ];
}

export function paginateConfigRules(): ConfigRule<PaginateRuntimeConfig>[] {
  return [
    {
      id: 'path-exists',
      title: 'every configured path exists in the DTO',
      check: (config) => [
        ...selectablePathsExist(config),
        ...missingPaths(config, 'sortable', config.sortable),
        ...missingPaths(config, 'filterable', Object.keys(config.filterable)),
        ...missingPaths(
          config,
          'defaultSortBy',
          config.defaultSortBy.map((s) => s.property),
        ),
        ...missingPaths(
          config,
          'cursorProperty',
          config.cursorProperty === undefined ? [] : [config.cursorProperty],
        ),
      ],
    },
    {
      id: 'decorative',
      title: 'decorative fields are selectable, never sorted nor filtered',
      check: (config) => [
        ...decorativeAreSelectable(config),
        ...config.decorative
          .filter((f) => config.sortable.includes(f) || Object.hasOwn(config.filterable, f))
          .map((f) => `decorative: "${f}" must not be sortable or filterable`),
      ],
    },
    {
      id: 'discriminators',
      title: 'union discriminators are selectable',
      check: discriminatorsSelectable,
    },
    {
      id: 'filter-type',
      title: 'filterable types match the DTO field types (every union member)',
      check: (config) =>
        Object.entries(config.filterable).flatMap(([field, { type }]) => {
          const types = fieldTypesAt(config.dataSchema, field);
          if (type === 'any' || types.size === 0 || types.has(undefined) || types.has(type)) {
            return [];
          }
          const found = [...types].join(' | ');
          return [`filterable: "${field}" is declared as ${type} but the DTO field is ${found}`];
        }),
    },
    {
      id: 'filter-ops',
      title: 'filterable operators are usable for their type',
      check: (config) =>
        Object.entries(config.filterable).flatMap(([field, { type, ops }]) =>
          ops
            .filter((op) => !OPS_BY_TYPE[type].includes(op))
            .map((op) => `filterable: "${op}" on "${field}" (${type}) is always rejected`),
        ),
    },
  ];
}

export type LeafRequirement = 'selectable' | 'sortable' | 'filterable';

/** DTO leaf paths missing from `selectable` / `sortable` / `filterable` (decorative excluded). */
export function findUncoveredLeaves(
  config: SelectableRuntimeConfig & Partial<Pick<PaginateRuntimeConfig, 'sortable' | 'filterable'>>,
  requirement: LeafRequirement,
): string[] {
  const covered = (leaf: string): boolean => {
    if (requirement === 'filterable') return Object.hasOwn(config.filterable ?? {}, leaf);
    if (requirement === 'sortable') return (config.sortable ?? []).includes(leaf);
    return isPathCoveredBySelection(config.selectable, leaf);
  };
  return listDtoLeafPaths(config.dataSchema).filter(
    (leaf) => !config.decorative.includes(leaf) && !covered(leaf),
  );
}

/** Run rules and return every problem as `"<rule id>: <message>"`. */
export function checkConfig<TConfig>(
  config: TConfig,
  rules: readonly ConfigRule<TConfig>[],
): string[] {
  return rules.flatMap((rule) => rule.check(config).map((message) => `${rule.id}: ${message}`));
}
