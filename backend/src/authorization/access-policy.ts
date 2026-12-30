import 'reflect-metadata';
import type { Type } from '@nestjs/common';
import type { RoleName } from '../generated/prisma/client.js';

const ACCESS_RULES_KEY = 'ceylora:access-rules';

/** What a single access decorator declares. */
export type AccessRule =
  | { type: 'public' }
  | { type: 'authenticated' }
  | { type: 'roles'; roles: readonly RoleName[] };

/** The outcome for a route. Anything but an AccessRule means: deny. */
export type AccessPolicy =
  AccessRule | { type: 'missing' } | { type: 'invalid'; reason: string };

/**
 * Records a rule on a controller or a method. Rules accumulate rather than
 * overwrite each other, so contradictory decorators can be detected.
 */
export const accessDecorator =
  (rule: AccessRule): MethodDecorator & ClassDecorator =>
  (target: object, _key?: string | symbol, descriptor?: PropertyDescriptor) => {
    const subject = (descriptor?.value ?? target) as object;
    // Own metadata only: a subclass must not add to its parent's rules.
    const rules = (Reflect.getOwnMetadata(ACCESS_RULES_KEY, subject) ??
      []) as AccessRule[];
    Reflect.defineMetadata(ACCESS_RULES_KEY, [...rules, rule], subject);
  };

/**
 * The policy in force for a route: the method's own rule if it has one,
 * otherwise the controller's, otherwise "missing".
 */
export function resolveAccessPolicy(
  controller: Type,
  handler: object,
): AccessPolicy {
  const rules = (Reflect.getMetadata(ACCESS_RULES_KEY, handler) ??
    Reflect.getMetadata(ACCESS_RULES_KEY, controller)) as
    AccessRule[] | undefined;

  if (!rules) return { type: 'missing' };
  if (rules.length > 1) {
    const names = rules.map((rule) => rule.type).join(', ');
    return { type: 'invalid', reason: `conflicting access rules (${names})` };
  }
  const [rule] = rules;
  if (rule.type === 'roles' && rule.roles.length === 0) {
    return { type: 'invalid', reason: '@Roles() needs at least one role' };
  }
  return rule;
}
