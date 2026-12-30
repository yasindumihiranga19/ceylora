import {
  Injectable,
  Logger,
  type OnModuleInit,
  type Type,
} from '@nestjs/common';
import { PATH_METADATA } from '@nestjs/common/constants.js';
import { DiscoveryService, MetadataScanner } from '@nestjs/core';
import { resolveAccessPolicy } from './access-policy.js';

/**
 * Checks every route's access decorators at startup, so a contradiction stops
 * the app instead of surfacing in production. The guards deny such routes too.
 */
@Injectable()
export class AccessPolicyValidator implements OnModuleInit {
  private readonly logger = new Logger(AccessPolicyValidator.name);

  constructor(
    private readonly discovery: DiscoveryService,
    private readonly scanner: MetadataScanner,
  ) {}

  onModuleInit(): void {
    const errors: string[] = [];

    for (const { metatype } of this.discovery.getControllers()) {
      if (!metatype) continue;
      const controller = metatype as Type;
      const prototype = controller.prototype as Record<string, () => unknown>;

      for (const name of this.scanner.getAllMethodNames(prototype)) {
        const handler = prototype[name];
        if (!Reflect.hasMetadata(PATH_METADATA, handler)) continue;

        const route = `${controller.name}.${name}`;
        const policy = resolveAccessPolicy(controller, handler);
        if (policy.type === 'invalid') {
          errors.push(`${route}: ${policy.reason}`);
        } else if (policy.type === 'missing') {
          this.logger.warn(
            `${route} has no access decorator: every request to it is denied`,
          );
        }
      }
    }

    if (errors.length > 0) {
      throw new Error(`Invalid access configuration:\n${errors.join('\n')}`);
    }
  }
}
