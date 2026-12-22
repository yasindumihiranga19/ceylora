import {
  type INestApplication,
  StandardSchemaValidationPipe,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import type { Env } from './config/env.schema.js';

/** Every route is served under /api. */
export const API_PREFIX = 'api';

/** HTTP settings shared by the real server and the e2e tests. */
export function configureApp(app: INestApplication): void {
  const config = app.get<ConfigService<Env, true>>(ConfigService);

  app.use(helmet());
  // Reads the HttpOnly refresh-token cookie; cookies are not signed.
  app.use(cookieParser());
  app.enableCors({
    origin: config.get('CORS_ORIGINS', { infer: true }),
    // Lets the allowlisted frontend send and receive the refresh cookie
    // (fetch with credentials: 'include'). Never combined with origin "*".
    credentials: true,
  });
  app.setGlobalPrefix(API_PREFIX);
  // Validates only parameters that declare a schema, e.g. @Body({ schema }).
  app.useGlobalPipes(new StandardSchemaValidationPipe());
  app.enableShutdownHooks();
}
