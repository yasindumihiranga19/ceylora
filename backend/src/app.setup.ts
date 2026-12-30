import {
  HttpStatus,
  type INestApplication,
  StandardSchemaValidationPipe,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import cookieParser from 'cookie-parser';
import type { Express, NextFunction, Request, Response } from 'express';
import helmet from 'helmet';
import type { Env } from './config/env.schema.js';
import { InvalidQueryFilter } from './prisma/invalid-query.filter.js';

/** Every route is served under /api. */
export const API_PREFIX = 'api';

/**
 * An HTML form on any website can send other body types without a CORS
 * preflight, for example to sign a visitor in to the attacker's account.
 */
function requireJsonBody(req: Request, res: Response, next: NextFunction) {
  const isEmpty = req.headers['content-length'] === '0';
  // is() returns null if there is no body at all.
  if (isEmpty || req.is('application/json') !== false) return next();
  res.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE).json({
    statusCode: HttpStatus.UNSUPPORTED_MEDIA_TYPE,
    error: 'Unsupported Media Type',
    message: 'Request bodies must be JSON',
  });
}

/** HTTP settings shared by the real server and the e2e tests. */
export function configureApp(app: INestApplication): void {
  const config = app.get<ConfigService<Env, true>>(ConfigService);

  const proxies = config.get('TRUST_PROXY', { infer: true });
  if (proxies.length > 0) {
    // Named addresses only: "true" would let any client choose its own req.ip.
    (app.getHttpAdapter().getInstance() as Express).set('trust proxy', proxies);
  }
  app.use(helmet());
  // Reads the HttpOnly refresh-token cookie; cookies are not signed.
  app.use(cookieParser());
  app.enableCors({
    origin: config.get('CORS_ORIGINS', { infer: true }),
    // Lets the allowlisted frontend send and receive the refresh cookie
    // (fetch with credentials: 'include'). Never combined with origin "*".
    credentials: true,
  });
  app.use(requireJsonBody);
  app.setGlobalPrefix(API_PREFIX);
  // Validates only parameters that declare a schema, e.g. @Body({ schema }).
  app.useGlobalPipes(new StandardSchemaValidationPipe());
  app.useGlobalFilters(new InvalidQueryFilter());
  app.enableShutdownHooks();
}
