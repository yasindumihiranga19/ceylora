import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import type { Response } from 'express';
import { Prisma } from '../generated/prisma/client.js';

/**
 * A malformed query is a bug in our code, and Prisma's message for it quotes
 * every argument, such as a password hash. Nest would log that message, so
 * only the place it came from is logged.
 */
@Catch(Prisma.PrismaClientValidationError)
export class InvalidQueryFilter implements ExceptionFilter<Error> {
  private readonly logger = new Logger(InvalidQueryFilter.name);

  catch(error: Error, host: ArgumentsHost): void {
    const frames = error.stack
      ?.split('\n')
      .filter((line) => /^\s+at .+:\d+:\d+\)?$/.test(line))
      .join('\n');
    this.logger.error('Invalid database query', frames);

    // The same body as Nest's own answer to an unexpected error.
    host
      .switchToHttp()
      .getResponse<Response>()
      .status(HttpStatus.INTERNAL_SERVER_ERROR)
      .json({ statusCode: 500, message: 'Internal server error' });
  }
}
