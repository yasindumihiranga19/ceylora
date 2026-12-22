import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Env } from '../config/env.schema.js';
import { createMailer, Mailer } from './mailer.js';

@Module({
  providers: [
    {
      provide: Mailer,
      inject: [ConfigService],
      // Throws in production, so the app refuses to start without a provider.
      useFactory: (config: ConfigService<Env, true>) =>
        createMailer(config.get('NODE_ENV', { infer: true })),
    },
  ],
  exports: [Mailer],
})
export class MailModule {}
