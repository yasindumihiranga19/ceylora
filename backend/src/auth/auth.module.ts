import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { ThrottlerModule } from '@nestjs/throttler';
import type { Env } from '../config/env.schema.js';
import { MailModule } from '../mail/mail.module.js';
import { AuthService } from './auth.service.js';
import { AuthController } from './auth.controller.js';
import { EmailVerificationService } from './email-verification.service.js';
import { SessionService } from './session.service.js';
import { throttlerOptions } from './throttling.js';
import { jwtModuleOptions, TokenService } from './token.service.js';

@Module({
  imports: [
    MailModule,
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService<Env, true>) =>
        jwtModuleOptions(config),
    }),
    ThrottlerModule.forRoot(throttlerOptions),
  ],
  providers: [
    AuthService,
    EmailVerificationService,
    SessionService,
    TokenService,
  ],
  exports: [AuthService, SessionService, TokenService],
  controllers: [AuthController],
})
export class AuthModule {}
