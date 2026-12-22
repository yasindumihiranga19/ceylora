import { Module } from '@nestjs/common';
import { MailModule } from '../mail/mail.module.js';
import { AuthService } from './auth.service.js';
import { AuthController } from './auth.controller.js';
import { EmailVerificationService } from './email-verification.service.js';

@Module({
  imports: [MailModule],
  providers: [AuthService, EmailVerificationService],
  exports: [AuthService],
  controllers: [AuthController],
})
export class AuthModule {}
