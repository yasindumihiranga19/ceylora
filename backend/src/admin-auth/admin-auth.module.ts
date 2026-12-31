import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { MailModule } from '../mail/mail.module.js';
import { AdminAuthController } from './admin-auth.controller.js';
import { AdminLoginService } from './admin-login.service.js';
import { MfaSecretCipher } from './mfa-secret-cipher.js';
import { MfaService } from './mfa.service.js';
import { SignInLinkService } from './sign-in-link.service.js';

@Module({
  imports: [AuthModule, AuditModule, MailModule],
  providers: [
    AdminLoginService,
    MfaService,
    MfaSecretCipher,
    SignInLinkService,
  ],
  controllers: [AdminAuthController],
  exports: [AdminLoginService, MfaService, MfaSecretCipher],
})
export class AdminAuthModule {}
