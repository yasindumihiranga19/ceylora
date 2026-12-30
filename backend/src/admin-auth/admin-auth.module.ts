import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { AdminAuthController } from './admin-auth.controller.js';
import { AdminLoginService } from './admin-login.service.js';
import { MfaSecretCipher } from './mfa-secret-cipher.js';
import { MfaService } from './mfa.service.js';

@Module({
  imports: [AuthModule, AuditModule],
  providers: [AdminLoginService, MfaService, MfaSecretCipher],
  controllers: [AdminAuthController],
  exports: [AdminLoginService, MfaService, MfaSecretCipher],
})
export class AdminAuthModule {}
