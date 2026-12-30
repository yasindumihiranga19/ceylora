import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module.js';
import { AdminAuthController } from './admin-auth.controller.js';
import { AdminLoginService } from './admin-login.service.js';
import { MfaSecretCipher } from './mfa-secret-cipher.js';
import { MfaService } from './mfa.service.js';

@Module({
  imports: [AuthModule],
  providers: [AdminLoginService, MfaService, MfaSecretCipher],
  controllers: [AdminAuthController],
  exports: [AdminLoginService, MfaService],
})
export class AdminAuthModule {}
