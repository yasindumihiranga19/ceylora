import { Module } from '@nestjs/common';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { MfaService } from '../admin-auth/mfa.service.js';
import { AuditModule } from '../audit/audit.module.js';
import { PrismaModule } from '../prisma/prisma.module.js';
import { BootstrapService } from './bootstrap.service.js';

/**
 * Only what the command needs: no controllers, and not part of AppModule, so
 * nothing here is reachable over HTTP. Needs a global ConfigModule.
 */
@Module({
  imports: [PrismaModule, AuditModule],
  providers: [BootstrapService, MfaService, MfaSecretCipher],
})
export class BootstrapModule {}
