import { Module } from '@nestjs/common';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { MfaService } from '../admin-auth/mfa.service.js';
import { AuditModule } from '../audit/audit.module.js';
import { PrismaModule } from '../prisma/prisma.module.js';
import { RecoveryService } from './recovery.service.js';

/** Not part of AppModule: nothing here is reachable over HTTP. */
@Module({
  imports: [PrismaModule, AuditModule],
  providers: [RecoveryService, MfaService, MfaSecretCipher],
})
export class RecoveryModule {}
