import { Module } from '@nestjs/common';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { AuditModule } from '../audit/audit.module.js';
import { PrismaModule } from '../prisma/prisma.module.js';
import { KeyRotationService } from './key-rotation.service.js';

/** Not part of AppModule: nothing here is reachable over HTTP. */
@Module({
  imports: [PrismaModule, AuditModule],
  providers: [KeyRotationService, MfaSecretCipher],
})
export class KeyRotationModule {}
