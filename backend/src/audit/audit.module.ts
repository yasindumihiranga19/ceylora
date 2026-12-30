import { Module } from '@nestjs/common';
import { AuditService } from './audit.service.js';

/** Writing only, and imports nothing, so any module can use it without a cycle. */
@Module({ providers: [AuditService], exports: [AuditService] })
export class AuditModule {}
