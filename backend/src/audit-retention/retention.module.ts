import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { PrismaModule } from '../prisma/prisma.module.js';
import { RetentionService } from './retention.service.js';

/** Not part of AppModule: the running application cannot purge anything. */
@Module({
  imports: [PrismaModule, AuditModule],
  providers: [RetentionService],
})
export class RetentionModule {}
