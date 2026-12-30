import {
  Controller,
  Get,
  Header,
  Param,
  Query,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { ADMIN_READ_THROTTLE } from '../auth/throttling.js';
import { Roles } from '../authorization/access.decorators.js';
import { idSchema } from '../common/pagination.js';
import {
  type ListAuditLogsDto,
  listAuditLogsSchema,
} from './audit-logs.dto.js';
import {
  type AuditLogPage,
  AuditLogsService,
  type AuditLogView,
} from './audit-logs.service.js';

/** Senior admins only, and read-only: the log has no write or delete route. */
@Controller('admin/audit-logs')
@Roles('SENIOR_SUPER_ADMIN')
@UseGuards(ThrottlerGuard)
@Throttle(ADMIN_READ_THROTTLE)
export class AuditLogsController {
  constructor(private readonly auditLogs: AuditLogsService) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  list(
    @Query({ schema: listAuditLogsSchema }) query: ListAuditLogsDto,
  ): Promise<AuditLogPage> {
    return this.auditLogs.list(query);
  }

  @Get(':id')
  @Header('Cache-Control', 'no-store')
  get(@Param('id', { schema: idSchema }) id: string): Promise<AuditLogView> {
    return this.auditLogs.get(id);
  }
}
