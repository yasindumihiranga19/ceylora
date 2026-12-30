import {
  Controller,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import {
  ADMIN_READ_THROTTLE,
  ADMIN_WRITE_THROTTLE,
} from '../auth/throttling.js';
import { actorOf } from '../authorization/actor.js';
import { Roles } from '../authorization/access.decorators.js';
import type { AuthenticatedRequest } from '../authorization/request-user.js';
import { idSchema, type Page, type Pagination } from '../common/pagination.js';
import {
  type AdminAccountDetails,
  AdminAccountsService,
  type AdminAccountView,
  listAdminsSchema,
} from './admin-accounts.service.js';

export interface RevokedSessionsResponse {
  revokedSessions: number;
}

/** Senior admins only. There is deliberately no way to change a role. */
@Controller('admin/accounts')
@Roles('SENIOR_SUPER_ADMIN')
@UseGuards(ThrottlerGuard)
export class AdminAccountsController {
  constructor(private readonly accounts: AdminAccountsService) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_READ_THROTTLE)
  list(
    @Query({ schema: listAdminsSchema }) query: Pagination,
  ): Promise<Page<AdminAccountView>> {
    return this.accounts.list(query);
  }

  @Get(':id')
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_READ_THROTTLE)
  get(
    @Param('id', { schema: idSchema }) id: string,
  ): Promise<AdminAccountDetails> {
    return this.accounts.get(id);
  }

  @Post(':id/activate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_WRITE_THROTTLE)
  activate(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<AdminAccountDetails> {
    return this.accounts.activate(id, actorOf(req));
  }

  @Post(':id/deactivate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_WRITE_THROTTLE)
  deactivate(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<AdminAccountDetails> {
    return this.accounts.deactivate(id, actorOf(req));
  }

  @Post(':id/revoke-sessions')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_WRITE_THROTTLE)
  async revokeSessions(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<RevokedSessionsResponse> {
    return {
      revokedSessions: await this.accounts.revokeSessions(id, actorOf(req)),
    };
  }
}
