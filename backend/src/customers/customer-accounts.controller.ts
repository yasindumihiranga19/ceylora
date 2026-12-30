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
import type { RevokedSessionsResponse } from '../admin-accounts/admin-accounts.controller.js';
import {
  ADMIN_READ_THROTTLE,
  ADMIN_WRITE_THROTTLE,
} from '../auth/throttling.js';
import { Roles } from '../authorization/access.decorators.js';
import { actorOf } from '../authorization/actor.js';
import type { AuthenticatedRequest } from '../authorization/request-user.js';
import { idSchema, type Page } from '../common/pagination.js';
import {
  CustomerAccountsService,
  type CustomerDetails,
  type CustomerSummary,
  type ListCustomersDto,
  listCustomersSchema,
} from './customer-accounts.service.js';

/** Both admin roles may look; only senior admins may change anything. */
@Controller('admin/customers')
@Roles('SENIOR_SUPER_ADMIN')
@UseGuards(ThrottlerGuard)
export class CustomerAccountsController {
  constructor(private readonly customers: CustomerAccountsService) {}

  @Get()
  @Roles('SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN')
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_READ_THROTTLE)
  list(
    @Query({ schema: listCustomersSchema }) query: ListCustomersDto,
  ): Promise<Page<CustomerSummary>> {
    return this.customers.list(query);
  }

  @Get(':id')
  @Roles('SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN')
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_READ_THROTTLE)
  get(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<CustomerDetails> {
    return this.customers.view(id, actorOf(req));
  }

  @Post(':id/activate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_WRITE_THROTTLE)
  activate(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<CustomerDetails> {
    return this.customers.activate(id, actorOf(req));
  }

  @Post(':id/deactivate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_WRITE_THROTTLE)
  deactivate(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<CustomerDetails> {
    return this.customers.deactivate(id, actorOf(req));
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
      revokedSessions: await this.customers.revokeSessions(id, actorOf(req)),
    };
  }
}
