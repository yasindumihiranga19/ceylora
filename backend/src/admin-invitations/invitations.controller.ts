import {
  Body,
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
  INVITATION_EMAIL_THROTTLE,
} from '../auth/throttling.js';
import { actorOf } from '../authorization/actor.js';
import { Roles } from '../authorization/access.decorators.js';
import type { AuthenticatedRequest } from '../authorization/request-user.js';
import { idSchema, type Page } from '../common/pagination.js';
import {
  type CreateInvitationDto,
  createInvitationSchema,
  type ListInvitationsDto,
  listInvitationsSchema,
} from './dto/invitation.dto.js';
import {
  type InvitationDeliveryResponse,
  InvitationService,
  type InvitationView,
} from './invitation.service.js';

/** Senior admins only. No response ever contains an invitation token. */
@Controller('admin/invitations')
@Roles('SENIOR_SUPER_ADMIN')
@UseGuards(ThrottlerGuard)
export class InvitationsController {
  constructor(private readonly invitations: InvitationService) {}

  @Post()
  @Header('Cache-Control', 'no-store')
  @Throttle(INVITATION_EMAIL_THROTTLE)
  create(
    @Body({ schema: createInvitationSchema }) dto: CreateInvitationDto,
    @Req() req: AuthenticatedRequest,
  ): Promise<InvitationDeliveryResponse> {
    return this.invitations.create(dto.email, actorOf(req));
  }

  @Get()
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_READ_THROTTLE)
  list(
    @Query({ schema: listInvitationsSchema }) query: ListInvitationsDto,
  ): Promise<Page<InvitationView>> {
    return this.invitations.list(query);
  }

  @Get(':id')
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_READ_THROTTLE)
  get(@Param('id', { schema: idSchema }) id: string): Promise<InvitationView> {
    return this.invitations.get(id);
  }

  @Post(':id/resend')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(INVITATION_EMAIL_THROTTLE)
  resend(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<InvitationDeliveryResponse> {
    return this.invitations.resend(id, actorOf(req));
  }

  @Post(':id/revoke')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(ADMIN_WRITE_THROTTLE)
  revoke(
    @Param('id', { schema: idSchema }) id: string,
    @Req() req: AuthenticatedRequest,
  ): Promise<InvitationView> {
    return this.invitations.revoke(id, actorOf(req));
  }
}
