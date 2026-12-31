import {
  Body,
  Controller,
  Header,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { Request, Response } from 'express';
import type { ActivationResponse } from '../admin-auth/admin-login.service.js';
import { metadataOf, respondWithSession } from '../admin-auth/http-session.js';
import type { MfaSetup } from '../admin-auth/mfa.service.js';
import { KnownDevices } from '../auth/known-devices.js';
import { INVITATION_ACCEPT_THROTTLE } from '../auth/throttling.js';
import { Public } from '../authorization/access.decorators.js';
import {
  type AcceptInvitationDto,
  acceptInvitationSchema,
  type ActivateInvitationDto,
  activateInvitationSchema,
  type InvitationTokenDto,
  invitationTokenSchema,
} from './dto/invitation.dto.js';
import {
  InvitationAcceptanceService,
  type InvitationPreview,
} from './invitation-acceptance.service.js';

/**
 * Public: the emailed token is the credential. It travels in the body only,
 * because URLs end up in logs. Under auth/ so the refresh cookie applies.
 */
@Controller('auth/admin/invitations')
@UseGuards(ThrottlerGuard)
@Throttle(INVITATION_ACCEPT_THROTTLE)
export class InvitationAcceptanceController {
  constructor(
    private readonly acceptance: InvitationAcceptanceService,
    private readonly devices: KnownDevices,
  ) {}

  @Public()
  @Post('validate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  validate(
    @Body({ schema: invitationTokenSchema }) dto: InvitationTokenDto,
  ): Promise<InvitationPreview> {
    return this.acceptance.preview(dto.token);
  }

  /** Password step: returns the MFA setup. No account exists yet. */
  @Public()
  @Post('accept')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  accept(
    @Body({ schema: acceptInvitationSchema }) dto: AcceptInvitationDto,
  ): Promise<MfaSetup> {
    return this.acceptance.accept(dto);
  }

  /** MFA step: creates the account and signs it in. */
  @Public()
  @Post('activate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  async activate(
    @Body({ schema: activateInvitationSchema }) dto: ActivateInvitationDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ActivationResponse> {
    return respondWithSession(
      res,
      this.devices,
      await this.acceptance.activate(dto.token, dto.code, metadataOf(req)),
    );
  }
}
