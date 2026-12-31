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
import type { LoginResponse } from '../auth/auth.service.js';
import { loginSchema, type LoginDto } from '../auth/dto/login.dto.js';
import { KnownDevices } from '../auth/known-devices.js';
import {
  LOGIN_THROTTLE,
  MFA_THROTTLE,
  SIGN_IN_LINK_THROTTLE,
  USE_SIGN_IN_LINK_THROTTLE,
} from '../auth/throttling.js';
import { actorOf } from '../authorization/actor.js';
import { Public, Roles } from '../authorization/access.decorators.js';
import type { AuthenticatedRequest } from '../authorization/request-user.js';
import {
  type ActivationResponse,
  type AdminChallengeResponse,
  AdminLoginService,
  type RecoveryLoginResponse,
} from './admin-login.service.js';
import {
  type MfaCodeDto,
  mfaCodeSchema,
  type MfaRecoverDto,
  mfaRecoverSchema,
  type MfaSetupDto,
  mfaSetupSchema,
  type RegenerateCodesDto,
  regenerateCodesSchema,
} from './dto/mfa.dto.js';
import {
  type RequestSignInLinkDto,
  requestSignInLinkSchema,
  type UseSignInLinkDto,
  useSignInLinkSchema,
} from './dto/sign-in-link.dto.js';
import { metadataOf, respondWithSession } from './http-session.js';
import { type MfaSetup, MfaService } from './mfa.service.js';
import { SignInLinkService } from './sign-in-link.service.js';

// Identical whether or not the email exists, so accounts cannot be probed.
export const SIGN_IN_LINK_MESSAGE =
  'If this email belongs to an admin, a link to continue signing in has been sent';
export const SIGN_IN_LINK_USED_MESSAGE =
  'You can now sign in on this browser with your password and authenticator';

export interface RecoveryCodesResponse {
  recoveryCodes: string[];
}

/**
 * Admin sign-in. The public MFA routes accept no one without a challenge
 * token, which only a correct admin password produces. Refresh and logout are
 * shared with customers: /auth/refresh and /auth/logout.
 */
@Controller('auth/admin')
@UseGuards(ThrottlerGuard)
export class AdminAuthController {
  constructor(
    private readonly adminLogin: AdminLoginService,
    private readonly mfa: MfaService,
    private readonly devices: KnownDevices,
    private readonly links: SignInLinkService,
  ) {}

  /** Password step: returns a challenge, never a token. */
  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(LOGIN_THROTTLE)
  async login(
    @Body({ schema: loginSchema }) dto: LoginDto,
    @Req() req: Request,
  ): Promise<AdminChallengeResponse> {
    return this.adminLogin.login(
      dto,
      await this.devices.isKnown(req, dto.email),
    );
  }

  /** For an admin whom strangers keep out: see SignInLinkService. */
  @Public()
  @Post('sign-in-link')
  @HttpCode(HttpStatus.ACCEPTED)
  @Throttle(SIGN_IN_LINK_THROTTLE)
  requestSignInLink(
    @Body({ schema: requestSignInLinkSchema }) dto: RequestSignInLinkDto,
    @Req() req: Request,
  ): { message: string } {
    void this.links.send(dto.email, metadataOf(req));
    return { message: SIGN_IN_LINK_MESSAGE };
  }

  /** Makes this browser known. The password and MFA are still needed. */
  @Public()
  @Post('sign-in-link/use')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(USE_SIGN_IN_LINK_THROTTLE)
  async useSignInLink(
    @Body({ schema: useSignInLinkSchema }) dto: UseSignInLinkDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<{ message: string }> {
    const email = await this.links.use(dto.token, metadataOf(req));
    await this.devices.rememberOwner(res, email);
    return { message: SIGN_IN_LINK_USED_MESSAGE };
  }

  @Public()
  @Post('mfa/setup')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(MFA_THROTTLE)
  setup(@Body({ schema: mfaSetupSchema }) dto: MfaSetupDto): Promise<MfaSetup> {
    return this.adminLogin.setup(dto.challengeToken);
  }

  @Public()
  @Post('mfa/activate')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(MFA_THROTTLE)
  async activate(
    @Body({ schema: mfaCodeSchema }) dto: MfaCodeDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ActivationResponse> {
    return respondWithSession(
      res,
      this.devices,
      await this.adminLogin.activate(
        dto.challengeToken,
        dto.code,
        metadataOf(req),
      ),
    );
  }

  @Public()
  @Post('mfa/verify')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(MFA_THROTTLE)
  async verify(
    @Body({ schema: mfaCodeSchema }) dto: MfaCodeDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<LoginResponse> {
    return respondWithSession(
      res,
      this.devices,
      await this.adminLogin.verify(
        dto.challengeToken,
        dto.code,
        metadataOf(req),
      ),
    );
  }

  @Public()
  @Post('mfa/recover')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(MFA_THROTTLE)
  async recover(
    @Body({ schema: mfaRecoverSchema }) dto: MfaRecoverDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<RecoveryLoginResponse> {
    return respondWithSession(
      res,
      this.devices,
      await this.adminLogin.recover(
        dto.challengeToken,
        dto.recoveryCode,
        metadataOf(req),
      ),
    );
  }

  /** Replaces every recovery code. Needs a fresh authenticator code. */
  @Roles('SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN')
  @Post('mfa/recovery-codes')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(MFA_THROTTLE)
  async regenerateRecoveryCodes(
    @Body({ schema: regenerateCodesSchema }) dto: RegenerateCodesDto,
    @Req() req: AuthenticatedRequest,
  ): Promise<RecoveryCodesResponse> {
    return {
      recoveryCodes: await this.mfa.regenerateRecoveryCodes(
        actorOf(req),
        dto.code,
      ),
    };
  }
}
