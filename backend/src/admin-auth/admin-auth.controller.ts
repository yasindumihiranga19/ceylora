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
import type { AuthResult, LoginResponse } from '../auth/auth.service.js';
import { loginSchema, type LoginDto } from '../auth/dto/login.dto.js';
import { setRefreshCookie } from '../auth/refresh-cookie.js';
import type { SessionMetadata } from '../auth/session.service.js';
import { LOGIN_THROTTLE, MFA_THROTTLE } from '../auth/throttling.js';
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
import { type MfaSetup, MfaService } from './mfa.service.js';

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
  ) {}

  /** Password step: returns a challenge, never a token. */
  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(LOGIN_THROTTLE)
  login(
    @Body({ schema: loginSchema }) dto: LoginDto,
  ): Promise<AdminChallengeResponse> {
    return this.adminLogin.login(dto);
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
    return respond(
      res,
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
    return respond(
      res,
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
    return respond(
      res,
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
        req.user.id,
        dto.code,
      ),
    };
  }
}

const metadataOf = (req: Request): SessionMetadata => ({
  userAgent: req.get('user-agent'),
  ipAddress: req.ip,
});

/** The refresh token goes in the cookie only, never in the body. */
function respond<TBody>(
  res: Response,
  { body, refresh }: AuthResult<TBody>,
): TBody {
  setRefreshCookie(res, refresh.token, refresh.expiresAt);
  return body;
}
