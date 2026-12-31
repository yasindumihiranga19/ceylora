import {
  Body,
  Controller,
  Header,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { Request, Response } from 'express';
import { Public } from '../authorization/access.decorators.js';
import {
  type AccessTokenResponse,
  AuthService,
  INVALID_SESSION,
  type LoginResponse,
} from './auth.service.js';
import { loginSchema, type LoginDto } from './dto/login.dto.js';
import { registerSchema, type RegisterDto } from './dto/register.dto.js';
import {
  resendVerificationSchema,
  type ResendVerificationDto,
} from './dto/resend-verification.dto.js';
import {
  verifyEmailSchema,
  type VerifyEmailDto,
} from './dto/verify-email.dto.js';
import { EmailVerificationService } from './email-verification.service.js';
import { KnownDevices } from './known-devices.js';
import {
  clearRefreshCookie,
  readRefreshCookie,
  setRefreshCookie,
} from './refresh-cookie.js';
import {
  LOGIN_THROTTLE,
  REFRESH_THROTTLE,
  REGISTER_THROTTLE,
  RESEND_VERIFICATION_THROTTLE,
  VERIFY_EMAIL_THROTTLE,
} from './throttling.js';

export interface MessageResponse {
  message: string;
}

export const EMAIL_VERIFIED_MESSAGE = 'Email verified successfully';
// Identical whether or not the email exists, so accounts cannot be probed.
export const REGISTRATION_ACCEPTED_MESSAGE =
  'Check your email to continue. If you already have an account, sign in or reset your password';
export const RESEND_VERIFICATION_MESSAGE =
  'If this email belongs to an account awaiting verification, a new verification link has been sent';

// Public per method, not per controller: a new route here is denied until it
// declares its own access.
@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly emailVerification: EmailVerificationService,
    private readonly devices: KnownDevices,
  ) {}

  @Public()
  @Post('register')
  @HttpCode(HttpStatus.ACCEPTED)
  @UseGuards(ThrottlerGuard)
  @Throttle(REGISTER_THROTTLE)
  async register(
    @Body({ schema: registerSchema }) dto: RegisterDto,
    @Req() req: Request,
  ): Promise<MessageResponse> {
    await this.authService.register(dto, {
      ipAddress: req.ip,
      userAgent: req.get('user-agent'),
    });
    return { message: REGISTRATION_ACCEPTED_MESSAGE };
  }

  @Public()
  @Post('verify-email')
  @HttpCode(HttpStatus.OK)
  @UseGuards(ThrottlerGuard)
  @Throttle(VERIFY_EMAIL_THROTTLE)
  async verifyEmail(
    @Body({ schema: verifyEmailSchema }) dto: VerifyEmailDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MessageResponse> {
    const email = await this.emailVerification.verify(dto, {
      ipAddress: req.ip,
      userAgent: req.get('user-agent'),
    });
    await this.devices.rememberOwner(res, email);
    return { message: EMAIL_VERIFIED_MESSAGE };
  }

  @Public()
  @Post('resend-verification')
  @HttpCode(HttpStatus.ACCEPTED)
  @UseGuards(ThrottlerGuard)
  @Throttle(RESEND_VERIFICATION_THROTTLE)
  async resendVerification(
    @Body({ schema: resendVerificationSchema }) dto: ResendVerificationDto,
  ): Promise<MessageResponse> {
    await this.emailVerification.resend(dto.email);
    return { message: RESEND_VERIFICATION_MESSAGE };
  }

  /** Returns an access token; the refresh token is set as an HttpOnly cookie. */
  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @UseGuards(ThrottlerGuard)
  @Throttle(LOGIN_THROTTLE)
  async login(
    @Body({ schema: loginSchema }) dto: LoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<LoginResponse> {
    const { body, refresh } = await this.authService.login(
      dto,
      { userAgent: req.get('user-agent'), ipAddress: req.ip },
      await this.devices.isKnown(req, dto.email),
    );
    setRefreshCookie(res, refresh.token, refresh.expiresAt);
    await this.devices.rememberSession(res, refresh.sessionId);
    return body;
  }

  /** Rotates the refresh cookie and returns a new access token. */
  @Public()
  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @UseGuards(ThrottlerGuard)
  @Throttle(REFRESH_THROTTLE)
  async refresh(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<AccessTokenResponse> {
    const rawToken = readRefreshCookie(req);
    if (!rawToken) throw new UnauthorizedException(INVALID_SESSION);

    try {
      const { body, refresh } = await this.authService.refresh(rawToken);
      setRefreshCookie(res, refresh.token, refresh.expiresAt);
      return body;
    } catch (error) {
      // A dead token is useless to the client: remove it.
      if (error instanceof UnauthorizedException) clearRefreshCookie(res);
      throw error;
    }
  }

  /** Revokes the current session and clears the cookie. Safe to repeat. Public: the refresh cookie is the credential. */
  @Public()
  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  async logout(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    const rawToken = readRefreshCookie(req);
    if (rawToken) await this.authService.logout(rawToken);
    clearRefreshCookie(res);
  }
}
