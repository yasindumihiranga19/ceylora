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
import type { RequestOrigin } from '../audit/audit-events.js';
import { Public } from '../authorization/access.decorators.js';
import type { MessageResponse } from './auth.controller.js';
import { CustomerPasswordService } from './customer-password.service.js';
import {
  type ForgotPasswordDto,
  forgotPasswordSchema,
  type ResetPasswordDto,
  resetPasswordSchema,
} from './dto/password.dto.js';
import { KnownDevices } from './known-devices.js';
import { clearRefreshCookie } from './refresh-cookie.js';
import {
  FORGOT_PASSWORD_THROTTLE,
  RESET_PASSWORD_THROTTLE,
} from './throttling.js';

// Identical whether or not the email exists, so accounts cannot be probed.
export const FORGOT_PASSWORD_MESSAGE =
  'If this email belongs to an account, a password reset link has been sent';
export const PASSWORD_RESET_MESSAGE =
  'Password changed. Sign in with your new password';

const originOf = (req: Request): RequestOrigin => ({
  ipAddress: req.ip,
  userAgent: req.get('user-agent'),
});

/** For customers who cannot sign in. */
@Controller('auth')
@UseGuards(ThrottlerGuard)
export class PasswordResetController {
  constructor(
    private readonly passwords: CustomerPasswordService,
    private readonly devices: KnownDevices,
  ) {}

  @Public()
  @Post('forgot-password')
  @HttpCode(HttpStatus.ACCEPTED)
  @Throttle(FORGOT_PASSWORD_THROTTLE)
  async forgotPassword(
    @Body({ schema: forgotPasswordSchema }) dto: ForgotPasswordDto,
    @Req() req: Request,
  ): Promise<MessageResponse> {
    await this.passwords.requestReset(dto.email, originOf(req));
    return { message: FORGOT_PASSWORD_MESSAGE };
  }

  /** Does not sign in: every session ends, in this browser too. */
  @Public()
  @Post('reset-password')
  @HttpCode(HttpStatus.OK)
  @Header('Cache-Control', 'no-store')
  @Throttle(RESET_PASSWORD_THROTTLE)
  async resetPassword(
    @Body({ schema: resetPasswordSchema }) dto: ResetPasswordDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MessageResponse> {
    const email = await this.passwords.reset(dto, originOf(req));
    clearRefreshCookie(res);
    // So the owner can sign in even while someone is guessing.
    await this.devices.rememberOwner(res, email);
    return { message: PASSWORD_RESET_MESSAGE };
  }
}
