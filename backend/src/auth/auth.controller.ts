import { Body, Controller, HttpCode, HttpStatus, Post } from '@nestjs/common';
import { AuthService } from './auth.service.js';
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

export interface MessageResponse {
  message: string;
}

export const EMAIL_VERIFIED_MESSAGE = 'Email verified successfully';
// Identical whether or not the email exists, so accounts cannot be probed.
export const RESEND_VERIFICATION_MESSAGE =
  'If this email belongs to an account awaiting verification, a new verification link has been sent';

@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly emailVerification: EmailVerificationService,
  ) {}

  @Post('register')
  register(@Body({ schema: registerSchema }) dto: RegisterDto) {
    return this.authService.register(dto);
  }

  @Post('verify-email')
  @HttpCode(HttpStatus.OK)
  async verifyEmail(
    @Body({ schema: verifyEmailSchema }) dto: VerifyEmailDto,
  ): Promise<MessageResponse> {
    await this.emailVerification.verify(dto.token);
    return { message: EMAIL_VERIFIED_MESSAGE };
  }

  @Post('resend-verification')
  @HttpCode(HttpStatus.ACCEPTED)
  async resendVerification(
    @Body({ schema: resendVerificationSchema }) dto: ResendVerificationDto,
  ): Promise<MessageResponse> {
    await this.emailVerification.resend(dto.email);
    return { message: RESEND_VERIFICATION_MESSAGE };
  }
}
