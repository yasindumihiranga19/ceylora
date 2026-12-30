import {
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  HttpStatus,
  Patch,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { Response } from 'express';
import { CustomerPasswordService } from '../auth/customer-password.service.js';
import {
  type ChangePasswordDto,
  changePasswordSchema,
} from '../auth/dto/password.dto.js';
import { clearRefreshCookie } from '../auth/refresh-cookie.js';
import {
  CHANGE_PASSWORD_THROTTLE,
  PROFILE_READ_THROTTLE,
  PROFILE_WRITE_THROTTLE,
} from '../auth/throttling.js';
import { Roles } from '../authorization/access.decorators.js';
import { actorOf } from '../authorization/actor.js';
import type { AuthenticatedRequest } from '../authorization/request-user.js';
import {
  type CustomerProfile,
  CustomerProfileService,
} from './customer-profile.service.js';
import {
  type UpdateProfileDto,
  updateProfileSchema,
} from './dto/profile.dto.js';

/** The signed-in customer's own account. No route takes a customer id. */
@Controller('customers/me')
@Roles('CUSTOMER')
@UseGuards(ThrottlerGuard)
export class CustomerProfileController {
  constructor(
    private readonly profiles: CustomerProfileService,
    private readonly passwords: CustomerPasswordService,
  ) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  @Throttle(PROFILE_READ_THROTTLE)
  get(@Req() req: AuthenticatedRequest): Promise<CustomerProfile> {
    return this.profiles.get(req.user.id);
  }

  @Patch()
  @Header('Cache-Control', 'no-store')
  @Throttle(PROFILE_WRITE_THROTTLE)
  update(
    @Body({ schema: updateProfileSchema }) dto: UpdateProfileDto,
    @Req() req: AuthenticatedRequest,
  ): Promise<CustomerProfile> {
    return this.profiles.update(req.user.id, dto);
  }

  /** Ends every session, this one included: the customer signs in again. */
  @Post('password')
  @HttpCode(HttpStatus.NO_CONTENT)
  @Throttle(CHANGE_PASSWORD_THROTTLE)
  async changePassword(
    @Body({ schema: changePasswordSchema }) dto: ChangePasswordDto,
    @Req() req: AuthenticatedRequest,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    await this.passwords.change(dto, actorOf(req));
    clearRefreshCookie(res);
  }
}
