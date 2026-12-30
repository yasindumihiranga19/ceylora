import { Injectable } from '@nestjs/common';
import type { Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { UpdateProfileDto } from './dto/profile.dto.js';

const profileSelect = {
  id: true,
  firstName: true,
  lastName: true,
  email: true,
  phoneNumber: true,
  isEmailVerified: true,
  createdAt: true,
} as const satisfies Prisma.UserSelect;

export type CustomerProfile = Prisma.UserGetPayload<{
  select: typeof profileSelect;
}>;

/**
 * A customer's own data. The id must be the verified caller's, never one from
 * the request's input.
 */
@Injectable()
export class CustomerProfileService {
  constructor(private readonly prisma: PrismaService) {}

  get(userId: string): Promise<CustomerProfile> {
    return this.prisma.user.findUniqueOrThrow({
      where: { id: userId },
      select: profileSelect,
    });
  }

  update(
    userId: string,
    { firstName, lastName, phoneNumber }: UpdateProfileDto,
  ): Promise<CustomerProfile> {
    return this.prisma.user.update({
      where: { id: userId },
      data: { firstName, lastName, phoneNumber },
      select: profileSelect,
    });
  }
}
