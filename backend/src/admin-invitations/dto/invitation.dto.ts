import { z } from 'zod';
import { totpCodeField } from '../../admin-auth/dto/mfa.dto.js';
import {
  emailField,
  firstNameField,
  lastNameField,
  newPasswordField,
  requiredString,
} from '../../auth/dto/fields.js';
import { SECURE_TOKEN_PATTERN } from '../../auth/secure-token.js';
import { paginationFields } from '../../common/pagination.js';
import { AdminInvitationStatus } from '../../generated/prisma/client.js';

// Strict everywhere: a "role" is rejected, never silently ignored. When
// accepting, so is an "email": both come from the invitation alone.

export const createInvitationSchema = z.strictObject({ email: emailField() });

export const listInvitationsSchema = z.strictObject({
  ...paginationFields,
  status: z.enum(AdminInvitationStatus).optional(),
});

const token = requiredString('Token').regex(SECURE_TOKEN_PATTERN, {
  error: 'Token is not a valid invitation token',
});

export const invitationTokenSchema = z.strictObject({ token });

export const acceptInvitationSchema = z.strictObject({
  token,
  firstName: firstNameField(),
  lastName: lastNameField(),
  password: newPasswordField(),
});

export const activateInvitationSchema = z.strictObject({
  token,
  code: totpCodeField,
});

export type CreateInvitationDto = z.infer<typeof createInvitationSchema>;
export type ListInvitationsDto = z.infer<typeof listInvitationsSchema>;
export type InvitationTokenDto = z.infer<typeof invitationTokenSchema>;
export type AcceptInvitationDto = z.infer<typeof acceptInvitationSchema>;
export type ActivateInvitationDto = z.infer<typeof activateInvitationSchema>;
