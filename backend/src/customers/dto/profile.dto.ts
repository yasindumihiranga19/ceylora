import { z } from 'zod';
import { clearableText, firstNameField } from '../../auth/dto/fields.js';

// Strict: anything else, such as "email", "isActive" or "role", is rejected.
// The email address cannot be changed yet: the new one would have to be
// verified first, which needs a place to keep it until then.
export const updateProfileSchema = z
  .strictObject({
    firstName: firstNameField().optional(),
    lastName: clearableText('Last name', 100),
    phoneNumber: clearableText('Phone number', 20),
  })
  .refine((dto) => Object.values(dto).some((value) => value !== undefined), {
    error: 'At least one field is required',
  });

export type UpdateProfileDto = z.infer<typeof updateProfileSchema>;
