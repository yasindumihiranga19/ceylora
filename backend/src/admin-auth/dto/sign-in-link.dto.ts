import { z } from 'zod';
import { emailField, requiredString } from '../../auth/dto/fields.js';
import { SIGN_IN_LINK_TOKEN_PATTERN } from '../sign-in-link.service.js';

export const requestSignInLinkSchema = z.strictObject({ email: emailField() });
export const useSignInLinkSchema = z.strictObject({
  token: requiredString('Token').regex(SIGN_IN_LINK_TOKEN_PATTERN, {
    error: 'Token is not valid',
  }),
});

export type RequestSignInLinkDto = z.infer<typeof requestSignInLinkSchema>;
export type UseSignInLinkDto = z.infer<typeof useSignInLinkSchema>;
