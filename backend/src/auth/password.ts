import { argon2id, hash } from 'argon2';

/** The one way passwords are hashed. Slow by design: never call it inside a transaction. */
export const hashPassword = (password: string): Promise<string> =>
  hash(password, { type: argon2id });
