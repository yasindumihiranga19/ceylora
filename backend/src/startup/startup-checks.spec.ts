import { ConfigService } from '@nestjs/config';
import { randomBytes, randomUUID } from 'node:crypto';
import { InMemoryPrisma } from '../../test/support/in-memory-prisma.js';
import { MfaSecretCipher } from '../admin-auth/mfa-secret-cipher.js';
import { generateTotpSecret } from '../admin-auth/totp.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import { StartupChecks } from './startup-checks.js';

const KEY_1 = randomBytes(32).toString('base64');
const KEY_2 = randomBytes(32).toString('base64');

const cipherWith = (first?: string, second?: string) =>
  new MfaSecretCipher(
    new ConfigService({
      MFA_ENCRYPTION_KEY: first,
      MFA_ENCRYPTION_KEYS: second ? [`2:${second}`] : [],
      MFA_ENCRYPTION_ACTIVE_VERSION: second ? 2 : 1,
    }) as ConstructorParameters<typeof MfaSecretCipher>[0],
  );

describe('StartupChecks', () => {
  let prisma: InMemoryPrisma;
  let audit: { unsafe: boolean; unguarded: boolean };

  const start = (cipher: MfaSecretCipher, environment = 'development') =>
    new StartupChecks(
      prisma as unknown as PrismaService,
      cipher,
      new ConfigService({ NODE_ENV: environment }) as ConstructorParameters<
        typeof StartupChecks
      >[2],
    ).onApplicationBootstrap();
  const store = (cipher: MfaSecretCipher) => {
    const userId = randomUUID();
    const secretEncrypted = cipher.encrypt(generateTotpSecret(), userId);
    prisma.insert('adminMfa', { userId, secretEncrypted });
  };

  beforeEach(() => {
    prisma = new InMemoryPrisma();
    audit = { unsafe: false, unguarded: false };
    Object.assign(prisma, { $queryRaw: () => Promise.resolve([audit]) });
  });

  it('starts without records, and with every key they need', async () => {
    await start(cipherWith(KEY_1));
    store(cipherWith(KEY_1));
    store(cipherWith(KEY_1, KEY_2));
    await start(cipherWith(KEY_1, KEY_2));
  });

  it('names a missing key', async () => {
    store(cipherWith(KEY_1));
    await expect(start(cipherWith(undefined, KEY_2))).rejects.toThrow(
      'not configured: v1',
    );
  });

  it('names a wrong key, without showing it', async () => {
    store(cipherWith(KEY_1));
    store(cipherWith(KEY_1, KEY_2));
    const error = await start(cipherWith(KEY_2, KEY_1)).catch(
      (e: unknown) => e as Error,
    );
    expect(error?.message).toContain('none of their stored secrets: v1, v2');
    expect(error?.message).not.toContain(KEY_1);
    expect(error?.message).not.toContain(KEY_2);
  });

  it('checks unfinished invitations too', async () => {
    const accountId = randomUUID();
    prisma.insert('adminInvitationEnrollment', {
      invitationId: randomUUID(),
      accountId,
      secretEncrypted: cipherWith(KEY_1).encrypt(
        generateTotpSecret(),
        accountId,
      ),
    });
    await start(cipherWith(KEY_1));
    await expect(start(cipherWith(KEY_2))).rejects.toThrow('v1');
  });

  it('is not stopped by one damaged record', async () => {
    store(cipherWith(KEY_1));
    store(cipherWith(KEY_1));
    prisma.rows.adminMfa[1].userId = randomUUID();
    await start(cipherWith(KEY_1));
  });

  it.each([
    [{ unsafe: true, unguarded: false }, 'can alter audit records'],
    [{ unsafe: false, unguarded: true }, 'triggers are missing'],
  ])('refuses %j in production only', async (state, message) => {
    audit = state;
    await expect(start(cipherWith(KEY_1), 'production')).rejects.toThrow(
      message,
    );
    await start(cipherWith(KEY_1));
  });
});
