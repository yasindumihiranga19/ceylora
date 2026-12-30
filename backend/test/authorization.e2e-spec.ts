import {
  Controller,
  Get,
  type INestApplication,
  Req,
  type Type,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Test } from '@nestjs/testing';
import { PrismaPg } from '@prisma/adapter-pg';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './../src/app.setup.js';
import { TokenService } from './../src/auth/token.service.js';
import {
  Authenticated,
  Public,
  Roles,
} from './../src/authorization/access.decorators.js';
import type { AuthenticatedRequest } from './../src/authorization/request-user.js';
import {
  PrismaClient,
  type RoleName,
} from './../src/generated/prisma/client.js';
import { PrismaService } from './../src/prisma/prisma.service.js';
import { StartupChecks } from './../src/startup/startup-checks.js';

// Every user these tests create uses this domain, so cleanup is precise.
const DOMAIN = 'authz-e2e.ceylora.test';
const HOUR_MS = 60 * 60 * 1000;
const UNKNOWN_ID = '00000000-0000-4000-8000-000000000000';

/** Test-only routes: no real route is protected yet. */
@Controller('access')
class AccessController {
  @Public()
  @Get('public')
  open() {
    return { ok: true };
  }

  @Authenticated()
  @Get('me')
  me(@Req() req: AuthenticatedRequest) {
    return req.user;
  }

  @Roles('SENIOR_SUPER_ADMIN')
  @Get('senior')
  senior() {
    return { ok: true };
  }

  @Roles('SENIOR_SUPER_ADMIN', 'JUNIOR_SUPER_ADMIN')
  @Get('admins')
  admins() {
    return { ok: true };
  }

  @Get('undecorated')
  undecorated() {
    return { ok: true };
  }
}

@Roles('SENIOR_SUPER_ADMIN')
@Controller('senior-area')
class SeniorAreaController {
  @Get()
  inherited() {
    return { ok: true };
  }

  @Public()
  @Get('public')
  open() {
    return { ok: true };
  }

  @Roles('CUSTOMER')
  @Get('customer')
  customer() {
    return { ok: true };
  }
}

@Public()
@Controller('open-area')
class OpenAreaController {
  @Roles('SENIOR_SUPER_ADMIN')
  @Get('senior')
  senior() {
    return { ok: true };
  }
}

@Controller('conflict')
class ConflictController {
  @Public()
  @Roles('CUSTOMER')
  @Get()
  route() {
    return { ok: true };
  }
}

const body = (
  statusCode: number,
  error: string,
  code: string,
  message: string,
) => ({ statusCode, error, code, message });
const UNAUTHORIZED = body(
  401,
  'Unauthorized',
  'UNAUTHORIZED',
  'Authentication is required',
);
const SESSION_REVOKED = body(
  401,
  'Unauthorized',
  'SESSION_REVOKED',
  'This session has been revoked',
);
const ACCOUNT_DISABLED = body(
  403,
  'Forbidden',
  'ACCOUNT_DISABLED',
  'This account has been disabled',
);
const FORBIDDEN = body(
  403,
  'Forbidden',
  'FORBIDDEN',
  'You do not have access to this resource',
);
const SERVICE_UNAVAILABLE = body(
  503,
  'Service Unavailable',
  'SERVICE_UNAVAILABLE',
  'The service is temporarily unavailable',
);

async function createApp(
  controllers: Type[],
  prisma?: PrismaClient,
): Promise<INestApplication<App>> {
  const { AppModule } = await import('./../src/app.module.js');
  let builder = Test.createTestingModule({ imports: [AppModule], controllers });
  if (prisma)
    builder = builder.overrideProvider(PrismaService).useValue(prisma);
  const moduleRef = await builder.compile();
  const app = moduleRef.createNestApplication<INestApplication<App>>();
  configureApp(app);
  return app;
}

describe('Authorization (e2e)', () => {
  let app: INestApplication<App>;
  let prisma: PrismaService;
  let tokens: TokenService;
  let jwt: JwtService;
  let counter = 0;

  const get = (path: string, token?: string, target = app) => {
    const req = request(target.getHttpServer()).get(`/api/${path}`);
    return token ? req.set('Authorization', `Bearer ${token}`) : req;
  };

  const roleId = async (name: RoleName) =>
    (await prisma.role.findUniqueOrThrow({ where: { name } })).id;

  /** A user with a live session and a matching access token. */
  async function signIn(role: RoleName) {
    const user = await prisma.user.create({
      data: {
        firstName: 'E2E',
        email: `${Date.now()}.${++counter}@${DOMAIN}`,
        isEmailVerified: true,
        roles: { create: { roleId: await roleId(role) } },
        sessions: {
          create: {
            refreshTokenHash: `authz-e2e-${Date.now()}-${counter}`,
            expiresAt: new Date(Date.now() + HOUR_MS),
          },
        },
      },
      select: { id: true, sessions: { select: { id: true } } },
    });
    const claims = {
      sub: user.id,
      sid: user.sessions[0].id,
      role,
      // Admins are only ever signed in through MFA.
      ...(role !== 'CUSTOMER' && { mfa: true as const }),
    };
    const { accessToken } = await tokens.signAccessToken(claims);
    return { claims, token: accessToken };
  }

  const deleteTestUsers = () =>
    prisma.user.deleteMany({ where: { email: { endsWith: `@${DOMAIN}` } } });

  beforeAll(async () => {
    app = await createApp([
      AccessController,
      SeniorAreaController,
      OpenAreaController,
    ]);
    await app.init();
    prisma = app.get(PrismaService);
    tokens = app.get(TokenService, { strict: false });
    jwt = app.get(JwtService, { strict: false });
    await deleteTestUsers();
  });

  afterAll(async () => {
    await deleteTestUsers();
    await app.close();
  });

  describe('access policy', () => {
    it('serves a public route with no token or a bad one', async () => {
      await get('access/public').expect(200);
      await get('access/public', 'garbage').expect(200);
    });

    it('gives an authenticated route the verified user', async () => {
      const { claims, token } = await signIn('CUSTOMER');

      await get('access/me').expect(401, UNAUTHORIZED);
      await get('access/me', token).expect(200, {
        id: claims.sub,
        sessionId: claims.sid,
        role: 'CUSTOMER',
      });
    });

    it('limits a route to its listed roles', async () => {
      const senior = await signIn('SENIOR_SUPER_ADMIN');
      const junior = await signIn('JUNIOR_SUPER_ADMIN');
      const customer = await signIn('CUSTOMER');

      await get('access/senior').expect(401, UNAUTHORIZED);
      await get('access/senior', senior.token).expect(200);
      await get('access/senior', junior.token).expect(403, FORBIDDEN);
      await get('access/senior', customer.token).expect(403, FORBIDDEN);

      await get('access/admins', senior.token).expect(200);
      await get('access/admins', junior.token).expect(200);
      await get('access/admins', customer.token).expect(403, FORBIDDEN);
    });

    it('denies a route without a policy, even to a senior admin', async () => {
      const { token } = await signIn('SENIOR_SUPER_ADMIN');

      await get('access/undecorated').expect(401, UNAUTHORIZED);
      await get('access/undecorated', token).expect(403, FORBIDDEN);
    });

    it('lets a method replace its controller policy', async () => {
      const senior = await signIn('SENIOR_SUPER_ADMIN');
      const customer = await signIn('CUSTOMER');

      await get('senior-area', senior.token).expect(200);
      await get('senior-area', customer.token).expect(403, FORBIDDEN);
      await get('senior-area/public').expect(200);
      await get('senior-area/customer', customer.token).expect(200);
      await get('senior-area/customer', senior.token).expect(403, FORBIDDEN);
      await get('open-area/senior').expect(401, UNAUTHORIZED);
      await get('open-area/senior', senior.token).expect(200);
    });

    it('refuses to start with conflicting decorators', async () => {
      const broken = await createApp([ConflictController]);

      await expect(broken.init()).rejects.toThrow(
        'ConflictController.route: conflicting access rules',
      );
      await broken.close();
    });
  });

  describe('access token', () => {
    it('rejects expired, forged, unsigned and wrongly issued tokens', async () => {
      const { claims, token } = await signIn('SENIOR_SUPER_ADMIN');
      const { sub, ...payload } = claims;
      const [header, , signature] = token.split('.');
      const encode = (value: object) =>
        Buffer.from(JSON.stringify(value)).toString('base64url');
      const decoded: object = jwt.decode(token);

      const invalid = {
        expired: await jwt.signAsync(payload, { subject: sub, expiresIn: -1 }),
        wrongSecret: await jwt.signAsync(payload, {
          subject: sub,
          expiresIn: 60,
          secret: 'another-secret-of-at-least-32-characters',
        }),
        wrongAudience: await jwt.signAsync(payload, {
          subject: sub,
          expiresIn: 60,
          audience: 'someone-else',
        }),
        tampered: `${header}.${encode({ ...decoded, sub: UNKNOWN_ID })}.${signature}`,
        unsigned: `${encode({ alg: 'none', typ: 'JWT' })}.${encode(decoded)}.`,
        garbage: 'garbage',
      };

      for (const [name, value] of Object.entries(invalid)) {
        const response = await get('access/me', value);
        expect([name, response.status, response.body]).toEqual([
          name,
          401,
          UNAUTHORIZED,
        ]);
      }
    });

    it('rejects a valid token for a user that does not exist', async () => {
      const { claims } = await signIn('CUSTOMER');
      const { accessToken } = await tokens.signAccessToken({
        ...claims,
        sub: UNKNOWN_ID,
      });

      await get('access/me', accessToken).expect(401, UNAUTHORIZED);
    });
  });

  describe('current database state', () => {
    it('rejects a disabled user', async () => {
      const { claims, token } = await signIn('CUSTOMER');
      await get('access/me', token).expect(200);
      await prisma.user.update({
        where: { id: claims.sub },
        data: { isActive: false },
      });

      await get('access/me', token).expect(403, ACCOUNT_DISABLED);
    });

    it('rejects a revoked session', async () => {
      const { claims, token } = await signIn('CUSTOMER');
      await prisma.session.update({
        where: { id: claims.sid },
        data: { revokedAt: new Date() },
      });

      await get('access/me', token).expect(401, SESSION_REVOKED);
    });

    it('rejects an expired session', async () => {
      const { claims, token } = await signIn('CUSTOMER');
      await prisma.session.update({
        where: { id: claims.sid },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });

      await get('access/me', token).expect(401, UNAUTHORIZED);
    });

    it("rejects a token naming another user's session", async () => {
      const victim = await signIn('SENIOR_SUPER_ADMIN');
      const other = await signIn('CUSTOMER');
      const { accessToken } = await tokens.signAccessToken({
        ...other.claims,
        sid: victim.claims.sid,
      });

      await get('access/me', accessToken).expect(401, UNAUTHORIZED);
    });

    it('applies a role change at once, whatever role the token claims', async () => {
      const { claims, token } = await signIn('SENIOR_SUPER_ADMIN');
      const setRole = async (name: RoleName) =>
        prisma.userRole.update({
          where: { userId: claims.sub },
          data: { roleId: await roleId(name) },
        });
      await get('access/senior', token).expect(200);

      await setRole('CUSTOMER');
      await get('access/senior', token).expect(403, FORBIDDEN);

      await setRole('SENIOR_SUPER_ADMIN');
      await get('access/senior', token).expect(200);
    });
  });

  it('gives a promoted customer no admin access on their old session', async () => {
    const { claims, token } = await signIn('CUSTOMER');
    await prisma.userRole.update({
      where: { userId: claims.sub },
      data: { roleId: await roleId('SENIOR_SUPER_ADMIN') },
    });

    await get('access/senior', token).expect(
      403,
      body(
        403,
        'Forbidden',
        'MFA_REQUIRED',
        'Sign in with multi-factor authentication to continue',
      ),
    );
  });

  describe('database unavailable', () => {
    let offline: INestApplication<App>;

    beforeAll(async () => {
      // The database is lost after startup: without it, nothing starts.
      vi.spyOn(
        StartupChecks.prototype,
        'onApplicationBootstrap',
      ).mockResolvedValueOnce();
      // Nothing listens on port 1, so every query fails with a real error.
      offline = await createApp(
        [AccessController],
        new PrismaClient({
          adapter: new PrismaPg({
            connectionString:
              'postgresql://nobody:unused@127.0.0.1:1/offline_test',
          }),
        }),
      );
      await offline.init();
    });

    afterAll(async () => {
      await offline.close();
    });

    it('denies protected routes with a generic 503', async () => {
      const { token } = await signIn('CUSTOMER');

      await get('access/me', token, offline).expect(503, SERVICE_UNAVAILABLE);
    });

    it('still serves public routes and rejects bad tokens', async () => {
      await get('access/public', undefined, offline).expect(200);
      await get('access/me', 'garbage', offline).expect(401, UNAUTHORIZED);
    });
  });
});
