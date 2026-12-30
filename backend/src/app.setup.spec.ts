import {
  Controller,
  Get,
  type INestApplication,
  Logger,
  Req,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import type { Request } from 'express';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { configureApp } from './app.setup.js';
import { Prisma } from './generated/prisma/client.js';

@Controller('ip')
class IpController {
  @Get()
  ip(@Req() req: Request) {
    return { ip: req.ip };
  }

  @Get('bug')
  bug() {
    throw new Prisma.PrismaClientValidationError(
      'Invalid create():\n  data: { passwordHash: "hunter2" }',
      { clientVersion: 'x' },
    );
  }
}

describe('configureApp', () => {
  let app: INestApplication<App>;

  const start = async (proxies: string[]) => {
    const settings: Record<string, string[]> = {
      TRUST_PROXY: proxies,
      CORS_ORIGINS: [],
    };
    const moduleRef = await Test.createTestingModule({
      controllers: [IpController],
      providers: [
        {
          provide: ConfigService,
          useValue: { get: (key: string) => settings[key] },
        },
      ],
    }).compile();
    app = moduleRef.createNestApplication<INestApplication<App>>();
    configureApp(app);
    // One address family, so the caller is always 127.0.0.1.
    await app.listen(0, '127.0.0.1');
  };
  const seenIp = async (proxies: string[], forwardedFor: string) => {
    await start(proxies);
    const { body } = await request(app.getHttpServer())
      .get('/api/ip')
      .set('X-Forwarded-For', forwardedFor);
    return (body as { ip: string }).ip;
  };

  afterEach(() => app.close());

  it('ignores X-Forwarded-For unless a proxy is trusted', async () => {
    expect(await seenIp([], '203.0.113.9')).toBe('127.0.0.1');
  });

  it('ignores it from an address that is not the trusted proxy', async () => {
    expect(await seenIp(['10.0.0.0/8'], '203.0.113.9')).toBe('127.0.0.1');
  });

  it('believes only the part a trusted proxy added', async () => {
    const forged = '198.51.100.1, 203.0.113.9';
    expect(await seenIp(['127.0.0.1'], forged)).toBe('203.0.113.9');
    await app.close();
    const chain = '198.51.100.1, 203.0.113.9, 10.0.0.7';
    expect(await seenIp(['127.0.0.1', '10.0.0.0/8'], chain)).toBe(
      '203.0.113.9',
    );
  });

  it('answers a malformed query with a plain 500, and logs no arguments', async () => {
    const logged = vi
      .spyOn(Logger.prototype, 'error')
      .mockReturnValue(undefined);
    await start([]);

    const { status, body } = await request(app.getHttpServer()).get(
      '/api/ip/bug',
    );

    expect(status).toBe(500);
    expect(body).toEqual({ statusCode: 500, message: 'Internal server error' });
    const output = JSON.stringify(logged.mock.calls);
    expect(output).toContain('IpController.bug');
    expect(output).not.toContain('hunter2');
    logged.mockRestore();
  });
});
