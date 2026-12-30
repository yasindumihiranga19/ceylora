import { Test, TestingModule } from '@nestjs/testing';
import { Body, Controller, INestApplication, Post } from '@nestjs/common';
import request from 'supertest';
import { App } from 'supertest/types.js';
import { z } from 'zod';
import { configureApp } from './../src/app.setup.js';
import { Public } from './../src/authorization/access.decorators.js';

const ALLOWED_ORIGIN = 'http://localhost:5173';
const OTHER_ORIGIN = 'http://evil.example';

const probeSchema = z.strictObject({ name: z.string() });

/** Test-only route: no real route accepts input yet. */
@Public()
@Controller('probe')
class ProbeController {
  @Post()
  echo(@Body({ schema: probeSchema }) body: z.infer<typeof probeSchema>) {
    return body;
  }
}

describe('App (e2e)', () => {
  let app: INestApplication<App>;

  beforeAll(async () => {
    // Real environment variables win over .env, so the run is predictable.
    vi.stubEnv('CORS_ORIGINS', ALLOWED_ORIGIN);
    vi.stubEnv('EMAIL_VERIFICATION_URL', 'http://localhost:5173/verify-email');
    // Imported after stubbing: the environment is read when the module loads.
    const { AppModule } = await import('./../src/app.module.js');

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
      controllers: [ProbeController],
    }).compile();

    app = moduleFixture.createNestApplication();
    configureApp(app);
    await app.init();
  });

  afterAll(async () => {
    await app.close();
    vi.unstubAllEnvs();
  });

  it('serves the sample route under /api', () => {
    return request(app.getHttpServer())
      .get('/api')
      .expect(200)
      .expect('Hello World!');
  });

  it('no longer serves routes without the prefix', () => {
    return request(app.getHttpServer()).get('/').expect(404);
  });

  it('sends security headers', async () => {
    const { headers } = await request(app.getHttpServer()).get('/api');

    expect(headers['content-security-policy']).toContain("default-src 'self'");
    expect(headers['strict-transport-security']).toBeDefined();
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['x-powered-by']).toBeUndefined();
  });

  it('allows a listed origin', () => {
    return request(app.getHttpServer())
      .options('/api')
      .set('Origin', ALLOWED_ORIGIN)
      .set('Access-Control-Request-Method', 'GET')
      .expect(204)
      .expect('Access-Control-Allow-Origin', ALLOWED_ORIGIN);
  });

  it('grants nothing to an unlisted origin', async () => {
    const { headers } = await request(app.getHttpServer())
      .get('/api')
      .set('Origin', OTHER_ORIGIN);

    expect(headers['access-control-allow-origin']).toBeUndefined();
  });

  it('accepts a body that matches the schema', () => {
    return request(app.getHttpServer())
      .post('/api/probe')
      .send({ name: 'tea' })
      .expect(201)
      .expect({ name: 'tea' });
  });

  it('rejects a body with unexpected fields', () => {
    return request(app.getHttpServer())
      .post('/api/probe')
      .send({ name: 'tea', role: 'admin' })
      .expect(400);
  });
});
