import {
  BadRequestException,
  HttpStatus,
  UnauthorizedException,
} from '@nestjs/common';
import {
  GUARDS_METADATA,
  HEADERS_METADATA,
  HTTP_CODE_METADATA,
} from '@nestjs/common/constants.js';
import { Test, TestingModule } from '@nestjs/testing';
import { ThrottlerGuard } from '@nestjs/throttler';
import type { Request, Response } from 'express';
import {
  AuthController,
  EMAIL_VERIFIED_MESSAGE,
  REGISTRATION_ACCEPTED_MESSAGE,
  RESEND_VERIFICATION_MESSAGE,
} from './auth.controller.js';
import { AuthService, INVALID_SESSION } from './auth.service.js';
import { KnownDevices } from './known-devices.js';
import { REFRESH_COOKIE_NAME } from './refresh-cookie.js';
import type { RegisterDto } from './dto/register.dto.js';
import {
  EmailVerificationService,
  INVALID_VERIFICATION_LINK,
} from './email-verification.service.js';

const dto: RegisterDto = {
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  phoneNumber: '+94771234567',
};

const TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';

/** Route metadata on a handler, read without detaching the method. */
const metadataOf = (key: string, method: keyof AuthController): unknown =>
  Reflect.getMetadata(
    key,
    Object.getOwnPropertyDescriptor(AuthController.prototype, method)
      ?.value as object,
  );
const statusCodeOf = (method: keyof AuthController): unknown =>
  metadataOf(HTTP_CODE_METADATA, method);

const SESSION_TOKEN = `7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a.${TOKEN}`;
const REFRESH = {
  token: SESSION_TOKEN,
  sessionId: '7d6c5b4a-3f2e-4d1c-9b8a-7f6e5d4c3b2a',
  expiresAt: new Date('2026-12-29T10:00:00Z'),
};
const ACCESS_BODY = {
  accessToken: 'header.payload.signature',
  tokenType: 'Bearer' as const,
  expiresIn: 900,
};

const mockRequest = (cookies: Record<string, string> = {}) =>
  ({
    cookies,
    ip: '203.0.113.7',
    get: (name: string) =>
      name.toLowerCase() === 'user-agent' ? 'Mozilla/5.0' : undefined,
  }) as unknown as Request;

const mockResponse = () => {
  const res = { cookie: vi.fn(), clearCookie: vi.fn() };
  return { res, typed: res as unknown as Response };
};

describe('AuthController', () => {
  let controller: AuthController;
  // Mocked so the test never reaches Prisma, the mailer or the database.
  const authService = {
    register: vi.fn(),
    login: vi.fn(),
    refresh: vi.fn(),
    logout: vi.fn(),
  };
  const emailVerification = { verify: vi.fn(), resend: vi.fn() };
  const devices = {
    rememberSession: vi.fn(),
    rememberOwner: vi.fn(),
    isKnown: vi.fn(),
  };

  beforeEach(async () => {
    vi.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [
        { provide: AuthService, useValue: authService },
        { provide: EmailVerificationService, useValue: emailVerification },
        { provide: KnownDevices, useValue: devices },
      ],
    })
      // Rate limiting is covered by the e2e tests.
      .overrideGuard(ThrottlerGuard)
      .useValue({ canActivate: () => true })
      .compile();

    controller = module.get<AuthController>(AuthController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  describe('register', () => {
    const register = () => controller.register(dto, mockRequest());

    it('passes the validated DTO and request origin to AuthService', async () => {
      await register();

      expect(authService.register).toHaveBeenCalledTimes(1);
      expect(authService.register).toHaveBeenCalledWith(dto, {
        ipAddress: '203.0.113.7',
        userAgent: 'Mozilla/5.0',
      });
    });

    it('answers 202 with a fixed message only', async () => {
      await expect(register()).resolves.toEqual({
        message: REGISTRATION_ACCEPTED_MESSAGE,
      });
      expect(statusCodeOf('register')).toBe(HttpStatus.ACCEPTED);
    });

    it('propagates unexpected service errors', async () => {
      const failure = new Error('database down');
      authService.register.mockRejectedValue(failure);

      await expect(register()).rejects.toBe(failure);
    });
  });

  describe('verifyEmail', () => {
    it('verifies the token and confirms with 200 OK', async () => {
      emailVerification.verify.mockResolvedValue('nimal@ceylora.example');
      const body = { token: TOKEN, password: 'Cinnamon#2026' };
      const { typed } = mockResponse();

      await expect(
        controller.verifyEmail(body, mockRequest(), typed),
      ).resolves.toEqual({ message: EMAIL_VERIFIED_MESSAGE });
      expect(devices.rememberOwner).toHaveBeenCalledWith(
        typed,
        'nimal@ceylora.example',
      );
      expect(emailVerification.verify).toHaveBeenCalledWith(body, {
        ipAddress: '203.0.113.7',
        userAgent: 'Mozilla/5.0',
      });
      expect(statusCodeOf('verifyEmail')).toBe(HttpStatus.OK);
    });

    it('propagates an invalid or expired link', async () => {
      const invalid = new BadRequestException(INVALID_VERIFICATION_LINK);
      emailVerification.verify.mockRejectedValue(invalid);

      await expect(
        controller.verifyEmail(
          { token: TOKEN, password: 'Cinnamon#2026' },
          mockRequest(),
          mockResponse().typed,
        ),
      ).rejects.toBe(invalid);
      expect(devices.rememberOwner).not.toHaveBeenCalled();
    });
  });

  describe('resendVerification', () => {
    it('requests a resend and answers 202 Accepted', async () => {
      emailVerification.resend.mockResolvedValue(undefined);

      await expect(
        controller.resendVerification({ email: 'nimal@ceylora.example' }),
      ).resolves.toEqual({ message: RESEND_VERIFICATION_MESSAGE });
      expect(emailVerification.resend).toHaveBeenCalledWith(
        'nimal@ceylora.example',
      );
      expect(statusCodeOf('resendVerification')).toBe(HttpStatus.ACCEPTED);
    });

    it('gives the same answer for any email, so accounts cannot be probed', async () => {
      emailVerification.resend.mockResolvedValue(undefined);

      const known = await controller.resendVerification({
        email: 'nimal@ceylora.example',
      });
      const unknown = await controller.resendVerification({
        email: 'nobody@ceylora.example',
      });

      expect(unknown).toEqual(known);
    });
  });

  describe('rate limiting and caching', () => {
    it.each(['login', 'refresh', 'resendVerification'] as const)(
      'applies ThrottlerGuard to %s',
      (method) => {
        expect(metadataOf(GUARDS_METADATA, method)).toContain(ThrottlerGuard);
      },
    );

    it('does not throttle logout, which is cheap and must always work', () => {
      expect(metadataOf(GUARDS_METADATA, 'logout')).toBeUndefined();
    });

    it.each(['register', 'verifyEmail'] as const)('throttles %s', (method) => {
      expect(metadataOf(GUARDS_METADATA, method)).toContain(ThrottlerGuard);
    });

    it.each(['login', 'refresh'] as const)(
      'marks %s responses Cache-Control: no-store',
      (method) => {
        expect(metadataOf(HEADERS_METADATA, method)).toContainEqual({
          name: 'Cache-Control',
          value: 'no-store',
        });
      },
    );
  });

  describe('login', () => {
    const loginDto = { email: 'nimal@ceylora.example', password: 'x' };
    const loginBody = {
      ...ACCESS_BODY,
      user: {
        id: '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b',
        firstName: 'Nimal',
        lastName: 'Perera',
        email: 'nimal@ceylora.example',
        role: 'CUSTOMER' as const,
      },
    };

    it('passes the DTO, user agent, IP and whether the browser is known, answering 200', async () => {
      devices.isKnown.mockResolvedValueOnce(true);
      authService.login.mockResolvedValue({
        body: loginBody,
        refresh: REFRESH,
      });
      const { typed } = mockResponse();

      await controller.login(loginDto, mockRequest(), typed);

      expect(authService.login).toHaveBeenCalledWith(
        loginDto,
        { userAgent: 'Mozilla/5.0', ipAddress: '203.0.113.7' },
        true,
      );
      expect(devices.rememberSession).toHaveBeenCalledWith(
        typed,
        REFRESH.sessionId,
      );
      expect(statusCodeOf('login')).toBe(HttpStatus.OK);
    });

    it('sets the refresh cookie and returns only the body', async () => {
      authService.login.mockResolvedValue({
        body: loginBody,
        refresh: REFRESH,
      });
      const { res, typed } = mockResponse();

      const body = await controller.login(loginDto, mockRequest(), typed);

      expect(body).toEqual(loginBody);
      expect(JSON.stringify(body)).not.toContain(SESSION_TOKEN);
      expect(res.cookie).toHaveBeenCalledWith(
        REFRESH_COOKIE_NAME,
        SESSION_TOKEN,
        expect.objectContaining({
          httpOnly: true,
          secure: true,
          sameSite: 'strict',
          expires: REFRESH.expiresAt,
        }),
      );
    });

    it('sets no cookie when login fails', async () => {
      const failure = new UnauthorizedException('Invalid email or password');
      authService.login.mockRejectedValue(failure);
      const { res, typed } = mockResponse();

      await expect(
        controller.login(loginDto, mockRequest(), typed),
      ).rejects.toBe(failure);
      expect(res.cookie).not.toHaveBeenCalled();
      expect(devices.rememberSession).not.toHaveBeenCalled();
    });
  });

  describe('refresh', () => {
    it('rotates using the cookie, sets the new cookie and returns the access token', async () => {
      const rotated = {
        ...REFRESH,
        token: `${REFRESH.sessionId}.${'n'.repeat(43)}`,
      };
      authService.refresh.mockResolvedValue({
        body: ACCESS_BODY,
        refresh: rotated,
      });
      const { res, typed } = mockResponse();

      const body = await controller.refresh(
        mockRequest({ [REFRESH_COOKIE_NAME]: SESSION_TOKEN }),
        typed,
      );

      expect(authService.refresh).toHaveBeenCalledWith(SESSION_TOKEN);
      expect(body).toEqual(ACCESS_BODY);
      expect(res.cookie).toHaveBeenCalledWith(
        REFRESH_COOKIE_NAME,
        rotated.token,
        expect.objectContaining({ expires: REFRESH.expiresAt }),
      );
      expect(statusCodeOf('refresh')).toBe(HttpStatus.OK);
    });

    it('answers 401 without a cookie, never calling the service', async () => {
      const { typed } = mockResponse();

      await expect(controller.refresh(mockRequest(), typed)).rejects.toThrow(
        new UnauthorizedException(INVALID_SESSION),
      );
      expect(authService.refresh).not.toHaveBeenCalled();
    });

    it('clears the cookie when the token is rejected', async () => {
      const rejected = new UnauthorizedException(INVALID_SESSION);
      authService.refresh.mockRejectedValue(rejected);
      const { res, typed } = mockResponse();

      await expect(
        controller.refresh(
          mockRequest({ [REFRESH_COOKIE_NAME]: SESSION_TOKEN }),
          typed,
        ),
      ).rejects.toBe(rejected);
      expect(res.clearCookie).toHaveBeenCalledWith(
        REFRESH_COOKIE_NAME,
        expect.objectContaining({ path: '/api/auth' }),
      );
    });

    it('keeps the cookie on an unexpected server error', async () => {
      authService.refresh.mockRejectedValue(new Error('db down'));
      const { res, typed } = mockResponse();

      await expect(
        controller.refresh(
          mockRequest({ [REFRESH_COOKIE_NAME]: SESSION_TOKEN }),
          typed,
        ),
      ).rejects.toThrow('db down');
      expect(res.clearCookie).not.toHaveBeenCalled();
    });
  });

  describe('logout', () => {
    it('revokes the session and clears the cookie, answering 204', async () => {
      authService.logout.mockResolvedValue(undefined);
      const { res, typed } = mockResponse();

      await controller.logout(
        mockRequest({ [REFRESH_COOKIE_NAME]: SESSION_TOKEN }),
        typed,
      );

      expect(authService.logout).toHaveBeenCalledWith(SESSION_TOKEN);
      expect(res.clearCookie).toHaveBeenCalledTimes(1);
      expect(statusCodeOf('logout')).toBe(HttpStatus.NO_CONTENT);
    });

    it('still clears the cookie when there is no session to revoke', async () => {
      const { res, typed } = mockResponse();

      await controller.logout(mockRequest(), typed);

      expect(authService.logout).not.toHaveBeenCalled();
      expect(res.clearCookie).toHaveBeenCalledTimes(1);
    });
  });
});
