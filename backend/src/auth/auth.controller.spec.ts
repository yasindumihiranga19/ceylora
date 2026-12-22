import {
  BadRequestException,
  ConflictException,
  HttpStatus,
} from '@nestjs/common';
import { HTTP_CODE_METADATA } from '@nestjs/common/constants.js';
import { Test, TestingModule } from '@nestjs/testing';
import {
  AuthController,
  EMAIL_VERIFIED_MESSAGE,
  RESEND_VERIFICATION_MESSAGE,
} from './auth.controller.js';
import { AuthService, type RegisteredUser } from './auth.service.js';
import type { RegisterDto } from './dto/register.dto.js';
import {
  EmailVerificationService,
  INVALID_VERIFICATION_LINK,
} from './email-verification.service.js';

const dto: RegisterDto = {
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  password: 'Cinnamon#2026',
  phoneNumber: '+94771234567',
};

const registeredUser: RegisteredUser = {
  id: '3f1c2b8e-6a4d-4f6e-9b1a-2c7d8e9f0a1b',
  firstName: 'Nimal',
  lastName: 'Perera',
  email: 'nimal@ceylora.example',
  phoneNumber: '+94771234567',
  isEmailVerified: false,
  role: 'CUSTOMER',
  createdAt: new Date('2026-12-22T10:00:00Z'),
};

const TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';

/** The @HttpCode() set on a handler, read without detaching the method. */
const statusCodeOf = (method: keyof AuthController): unknown =>
  Reflect.getMetadata(
    HTTP_CODE_METADATA,
    Object.getOwnPropertyDescriptor(AuthController.prototype, method)
      ?.value as object,
  );

describe('AuthController', () => {
  let controller: AuthController;
  // Mocked so the test never reaches Prisma, the mailer or the database.
  const authService = { register: vi.fn() };
  const emailVerification = { verify: vi.fn(), resend: vi.fn() };

  beforeEach(async () => {
    vi.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [
        { provide: AuthService, useValue: authService },
        { provide: EmailVerificationService, useValue: emailVerification },
      ],
    }).compile();

    controller = module.get<AuthController>(AuthController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  describe('register', () => {
    it('passes the validated DTO to AuthService.register', async () => {
      authService.register.mockResolvedValue(registeredUser);

      await controller.register(dto);

      expect(authService.register).toHaveBeenCalledTimes(1);
      expect(authService.register).toHaveBeenCalledWith(dto);
    });

    it('returns the safe user from the service', async () => {
      authService.register.mockResolvedValue(registeredUser);

      await expect(controller.register(dto)).resolves.toEqual(registeredUser);
    });

    it('propagates service errors such as a duplicate email', async () => {
      const conflict = new ConflictException(
        'An account with this email already exists',
      );
      authService.register.mockRejectedValue(conflict);

      await expect(controller.register(dto)).rejects.toBe(conflict);
    });
  });

  describe('verifyEmail', () => {
    it('verifies the token and confirms with 200 OK', async () => {
      emailVerification.verify.mockResolvedValue(undefined);

      await expect(controller.verifyEmail({ token: TOKEN })).resolves.toEqual({
        message: EMAIL_VERIFIED_MESSAGE,
      });
      expect(emailVerification.verify).toHaveBeenCalledWith(TOKEN);
      expect(statusCodeOf('verifyEmail')).toBe(HttpStatus.OK);
    });

    it('propagates an invalid or expired link', async () => {
      const invalid = new BadRequestException(INVALID_VERIFICATION_LINK);
      emailVerification.verify.mockRejectedValue(invalid);

      await expect(controller.verifyEmail({ token: TOKEN })).rejects.toBe(
        invalid,
      );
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
});
