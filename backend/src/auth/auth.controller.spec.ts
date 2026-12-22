import { ConflictException } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { AuthController } from './auth.controller.js';
import { AuthService, type RegisteredUser } from './auth.service.js';
import type { RegisterDto } from './dto/register.dto.js';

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

describe('AuthController', () => {
  let controller: AuthController;
  // Mocked so the test never reaches Prisma or the database.
  const authService = { register: vi.fn() };

  beforeEach(async () => {
    vi.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [{ provide: AuthService, useValue: authService }],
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
});
