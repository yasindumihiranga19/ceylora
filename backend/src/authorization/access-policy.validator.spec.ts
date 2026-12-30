import { Controller, Get, Logger, type Type } from '@nestjs/common';
import { DiscoveryModule } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { AccessPolicyValidator } from './access-policy.validator.js';
import { Public, Roles } from './access.decorators.js';

@Roles('SENIOR_SUPER_ADMIN')
@Controller('valid')
class ValidController {
  @Public()
  @Get('open')
  open() {}

  @Get()
  admin() {}
}

@Controller('undecorated')
class UndecoratedController {
  @Get()
  route() {}

  notARoute() {}
}

@Controller('conflict')
class ConflictController {
  @Public()
  @Roles('CUSTOMER')
  @Get()
  route() {}
}

describe('AccessPolicyValidator', () => {
  const start = async (...controllers: Type[]) => {
    const moduleRef = await Test.createTestingModule({
      imports: [DiscoveryModule],
      controllers,
      providers: [AccessPolicyValidator],
    }).compile();
    await moduleRef.init();
  };
  let warned: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    warned = vi.spyOn(Logger.prototype, 'warn').mockReturnValue(undefined);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('accepts valid routes, including a method overriding its controller', async () => {
    await expect(start(ValidController)).resolves.toBeUndefined();
    expect(warned).not.toHaveBeenCalled();
  });

  it('warns about a route without a decorator', async () => {
    await start(UndecoratedController);

    expect(warned).toHaveBeenCalledTimes(1);
    expect(warned).toHaveBeenCalledWith(
      expect.stringContaining('UndecoratedController.route'),
    );
  });

  it('refuses to start with conflicting decorators', async () => {
    await expect(start(ValidController, ConflictController)).rejects.toThrow(
      'ConflictController.route: conflicting access rules',
    );
  });
});
