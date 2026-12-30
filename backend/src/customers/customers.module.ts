import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { CustomerAccountsController } from './customer-accounts.controller.js';
import { CustomerAccountsService } from './customer-accounts.service.js';
import { CustomerProfileController } from './customer-profile.controller.js';
import { CustomerProfileService } from './customer-profile.service.js';

@Module({
  imports: [AuthModule, AuditModule],
  providers: [CustomerProfileService, CustomerAccountsService],
  controllers: [CustomerProfileController, CustomerAccountsController],
})
export class CustomersModule {}
