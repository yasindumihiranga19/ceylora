import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AdminAccountsModule } from './admin-accounts/admin-accounts.module.js';
import { AdminAuthModule } from './admin-auth/admin-auth.module.js';
import { AdminInvitationsModule } from './admin-invitations/admin-invitations.module.js';
import { AppController } from './app.controller.js';
import { AppService } from './app.service.js';
import { envSchema } from './config/env.schema.js';
import { PrismaModule } from './prisma/prisma.module.js';
import { AuditLogsModule } from './audit-logs/audit-logs.module.js';
import { AuthModule } from './auth/auth.module.js';
import { CustomersModule } from './customers/customers.module.js';
import { AuthorizationModule } from './authorization/authorization.module.js';
import { StartupChecks } from './startup/startup-checks.js';

@Module({
  imports: [
    // Loads .env and fails startup if the environment is invalid.
    ConfigModule.forRoot({
      isGlobal: true,
      validationSchema: envSchema,
    }),
    PrismaModule,
    AuthModule,
    AdminAuthModule,
    AdminInvitationsModule,
    AdminAccountsModule,
    CustomersModule,
    AuditLogsModule,
    AuthorizationModule,
  ],
  controllers: [AppController],
  providers: [AppService, StartupChecks],
})
export class AppModule {}
