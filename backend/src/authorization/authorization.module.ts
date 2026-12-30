import { Module } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { AccessPolicyValidator } from './access-policy.validator.js';
import { AccessVerificationService } from './access-verification.service.js';
import { DenialAuditor } from './denial-auditor.js';
import { JwtAuthGuard } from './jwt-auth.guard.js';
import { RolesGuard } from './roles.guard.js';

/** Protects every route in the application, including other modules' routes. */
@Module({
  imports: [AuthModule, AuditModule, DiscoveryModule],
  providers: [
    AccessVerificationService,
    AccessPolicyValidator,
    DenialAuditor,
    // Global guards run in this order: authenticate, then authorize.
    { provide: APP_GUARD, useClass: JwtAuthGuard },
    { provide: APP_GUARD, useClass: RolesGuard },
  ],
})
export class AuthorizationModule {}
