import { Module } from '@nestjs/common';
import { AdminAuthModule } from '../admin-auth/admin-auth.module.js';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { MailModule } from '../mail/mail.module.js';
import { InvitationAcceptanceController } from './invitation-acceptance.controller.js';
import { InvitationAcceptanceService } from './invitation-acceptance.service.js';
import { InvitationService } from './invitation.service.js';
import { InvitationsController } from './invitations.controller.js';

@Module({
  imports: [AdminAuthModule, AuditModule, AuthModule, MailModule],
  providers: [InvitationService, InvitationAcceptanceService],
  controllers: [InvitationsController, InvitationAcceptanceController],
})
export class AdminInvitationsModule {}
