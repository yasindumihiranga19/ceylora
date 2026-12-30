import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService, type JwtModuleOptions } from '@nestjs/jwt';
import type { Env } from '../config/env.schema.js';
import type { RoleName } from '../generated/prisma/client.js';

export const JWT_ISSUER = 'ceylora-api';
export const JWT_AUDIENCE = 'ceylora-web';

/** JwtModule settings: HS256 only, with issuer and audience pinned. */
export const jwtModuleOptions = (
  config: ConfigService<Env, true>,
): JwtModuleOptions => ({
  secret: config.get('JWT_ACCESS_SECRET', { infer: true }),
  signOptions: {
    algorithm: 'HS256',
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
  },
  // Pinning the algorithm rejects "alg: none" and algorithm-confusion tokens.
  verifyOptions: {
    algorithms: ['HS256'],
    issuer: JWT_ISSUER,
    audience: JWT_AUDIENCE,
  },
});

export interface AccessTokenClaims {
  /** User id. */
  sub: string;
  /** Session id, so a token can be tied back to a revocable session. */
  sid: string;
  role: RoleName;
  /** Present only if the session was started with MFA. */
  mfa?: true;
}

export interface SignedAccessToken {
  accessToken: string;
  /** Lifetime in seconds. */
  expiresIn: number;
}

@Injectable()
export class TokenService {
  private readonly ttlSeconds: number;

  constructor(
    private readonly jwt: JwtService,
    config: ConfigService<Env, true>,
  ) {
    this.ttlSeconds = config.get('JWT_ACCESS_TTL_SECONDS', { infer: true });
  }

  async signAccessToken(claims: AccessTokenClaims): Promise<SignedAccessToken> {
    const accessToken = await this.jwt.signAsync(
      {
        sid: claims.sid,
        role: claims.role,
        ...(claims.mfa && { mfa: true }),
      },
      { subject: claims.sub, expiresIn: this.ttlSeconds },
    );
    return { accessToken, expiresIn: this.ttlSeconds };
  }

  /** Verifies signature, algorithm, issuer, audience and expiry. */
  async verifyAccessToken(token: string): Promise<AccessTokenClaims> {
    const payload =
      await this.jwt.verifyAsync<Partial<AccessTokenClaims>>(token);
    if (!payload.sub || !payload.sid || !payload.role) {
      throw new Error('Access token is missing required claims');
    }
    return {
      sub: payload.sub,
      sid: payload.sid,
      role: payload.role,
      ...(payload.mfa === true && { mfa: true }),
    };
  }
}
