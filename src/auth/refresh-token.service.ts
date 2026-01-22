import { Injectable } from '@nestjs/common';
import { PrismaService } from 'src/Prisma/prisma.service';
import * as crypto from 'crypto';
import * as argon from 'argon2';
import { JwtService } from '@nestjs/jwt';
@Injectable()
export class RefreshTokenService {
  constructor(
    private prisma: PrismaService,
    private jwt: JwtService,
  ) {}
  async generateRefreshToken(payload: { sub: number }) {
    const refreshToken: string = crypto.randomBytes(100).toString('hex')
    const hashRefreshToken = await argon.hash(refreshToken);
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 30);

    await this.prisma.refreshToken.create({
      data: {
        userId: payload.sub,
        token: hashRefreshToken,
        expiresAt,
      },
    });

    return refreshToken;
  }
}
