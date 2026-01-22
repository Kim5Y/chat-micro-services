import {
  BadRequestException,
  Injectable,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { PrismaService } from 'src/Prisma/prisma.service';
import { UserDTO } from './dto/registration.dto';
import { JwtService } from '@nestjs/jwt';
import * as bcypt from 'bcrypt';
import { Response } from 'express';
import { RefreshTokenService } from './refresh-token.service';
import { User } from 'generated/prisma/client';
import { LoginDto } from './dto';
import * as argon from 'argon2';
import { RefreshToken } from 'generated/prisma/browser';

//invalidate a refresh token before you create another please in register, login and refresh also
@Injectable()
export class AuthService {
  private logger = new Logger(AuthService.name);
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwt: JwtService,
    private readonly refreshToken: RefreshTokenService,
  ) {}

  async register(
    user: UserDTO,
  ): Promise<{ access_token: string; refresh_token: string }> {
    try {
      const userExists = await this.prisma.user.findUnique({
        where: {
          email: user.email,
        },
      });
      if (userExists) {
        const pwMatch = await argon.verify(userExists.pwHash, user.password);
        if (!pwMatch) throw new BadRequestException('invalid credentials');

        const activeRToken = await this.prisma.refreshToken.findFirst({
          where: {
            userId: userExists.id,
            isValid: true,
            expiresAt: {
              gt: new Date(),
            },
          },
        });
        if (activeRToken) {
          const revokeActiveRToken = await this.prisma.refreshToken.update({
            where: {
              id: activeRToken?.id,
              userId: userExists.id,
              isValid: true,
              expiresAt: {
                gt: new Date(),
              },
            },
            data: {
              isValid: false,
            },
          });
        }

        const accessToken = this.signAcess({
          sub: userExists.id,
          email: userExists.email,
        });
        const refreshToken = await this.refreshToken.generateRefreshToken({
          sub: userExists.id,
        });
        return {
          access_token: accessToken,
          refresh_token: refreshToken,
        };
      }

      const pwHash = await argon.hash(user.password);
      const newUser = await this.prisma.user.create({
        data: {
          firstName: user.firstName,
          lastName: user.lastName,
          email: user.email,
          pwHash,
        },
      });
      const accessToken = this.signAcess({
        sub: newUser.id,
        email: newUser.email,
      });
      const refreshToken = await this.refreshToken.generateRefreshToken({
        sub: newUser.id,
      });

      return {
        refresh_token: refreshToken,
        access_token: accessToken,
      };
    } catch (error) {
      throw error;
    }
  }

  async logIn(
    userDto: LoginDto,
  ): Promise<{ refreshToken: string; accessToken: string }> {
    try {
      const userExists = await this.prisma.user.findUnique({
        where: {
          email: userDto.email,
        },
      });
      if (!userExists) throw new BadRequestException('invalid credentials');
      const pwMatch = await argon.verify(userExists.pwHash, userDto.password);
      if (!pwMatch) throw new BadRequestException('invalid credentials');
      const activeRToken = await this.prisma.refreshToken.findFirst({
        where: {
          userId: userExists.id,
          isValid: true,
          expiresAt: {
            gt: new Date(),
          },
        },
      });
      if (activeRToken) {
        const revokeActiveRToken = await this.prisma.refreshToken.update({
          where: {
            id: activeRToken?.id,
            userId: userExists.id,
            isValid: true,
            expiresAt: {
              gt: new Date(),
            },
          },
          data: {
            isValid: false,
          },
        });
      }

      const accessToken = this.signAcess({
        sub: userExists.id,
        email: userExists.email,
      });
      const generateRefreshtoken = await this.refreshToken.generateRefreshToken(
        {
          sub: userExists.id,
        },
      );
      return {
        refreshToken: generateRefreshtoken,
        accessToken: accessToken,
      };
    } catch (error) {
      throw error;
    }
  }

  async refresh(
    refreshToken: string,
    userId: number,
  ): Promise<{ newAccessToken: string; rToken: string }> {
    try {
      const now = new Date();
      let validToken: RefreshToken | null = null;
      const [dbrefreshTokens, user] = await this.prisma.$transaction([
        this.prisma.refreshToken.findMany({
          where: {
            userId,
            isValid: true,
            expiresAt: {
              gt: now,
            },
          },
        }),
        this.prisma.user.findFirst({ where: { id: userId } }),
      ]);
      if (!user) throw new UnauthorizedException('cannot find user');
      if (dbrefreshTokens.length === 0)
        throw new UnauthorizedException('db refresh tokens not found');

      for (const token of dbrefreshTokens) {
        const isvalidToken = await argon.verify(token.token, refreshToken);
        if (isvalidToken) {
          validToken = token;
          break;
        }
      }
      if (!validToken)
        throw new UnauthorizedException('refresh token not matched');
      try {
        await this.prisma.refreshToken.update({
          data: {
            isValid: false,
          },
          where: {
            id: validToken?.id,
          },
        });
      } catch (error) {
        this.logger.log(error);
        throw error;
      }
      const newAccessToken = this.signAcess({
        sub: user.id,
        email: user.email,
      });
      const rToken = await this.refreshToken.generateRefreshToken({
        sub: user.id,
      });
      return {
        newAccessToken,
        rToken,
      };
    } catch (error) {
      throw error;
    }
  }

  async logOut(id: number, refreshToken: string) {
    const getRefreshToken = await this.prisma.refreshToken.findFirst({
      where: {
        userId: id,
        isValid: true,
        expiresAt: {
          gt: new Date(),
        },
      },
    });

    if (!getRefreshToken) throw new UnauthorizedException('invalid token');

    const isRefreshTokenValid = await argon.verify(
      getRefreshToken.token,
      refreshToken
    );
    if (!isRefreshTokenValid) throw new UnauthorizedException('invalid token');

    const invalidateDbRefreshToken = await this.prisma.refreshToken.update({
      where: {
        id: getRefreshToken.id,
      },
      data: {
        isValid: false,
      },
    });

    return true;
  }
  signAcess(payload: { sub: number; email: string }) {
    return this.jwt.sign(payload);
  }
}