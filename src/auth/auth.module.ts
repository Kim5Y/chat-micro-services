import { Module } from '@nestjs/common';
import dotenv from 'dotenv';
dotenv.config();
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { PrismaModule } from 'src/Prisma/prisma.module';
import { JwtModule } from '@nestjs/jwt';
import { PRIVATE_KEY } from './constants';
import { RefreshTokenService } from './refresh-token.service';
import { RefreshTokenStrategy } from './strategy';
import { AccessTokenStrategy } from './strategy/access-token.strategy';
import { ClientsModule, Transport } from '@nestjs/microservices';

@Module({
  imports: [
    PrismaModule,
    JwtModule.register({
      privateKey: PRIVATE_KEY,
      signOptions: {
        algorithm: 'RS256',
        expiresIn: '1d',
        keyid: 'v1',
      },
    }),
    ClientsModule.register([
      {
        name: 'RABBITMQ_CLIENT',
        transport: Transport.RMQ,
        options: {
          urls: ['amqp://localhost:5672'],
          queue: 'user_events',
          queueOptions: {
            durable: true,
          },
        },
      },
    ]),
  ],
  controllers: [AuthController],
  providers: [
    AuthService,
    RefreshTokenService,
    RefreshTokenStrategy,
    AccessTokenStrategy,
  ],
})
export class AuthModule {}
