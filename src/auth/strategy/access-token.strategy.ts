import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { Request } from 'express';
import { PUBLIC_KEY } from '../constants';
const jwkPUBLIC = PUBLIC_KEY!;
@Injectable()
export class AccessTokenStrategy extends PassportStrategy(Strategy, 'jwt') {
  constructor() {
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      secretOrKey: jwkPUBLIC,
    });
  }

  validate(payload: any, req: Request) {
    return {
      userId: payload.sub,
      email: payload.email,
    };
  }
}