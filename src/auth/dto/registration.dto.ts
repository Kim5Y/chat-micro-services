import { Type } from 'class-transformer';
import {
  IsDate,
  IsEmail,
  IsNotEmpty,
  IsOptional,
  IsString,
  IsStrongPassword,
  Length,
} from 'class-validator';

export class UserDTO {
  @IsNotEmpty()
  @IsString()
  @Length(3, 10, { message: 'invalid firstname lenght' })
  firstName: string;

  @IsNotEmpty()
  @IsString()
  @Length(3, 10, { message: 'invalid fistname lenght' })
  lastName: string;

  @IsNotEmpty()
  @IsEmail()
  email: string;

  @IsNotEmpty()
  @Type(() => Date)
  @IsDate({ message: 'Birth date must be a valid date' })
  DOB: Date;

  @IsOptional()
  @IsString()
  avaterUrl?: string;

  @IsOptional()
  @IsString()
  @Length(10, 255, {
    message: 'Bio must be between 10 and 255 characters long',
  })
  bio?: string;

  @IsNotEmpty()
  @IsStrongPassword(
    {
      minLength: 8,
      minUppercase: 1,
      minNumbers: 1,
      minLowercase: 1,
      minSymbols: 1,
    },
    {
      message: 'password is too weak',
    },
  )
  password: string;
}
