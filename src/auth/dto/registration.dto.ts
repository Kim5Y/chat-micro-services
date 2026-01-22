import {
  IsEmail,
  IsNotEmpty,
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
