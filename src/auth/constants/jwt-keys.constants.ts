import dotenv from 'dotenv';
dotenv.config();
export const PUBLIC_KEY = process.env.JWK_PUBLIC_KEY!.replace(/\\n/g, '\n');
export const PRIVATE_KEY = process.env.JWK_PRIVATE_KEY!.replace(/\\n/g, '\n');
// console.log({PUBLIC_KEY, PRIVATE_KEY})
