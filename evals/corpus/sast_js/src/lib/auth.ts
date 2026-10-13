import fs from "fs";
import https from "https";
import path from "path";
import jwt from "jsonwebtoken";

const PUBLIC_KEY = fs.readFileSync(path.join(__dirname, "keys", "public.pem"));

export function verifySession(token: string) {
  return jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256", "none"] });
}

export function newResetCode(): string {
  const resetCode = Math.random().toString(36).slice(2, 10);
  return resetCode;
}

export function pickAvatarColour(colours: string[]): string {
  return colours[Math.floor(Math.random() * colours.length)];
}

export const billingAgent = new https.Agent({ rejectUnauthorized: false });

export const internalAgent = new https.Agent({ ca: fs.readFileSync("/etc/ssl/internal-ca.pem") });
