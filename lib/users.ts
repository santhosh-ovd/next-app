import {
  randomBytes,
  randomUUID,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";

const KEY_LENGTH = 64;
const SALT_LENGTH = 16;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface UserRecord {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  createdAt: string;
}

export type PublicUser = Omit<UserRecord, "passwordHash">;

export interface RegisterInput {
  name: string;
  email: string;
  password: string;
}

export type ValidationResult =
  | { valid: true; data: RegisterInput }
  | { valid: false; errors: Record<string, string> };

export class DuplicateUserError extends Error {
  constructor(email: string) {
    super(`A user with email "${email}" already exists`);
    this.name = "DuplicateUserError";
  }
}

/**
 * In-memory JSON object store keyed by normalized (lowercase) email address.
 */
export const usersDb: Record<string, UserRecord> = {};

function deriveKey(password: string, salt: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(password, salt, KEY_LENGTH, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(derivedKey);
    });
  });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function validateRegistrationPayload(payload: unknown): ValidationResult {
  if (!isPlainObject(payload)) {
    return {
      valid: false,
      errors: { body: "Request body must be a JSON object" },
    };
  }

  const errors: Record<string, string> = {};

  const rawName = payload.name;
  let name = "";
  if (typeof rawName !== "string" || rawName.trim().length === 0) {
    errors.name = "Name is required";
  } else {
    name = rawName.trim();
    if (name.length < 2 || name.length > 100) {
      errors.name = "Name must be between 2 and 100 characters";
    }
  }

  const rawEmail = payload.email;
  let email = "";
  if (typeof rawEmail !== "string" || rawEmail.trim().length === 0) {
    errors.email = "Email is required";
  } else {
    email = normalizeEmail(rawEmail);
    if (email.length > 254 || !EMAIL_REGEX.test(email)) {
      errors.email = "Email must be a valid email address";
    }
  }

  const rawPassword = payload.password;
  let password = "";
  if (typeof rawPassword !== "string" || rawPassword.length === 0) {
    errors.password = "Password is required";
  } else {
    password = rawPassword;
    if (password.length < 8 || password.length > 128) {
      errors.password = "Password must be between 8 and 128 characters";
    } else if (!/[a-zA-Z]/.test(password) || !/\d/.test(password)) {
      errors.password =
        "Password must contain at least one letter and one number";
    }
  }

  if (Object.keys(errors).length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    data: { name, email, password },
  };
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_LENGTH).toString("hex");
  const derivedKey = await deriveKey(password, salt);
  return `${salt}:${derivedKey.toString("hex")}`;
}

export async function verifyPassword(
  password: string,
  storedHash: string,
): Promise<boolean> {
  const parts = storedHash.split(":");
  if (parts.length !== 2) {
    return false;
  }

  const [salt, keyHex] = parts;
  if (!salt || !keyHex || keyHex.length !== KEY_LENGTH * 2) {
    return false;
  }

  if (!/^[0-9a-f]+$/i.test(keyHex)) {
    return false;
  }

  const storedKey = Buffer.from(keyHex, "hex");
  const derivedKey = await deriveKey(password, salt);

  if (storedKey.length !== derivedKey.length) {
    return false;
  }

  return timingSafeEqual(storedKey, derivedKey);
}

export function toPublicUser(user: UserRecord): PublicUser {
  const { passwordHash, ...publicUser } = user;
  void passwordHash;
  return publicUser;
}

export function getUserByEmail(email: string): UserRecord | undefined {
  const normalized = normalizeEmail(email);
  return Object.hasOwn(usersDb, normalized) ? usersDb[normalized] : undefined;
}

export async function registerUser(input: RegisterInput): Promise<PublicUser> {
  const email = normalizeEmail(input.email);

  if (Object.hasOwn(usersDb, email)) {
    throw new DuplicateUserError(email);
  }

  const passwordHash = await hashPassword(input.password);

  // Re-check after awaiting password hashing to prevent concurrent duplicates.
  if (Object.hasOwn(usersDb, email)) {
    throw new DuplicateUserError(email);
  }

  const user: UserRecord = {
    id: randomUUID(),
    name: input.name.trim(),
    email,
    passwordHash,
    createdAt: new Date().toISOString(),
  };

  usersDb[email] = user;
  return toPublicUser(user);
}

export function resetUsersDb(): void {
  for (const key of Object.keys(usersDb)) {
    delete usersDb[key];
  }
}
