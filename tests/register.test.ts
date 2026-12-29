import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import {
  DuplicateUserError,
  getUserByEmail,
  hashPassword,
  registerUser,
  resetUsersDb,
  usersDb,
  validateRegistrationPayload,
  verifyPassword,
} from "@/lib/users";
import { POST } from "@/app/api/auth/register/route";

describe("validateRegistrationPayload", () => {
  it("accepts a valid payload and normalizes fields", () => {
    const result = validateRegistrationPayload({
      name: "  Alice Example  ",
      email: "  Alice@Example.COM ",
      password: "Password1",
    });

    assert.equal(result.valid, true);
    if (result.valid) {
      assert.deepEqual(result.data, {
        name: "Alice Example",
        email: "alice@example.com",
        password: "Password1",
      });
    }
  });

  it("rejects non-object payloads", () => {
    for (const bad of [null, undefined, "string", 123, ["a", "b"]]) {
      const result = validateRegistrationPayload(bad);
      assert.equal(result.valid, false);
      if (!result.valid) {
        assert.ok(result.errors.body);
      }
    }
  });

  it("reports missing required fields", () => {
    const result = validateRegistrationPayload({});
    assert.equal(result.valid, false);
    if (!result.valid) {
      assert.ok(result.errors.name);
      assert.ok(result.errors.email);
      assert.ok(result.errors.password);
    }
  });

  it("rejects invalid name lengths", () => {
    const shortName = validateRegistrationPayload({
      name: "A",
      email: "a@example.com",
      password: "Password1",
    });
    assert.equal(shortName.valid, false);
    if (!shortName.valid) {
      assert.ok(shortName.errors.name);
    }

    const longName = validateRegistrationPayload({
      name: "A".repeat(101),
      email: "a@example.com",
      password: "Password1",
    });
    assert.equal(longName.valid, false);
    if (!longName.valid) {
      assert.ok(longName.errors.name);
    }
  });

  it("rejects invalid email addresses", () => {
    for (const email of ["not-an-email", "missing@domain", "@example.com", "a b@c.com"]) {
      const result = validateRegistrationPayload({
        name: "Alice",
        email,
        password: "Password1",
      });
      assert.equal(result.valid, false);
      if (!result.valid) {
        assert.ok(result.errors.email);
      }
    }
  });

  it("rejects weak, short, or overly long passwords", () => {
    for (const password of ["Short1", "onlyletters", "12345678", `${"a".repeat(128)}1`]) {
      const result = validateRegistrationPayload({
        name: "Alice",
        email: "alice@example.com",
        password,
      });
      assert.equal(result.valid, false);
      if (!result.valid) {
        assert.ok(result.errors.password);
      }
    }
  });
});

describe("password hashing", () => {
  it("hashes passwords with unique salts and verifies correctly", async () => {
    const password = "StrongPassword123";
    const hash1 = await hashPassword(password);
    const hash2 = await hashPassword(password);

    assert.notEqual(hash1, password);
    assert.notEqual(hash1, hash2);
    assert.equal(await verifyPassword(password, hash1), true);
    assert.equal(await verifyPassword(password, hash2), true);
    assert.equal(await verifyPassword("WrongPassword123", hash1), false);
  });

  it("returns false for malformed stored hashes", async () => {
    assert.equal(await verifyPassword("Password1", ""), false);
    assert.equal(await verifyPassword("Password1", "no-colon-here"), false);
    assert.equal(await verifyPassword("Password1", "salt:short"), false);
    assert.equal(
      await verifyPassword("Password1", `salt:${"z".repeat(128)}`),
      false,
    );
  });
});

describe("registerUser and usersDb", () => {
  beforeEach(() => {
    resetUsersDb();
  });

  it("stores the user in usersDb with a hashed password and returns public fields only", async () => {
    const publicUser = await registerUser({
      name: "Bob Builder",
      email: "Bob@Example.com",
      password: "Password1",
    });

    assert.ok(publicUser.id);
    assert.equal(publicUser.name, "Bob Builder");
    assert.equal(publicUser.email, "bob@example.com");
    assert.ok(publicUser.createdAt);
    assert.equal("passwordHash" in publicUser, false);

    const stored = getUserByEmail("bob@example.com");
    assert.ok(stored);
    assert.equal(usersDb["bob@example.com"], stored);
    assert.notEqual(stored.passwordHash, "Password1");
    assert.equal(await verifyPassword("Password1", stored.passwordHash), true);
  });

  it("throws DuplicateUserError when registering an existing email case-insensitively", async () => {
    await registerUser({
      name: "Carol",
      email: "carol@example.com",
      password: "Password1",
    });

    await assert.rejects(
      () =>
        registerUser({
          name: "Carol Again",
          email: "CAROL@EXAMPLE.COM",
          password: "Password2",
        }),
      DuplicateUserError,
    );
  });

  it("handles concurrent registration attempts for the same email safely", async () => {
    const results = await Promise.allSettled([
      registerUser({
        name: "Dave",
        email: "dave@example.com",
        password: "Password1",
      }),
      registerUser({
        name: "Dave Duplicate",
        email: "dave@example.com",
        password: "Password2",
      }),
    ]);

    const fulfilled = results.filter((r) => r.status === "fulfilled");
    const rejected = results.filter((r) => r.status === "rejected");

    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 1);
    assert.ok(rejected[0].reason instanceof DuplicateUserError);
  });
});

describe("POST /api/auth/register", () => {
  beforeEach(() => {
    resetUsersDb();
  });

  it("returns 201 and creates a user on valid request", async () => {
    const request = new Request("http://localhost/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Eve Adams",
        email: "Eve@Example.com",
        password: "Password1",
      }),
    });

    const response = await POST(request);
    assert.equal(response.status, 201);

    const json = (await response.json()) as {
      user: Record<string, unknown>;
    };
    assert.equal(json.user.name, "Eve Adams");
    assert.equal(json.user.email, "eve@example.com");
    assert.equal("password" in json.user, false);
    assert.equal("passwordHash" in json.user, false);
    assert.ok(usersDb["eve@example.com"]);
  });

  it("returns 400 on invalid JSON", async () => {
    const request = new Request("http://localhost/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad json",
    });

    const response = await POST(request);
    assert.equal(response.status, 400);

    const json = (await response.json()) as { error: string };
    assert.equal(json.error, "Invalid JSON payload");
  });

  it("returns 400 with field errors on invalid payload", async () => {
    const request = new Request("http://localhost/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "E",
        email: "invalid",
        password: "weak",
      }),
    });

    const response = await POST(request);
    assert.equal(response.status, 400);

    const json = (await response.json()) as {
      error: string;
      details: Record<string, string>;
    };
    assert.equal(json.error, "Validation failed");
    assert.ok(json.details.name);
    assert.ok(json.details.email);
    assert.ok(json.details.password);
  });

  it("returns 409 on duplicate email registration", async () => {
    const makeRequest = () =>
      new Request("http://localhost/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Frank",
          email: "frank@example.com",
          password: "Password1",
        }),
      });

    const first = await POST(makeRequest());
    assert.equal(first.status, 201);

    const second = await POST(makeRequest());
    assert.equal(second.status, 409);

    const json = (await second.json()) as { error: string };
    assert.equal(json.error, "A user with this email already exists");
  });
});
