import {
  DuplicateUserError,
  registerUser,
  validateRegistrationPayload,
} from "@/lib/users";

export async function POST(request: Request): Promise<Response> {
  let body: unknown;

  try {
    body = await request.json();
  } catch {
    return Response.json(
      { error: "Invalid JSON payload" },
      { status: 400 },
    );
  }

  const validation = validateRegistrationPayload(body);
  if (!validation.valid) {
    return Response.json(
      { error: "Validation failed", details: validation.errors },
      { status: 400 },
    );
  }

  try {
    const user = await registerUser(validation.data);
    return Response.json({ user }, { status: 201 });
  } catch (error) {
    if (error instanceof DuplicateUserError) {
      return Response.json(
        { error: "A user with this email already exists" },
        { status: 409 },
      );
    }

    return Response.json(
      { error: "Internal server error" },
      { status: 500 },
    );
  }
}
