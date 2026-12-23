import { createMiddleware } from "hono/factory";
import { auth } from "../auth";
import { errorBody } from "../lib/http";

export interface SessionUser {
  id: string;
  name: string;
  email: string;
  image: string | null;
}

export type AppEnv = {
  Variables: {
    user: SessionUser;
  };
};

export const requireAuth = createMiddleware<AppEnv>(async (c, next) => {
  let session: Awaited<ReturnType<typeof auth.api.getSession>> = null;
  try {
    session = await auth.api.getSession({ headers: c.req.raw.headers });
  } catch {
    session = null;
  }
  if (!session?.user) {
    return c.json(errorBody("UNAUTHORIZED", "Sign in to continue"), 401);
  }
  c.set("user", {
    id: session.user.id,
    name: session.user.name,
    email: session.user.email,
    image: session.user.image ?? null,
  });
  await next();
});
