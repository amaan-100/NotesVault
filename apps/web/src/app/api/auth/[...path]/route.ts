import { getAuth } from "@/lib/auth/server";

type RouteContext = { params: Promise<{ path: string[] }> };
type AuthHandlers = ReturnType<ReturnType<typeof getAuth>["handler"]>;

let handlers: AuthHandlers | null = null;

function authHandlers(): AuthHandlers {
  handlers ??= getAuth().handler();
  return handlers;
}

export function GET(request: Request, context: RouteContext) {
  return authHandlers().GET(request, context);
}

export function POST(request: Request, context: RouteContext) {
  return authHandlers().POST(request, context);
}

export function PUT(request: Request, context: RouteContext) {
  return authHandlers().PUT(request, context);
}

export function PATCH(request: Request, context: RouteContext) {
  return authHandlers().PATCH(request, context);
}

export function DELETE(request: Request, context: RouteContext) {
  return authHandlers().DELETE(request, context);
}
