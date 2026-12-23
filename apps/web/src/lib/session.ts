import type { UserDTO } from "@notesvault/shared";

export async function getSession(signal?: AbortSignal): Promise<{ user: UserDTO } | null> {
  const res = await fetch("/api/auth/get-session", { credentials: "include", signal });
  if (!res.ok) throw new Error("Couldn't reach the notebook server.");
  const text = await res.text();
  if (!text) return null;
  let data: {
    user?: { id: string; name: string; email: string; image?: string | null; createdAt?: string };
  } | null = null;
  try {
    data = JSON.parse(text);
  } catch {
    return null;
  }
  if (!data?.user) return null;
  return {
    user: {
      id: data.user.id,
      name: data.user.name,
      email: data.user.email,
      image: data.user.image ?? null,
      createdAt: data.user.createdAt ?? "",
    },
  };
}
