import type { ProfileAvatar } from "@notesvault/shared";
import { api } from "./api";

export interface ProfileResponse {
  profile: { avatar: ProfileAvatar };
}

export function fetchProfile(signal?: AbortSignal): Promise<ProfileResponse> {
  return api<ProfileResponse>("/profile", { signal });
}

export function updateProfileAvatar(avatar: ProfileAvatar): Promise<ProfileResponse> {
  return api<ProfileResponse>("/profile", {
    method: "PATCH",
    body: { avatar },
  });
}
