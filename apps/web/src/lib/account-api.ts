import type { AccountDeletionDTO } from "@notesvault/shared";
import { api } from "./api";

export interface AccountDeletionResponse {
  deletion: AccountDeletionDTO | null;
}

export function fetchAccountDeletion(signal?: AbortSignal): Promise<AccountDeletionResponse> {
  return api<AccountDeletionResponse>("/account/deletion", { signal });
}

export function scheduleAccountDeletion(): Promise<AccountDeletionResponse> {
  return api<AccountDeletionResponse>("/account/deletion", {
    method: "POST",
    body: { confirm: "DELETE" },
  });
}

export function cancelAccountDeletion(): Promise<{ cancelled: boolean }> {
  return api<{ cancelled: boolean }>("/account/deletion", { method: "DELETE" });
}
