"use client";

import { createAuthClient, isAuthError } from "@neon/auth/next";

export const authClient = createAuthClient();

export const { useSession, signIn, signUp, signOut } = authClient;

/** Turns a thrown Neon Auth client error into a sentence we can show in the form. */
export function authErrorMessage(error: unknown, fallback: string): string {
  if (!isAuthError(error)) return fallback;
  switch (error.code) {
    case "invalid_credentials":
      return "Invalid email or password.";
    case "invalid_password":
    case "INVALID_PASSWORD":
      return "Current password is incorrect.";
    case "credential_account_not_found":
    case "CREDENTIAL_ACCOUNT_NOT_FOUND":
      return "This account uses Google sign-in and has no password to change.";
    case "user_already_exists":
    case "email_exists":
      return "That email is already registered. Try logging in instead.";
    case "weak_password":
      return "Choose a longer password (at least 8 characters).";
    case "email_address_invalid":
      return "Enter a valid email address.";
    case "email_not_confirmed":
      return "Verify your email address before logging in.";
    case "over_request_rate_limit":
    case "over_email_send_rate_limit":
      return "Too many attempts. Wait a minute and try again.";
    case "bad_jwt":
    case "INVALID_TOKEN":
    case "invalid_token":
      return "This reset link is invalid or has expired. Request a new one.";
    default:
      return error.message || fallback;
  }
}
