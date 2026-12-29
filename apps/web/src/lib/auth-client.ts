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

/** Turns an OAuth callback error code (`?error=...`) into a helpful sentence. */
export function oauthErrorMessage(code: string): string {
  switch (code) {
    case "account_not_linked":
      return "An account with this email already exists using a password. Log in with your password, then verify your email and connect Google in Account settings.";
    case "email_not_verified":
      return "Google couldn't be connected because this email isn't verified yet. Verify your email in Account settings, then connect Google again.";
    case "unable_to_link_account":
      return "Couldn't connect your Google account. Try again, or log in with your email and password.";
    case "email_does_not_match":
      return "That Google account uses a different email than this NotesVault account.";
    case "account_already_linked_to_different_user":
      return "That Google account is already connected to another NotesVault account.";
    case "access_denied":
      return "Google sign-in was cancelled.";
    default:
      return "Couldn't sign in with Google. Try again, or use your email and password.";
  }
}

/** Error text for email verification code requests and checks. */
export function verificationErrorMessage(error: unknown, fallback: string): string {
  const code = (error as { code?: unknown } | null)?.code;
  const message = String((error as { message?: unknown } | null)?.message ?? "");
  if (
    code === "INVALID_OTP" ||
    code === "invalid_otp" ||
    /invalid otp/i.test(message) ||
    /invalid code/i.test(message)
  ) {
    return "That code is incorrect. Check it and try again.";
  }
  if (code === "OTP_EXPIRED" || code === "otp_expired" || /otp expired/i.test(message)) {
    return "That code has expired. Request a new code.";
  }
  if (
    code === "TOO_MANY_ATTEMPTS" ||
    code === "too_many_attempts" ||
    /too many attempts/i.test(message)
  ) {
    return "Too many tries. Request a new code.";
  }
  return authErrorMessage(error, fallback);
}

/** Error text for connecting a Google account from Account settings. */
export function linkAccountErrorMessage(error: unknown, fallback: string): string {
  const code = (error as { code?: unknown } | null)?.code;
  if (
    code === "EMAIL_NOT_VERIFIED" ||
    code === "email_not_verified" ||
    code === "email_not_confirmed"
  ) {
    return "Verify your email first, then connect Google.";
  }
  if (code === "LINKING_DIFFERENT_EMAILS_NOT_ALLOWED" || code === "email_does_not_match") {
    return "Use the Google account with the same email as this NotesVault account.";
  }
  if (
    code === "SOCIAL_ACCOUNT_ALREADY_LINKED" ||
    code === "account_already_linked_to_different_user"
  ) {
    return "That Google account is already connected to another NotesVault account.";
  }
  if (code === "LINKING_NOT_ALLOWED" || code === "unable_to_link_account") {
    return "Couldn't connect Google. Make sure your email is verified and try again.";
  }
  return authErrorMessage(error, fallback);
}
