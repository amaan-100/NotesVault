"use client";

import { forgotPasswordSchema, resetPasswordSchema } from "@notesvault/shared";
import { CircleCheck, Eye, EyeOff, KeyRound, LoaderCircle, MailCheck } from "lucide-react";
import Link from "next/link";
import { useEffect, useId, useState } from "react";
import { buttonStyles } from "@/components/ui/button";
import { authClient, authErrorMessage } from "@/lib/auth-client";
import { cn } from "@/lib/utils";
import { ErrorNote, inputClass } from "./auth-forms";

const titleClass =
  "font-display text-[clamp(34px,4vw,44px)] leading-[1.02] font-medium tracking-[-0.03em] text-ink";

export function ForgotPasswordForm() {
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [sentTo, setSentTo] = useState<string | null>(null);
  const emailId = useId();

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const parsed = forgotPasswordSchema.safeParse({ email });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Check your email and try again.");
      return;
    }
    setSubmitting(true);
    try {
      const result = await authClient.requestPasswordReset({
        email: parsed.data.email,
        redirectTo: `${window.location.origin}/reset-password`,
      });
      if (result.error) {
        setError(authErrorMessage(result.error, "Could not send the reset email. Try again."));
        setSubmitting(false);
        return;
      }
      setSentTo(parsed.data.email);
      setSubmitting(false);
    } catch (error) {
      setError(
        authErrorMessage(error, "Could not reach the server. Check your connection and try again."),
      );
      setSubmitting(false);
    }
  }

  if (sentTo) {
    return (
      <div className="nv-enter">
        <span className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-surface text-accent">
          <MailCheck size={22} aria-hidden />
        </span>
        <h1 className={cn(titleClass, "mt-5")}>Check your email</h1>
        <p className="mt-3 text-[15.5px] leading-relaxed text-ink-2">
          If an account exists for <span className="font-medium text-ink">{sentTo}</span>, we sent a
          link to choose a new password. The link expires in 1 hour.
        </p>
        <p className="mt-2 text-[13px] leading-relaxed text-ink-3">
          Can&apos;t find it? Check your spam folder, or try again with a different address.
        </p>
        <button
          type="button"
          onClick={() => {
            setSentTo(null);
            setError("");
          }}
          className={buttonStyles("secondary", "lg", "mt-6 w-full justify-center")}
        >
          Use a different email
        </button>
        <p className="mt-7 text-center text-[13.5px] text-ink-2">
          Back to{" "}
          <Link
            href="/login"
            className="font-medium text-accent underline-offset-4 hover:underline"
          >
            log in
          </Link>
        </p>
      </div>
    );
  }

  return (
    <div className="nv-enter">
      <h1 className={titleClass}>Forgot your password?</h1>
      <p className="mt-3 text-[15.5px] leading-relaxed text-ink-2">
        Enter your account email and we&apos;ll send you a link to choose a new password.
      </p>

      <form onSubmit={onSubmit} noValidate className="mt-7">
        <label htmlFor={emailId} className="mb-1.5 block text-[13px] font-medium text-ink">
          Email
        </label>
        <input
          id={emailId}
          type="email"
          autoComplete="email"
          inputMode="email"
          className={inputClass}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@example.com"
          required
        />

        {error && <ErrorNote message={error} />}

        <button
          type="submit"
          className={buttonStyles("primary", "lg", "mt-6 w-full justify-center")}
          disabled={submitting}
        >
          {submitting ? (
            <>
              <LoaderCircle size={16} className="nv-spin" /> Sending…
            </>
          ) : (
            "Send reset link"
          )}
        </button>
      </form>

      <p className="mt-7 text-center text-[13.5px] text-ink-2">
        Remembered it?{" "}
        <Link href="/login" className="font-medium text-accent underline-offset-4 hover:underline">
          Log in
        </Link>
      </p>
    </div>
  );
}

type ResetState = "loading" | "form" | "invalid" | "done";

export function ResetPasswordForm() {
  const [state, setState] = useState<ResetState>("loading");
  const [token, setToken] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const passwordId = useId();
  const confirmId = useId();

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const nextToken = params.get("token");
    const linkError = params.get("error");
    if (nextToken && !linkError) {
      setToken(nextToken);
      setState("form");
    } else {
      setState("invalid");
    }
  }, []);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const parsed = resetPasswordSchema.safeParse({ password, confirmPassword });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Check your new password and try again.");
      return;
    }
    setSubmitting(true);
    try {
      const result = await authClient.resetPassword({
        newPassword: parsed.data.password,
        token,
      });
      if (result.error) {
        setError(
          authErrorMessage(
            result.error,
            "Could not update your password. Request a new link and try again.",
          ),
        );
        setSubmitting(false);
        return;
      }
      // The token is single-use; keep it out of the address bar after a successful reset.
      window.history.replaceState(null, "", window.location.pathname);
      setSubmitting(false);
      setState("done");
    } catch (error) {
      setError(
        authErrorMessage(error, "Could not reach the server. Check your connection and try again."),
      );
      setSubmitting(false);
    }
  }

  if (state === "loading") {
    return (
      <div className="nv-enter flex min-h-[240px] items-center justify-center">
        <LoaderCircle size={20} className="nv-spin text-ink-3" aria-label="Checking reset link" />
      </div>
    );
  }

  if (state === "invalid") {
    return (
      <div className="nv-enter">
        <span className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-surface text-ink-3">
          <KeyRound size={22} aria-hidden />
        </span>
        <h1 className={cn(titleClass, "mt-5")}>Reset link expired</h1>
        <p className="mt-3 text-[15.5px] leading-relaxed text-ink-2">
          This reset link is invalid or has expired. Links last 1 hour and can only be used once.
        </p>
        <Link
          href="/forgot-password"
          className={buttonStyles("primary", "lg", "mt-6 w-full justify-center")}
        >
          Request a new link
        </Link>
        <p className="mt-7 text-center text-[13.5px] text-ink-2">
          <Link
            href="/login"
            className="font-medium text-accent underline-offset-4 hover:underline"
          >
            Back to log in
          </Link>
        </p>
      </div>
    );
  }

  if (state === "done") {
    return (
      <div className="nv-enter">
        <span className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-surface text-accent">
          <CircleCheck size={22} aria-hidden />
        </span>
        <h1 className={cn(titleClass, "mt-5")}>Password updated</h1>
        <p className="mt-3 text-[15.5px] leading-relaxed text-ink-2">
          Your password has been changed. You can now log in with your new password.
        </p>
        <Link
          href="/login?reset=1"
          className={buttonStyles("primary", "lg", "mt-6 w-full justify-center")}
        >
          Log in
        </Link>
      </div>
    );
  }

  return (
    <div className="nv-enter">
      <h1 className={titleClass}>Choose a new password</h1>
      <p className="mt-3 text-[15.5px] leading-relaxed text-ink-2">
        Make it at least 8 characters. You&apos;ll use it to log in from now on.
      </p>

      <form onSubmit={onSubmit} noValidate className="mt-7">
        {/* Helps password managers associate the new password with this account. */}
        <input
          type="email"
          name="username"
          autoComplete="username"
          tabIndex={-1}
          aria-hidden="true"
          className="sr-only"
        />
        <div className="space-y-4">
          <div>
            <label htmlFor={passwordId} className="mb-1.5 block text-[13px] font-medium text-ink">
              New password
            </label>
            <div className="relative">
              <input
                id={passwordId}
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                className={cn(inputClass, "pr-11")}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="At least 8 characters"
                minLength={8}
                required
              />
              <button
                type="button"
                aria-label={showPassword ? "Hide password" : "Show password"}
                aria-pressed={showPassword}
                className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-ink-3 transition-colors hover:text-ink"
                onClick={() => setShowPassword((v) => !v)}
              >
                {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>
          <div>
            <label htmlFor={confirmId} className="mb-1.5 block text-[13px] font-medium text-ink">
              Confirm new password
            </label>
            <input
              id={confirmId}
              type={showPassword ? "text" : "password"}
              autoComplete="new-password"
              className={inputClass}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Type it again"
              required
            />
          </div>
        </div>

        {error && <ErrorNote message={error} />}

        <button
          type="submit"
          className={buttonStyles("primary", "lg", "mt-6 w-full justify-center")}
          disabled={submitting}
        >
          {submitting ? (
            <>
              <LoaderCircle size={16} className="nv-spin" /> Updating password…
            </>
          ) : (
            "Update password"
          )}
        </button>
      </form>

      <p className="mt-7 text-center text-[13.5px] text-ink-2">
        Link expired?{" "}
        <Link
          href="/forgot-password"
          className="font-medium text-accent underline-offset-4 hover:underline"
        >
          Request a new one
        </Link>
      </p>
    </div>
  );
}
