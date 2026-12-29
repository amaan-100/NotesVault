"use client";

import type { AppConfig } from "@notesvault/shared";
import { loginSchema, registerSchema } from "@notesvault/shared";
import { CircleAlert, Eye, EyeOff, LoaderCircle } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";
import { buttonStyles } from "@/components/ui/button";
import { authClient, authErrorMessage } from "@/lib/auth-client";
import { setSignedInHint } from "@/lib/session-hint";
import { cn } from "@/lib/utils";

export const inputClass =
  "h-11 w-full rounded-[10px] border border-line-2 bg-surface px-3.5 text-[15px] text-ink outline-none transition-[border-color,box-shadow] placeholder:text-ink-3/70 focus:border-accent focus:ring-[3px] focus:ring-accent/15 aria-[invalid=true]:border-danger";

function GitHubMark() {
  return (
    <svg viewBox="0 0 24 24" className="h-[18px] w-[18px]" aria-hidden fill="currentColor">
      <path d="M12 .5C5.73.5.5 5.73.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56v-2.17c-3.2.7-3.88-1.37-3.88-1.37-.53-1.34-1.29-1.7-1.29-1.7-1.05-.72.08-.71.08-.71 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.1 11.1 0 0 1 2.9-.39c.98 0 1.97.13 2.9.39 2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.84 1.19 3.1 0 4.42-2.69 5.39-5.25 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.68.8.56A11.52 11.52 0 0 0 23.5 12C23.5 5.73 18.27.5 12 .5z" />
    </svg>
  );
}

function GoogleMark() {
  return (
    <svg viewBox="0 0 48 48" className="h-[18px] w-[18px]" aria-hidden>
      <path
        fill="#FFC107"
        d="M43.6 20.5H42V20H24v8h11.3C33.7 32.9 29.3 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.1 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"
      />
      <path
        fill="#FF3D00"
        d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.1 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"
      />
      <path
        fill="#4CAF50"
        d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2c-2 1.5-4.5 2.4-7.2 2.4-5.3 0-9.7-3.1-11.3-7.6l-6.5 5C9.5 39.6 16.2 44 24 44z"
      />
      <path
        fill="#1976D2"
        d="M43.6 20.5H42V20H24v8h11.3c-.8 2.3-2.3 4.2-4.1 5.6l6.2 5.2C37 39.1 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"
      />
    </svg>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="mt-4 flex items-start gap-2.5 rounded-lg border border-danger/25 bg-danger-soft px-3.5 py-3 text-[13px] leading-relaxed text-danger"
    >
      <CircleAlert size={15} className="mt-0.5 flex-none" />
      <span>{message}</span>
    </div>
  );
}

function Providers({ mode }: { mode: "login" | "register" }) {
  const [providers, setProviders] = useState<AppConfig["providers"] | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    fetch("/api/config", { credentials: "include" })
      .then((r) => (r.ok ? (r.json() as Promise<AppConfig>) : null))
      .then((data) => {
        if (active && data) setProviders(data.providers);
      })
      .catch(() => {
        // OAuth buttons stay hidden when config cannot be reached
      });
    return () => {
      active = false;
    };
  }, []);

  async function signInWith(provider: "github" | "google") {
    setError("");
    setPending(provider);
    try {
      const result = await authClient.signIn.social({ provider, callbackURL: "/app" });
      if (result?.error) {
        setPending(null);
        setError(authErrorMessage(result.error, "Could not start sign-in. Try again."));
      }
    } catch (error) {
      setPending(null);
      setError(authErrorMessage(error, "Could not start sign-in. Try again."));
    }
  }

  if (!providers?.github && !providers?.google) {
    return error ? <ErrorNote message={error} /> : null;
  }

  return (
    <div className="mt-7">
      <div className="grid gap-2.5">
        {providers.github && (
          <button
            type="button"
            className={buttonStyles("secondary", "lg", "w-full justify-center gap-3")}
            onClick={() => signInWith("github")}
            disabled={pending !== null}
          >
            {pending === "github" ? <LoaderCircle size={17} className="nv-spin" /> : <GitHubMark />}
            Continue with GitHub
          </button>
        )}
        {providers.google && (
          <button
            type="button"
            className={buttonStyles("secondary", "lg", "w-full justify-center gap-3")}
            onClick={() => signInWith("google")}
            disabled={pending !== null}
          >
            {pending === "google" ? <LoaderCircle size={17} className="nv-spin" /> : <GoogleMark />}
            Continue with Google
          </button>
        )}
      </div>
      {error && <ErrorNote message={error} />}
      <div className="my-7 flex items-center gap-4">
        <span className="h-px flex-1 bg-line" />
        <span className="text-[11.5px] font-medium text-ink-3">
          {mode === "login" ? "or log in with email" : "or use your email"}
        </span>
        <span className="h-px flex-1 bg-line" />
      </div>
    </div>
  );
}

function useRedirectIfSignedIn() {
  const router = useRouter();
  const { data } = authClient.useSession();
  useEffect(() => {
    if (data?.user) {
      setSignedInHint(true);
      router.replace("/app");
    }
  }, [data?.user, router]);
}

export function LoginForm() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [submitting, setSubmitting] = useState(false);
  useRedirectIfSignedIn();
  const emailId = useId();
  const passwordId = useId();

  useEffect(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      let nextNotice = "";
      if (params.get("deleted") === "1") {
        nextNotice = "Your account and all of your data have been permanently deleted.";
        params.delete("deleted");
      } else if (params.get("reset") === "1") {
        nextNotice = "Your password has been updated. Log in with your new password.";
        params.delete("reset");
      }
      if (nextNotice) {
        setNotice(nextNotice);
        const qs = params.toString();
        window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
      }
    } catch {
      // ignore URL parsing issues
    }
  }, []);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const parsed = loginSchema.safeParse({ email, password });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Check your details and try again.");
      return;
    }
    setSubmitting(true);
    try {
      const result = await authClient.signIn.email({
        email: parsed.data.email,
        password: parsed.data.password,
      });
      if (result.error) {
        setError(authErrorMessage(result.error, "Invalid email or password."));
        setSubmitting(false);
        return;
      }
      setSignedInHint(true);
      router.replace("/app");
    } catch (error) {
      setError(
        authErrorMessage(error, "Could not reach the server. Check your connection and try again."),
      );
      setSubmitting(false);
    }
  }

  return (
    <div className="nv-enter">
      {notice && (
        <div
          role="status"
          className="mb-5 rounded-lg border border-line bg-surface-2/60 px-3.5 py-3 text-[13px] leading-relaxed text-ink-2"
        >
          {notice}
        </div>
      )}
      <h1 className="font-display text-[clamp(34px,4vw,44px)] leading-[1.02] font-medium tracking-[-0.03em] text-ink">
        Welcome back
      </h1>
      <p className="mt-3 text-[15.5px] text-ink-2">Log in to open your notebook.</p>

      <Providers mode="login" />

      <form onSubmit={onSubmit} noValidate className="mt-7">
        <div className="space-y-4">
          <div>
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
              aria-invalid={error ? undefined : false}
              required
            />
          </div>
          <div>
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <label htmlFor={passwordId} className="block text-[13px] font-medium text-ink">
                Password
              </label>
              <Link
                href="/forgot-password"
                className="text-[12.5px] font-medium text-accent underline-offset-4 hover:underline"
              >
                Forgot password?
              </Link>
            </div>
            <div className="relative">
              <input
                id={passwordId}
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                className={cn(inputClass, "pr-11")}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Your password"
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
        </div>

        {error && <ErrorNote message={error} />}

        <button
          type="submit"
          className={buttonStyles("primary", "lg", "mt-6 w-full justify-center")}
          disabled={submitting}
        >
          {submitting ? (
            <>
              <LoaderCircle size={16} className="nv-spin" /> Logging in…
            </>
          ) : (
            "Log in"
          )}
        </button>
      </form>

      <p className="mt-7 text-center text-[13.5px] text-ink-2">
        New to NotesVault?{" "}
        <Link
          href="/register"
          className="font-medium text-accent underline-offset-4 hover:underline"
        >
          Create an account
        </Link>
      </p>
    </div>
  );
}

export function RegisterForm() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  useRedirectIfSignedIn();
  const nameId = useId();
  const emailId = useId();
  const passwordId = useId();

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const parsed = registerSchema.safeParse({ name, email, password });
    if (!parsed.success) {
      setError(parsed.error.issues[0]?.message ?? "Check your details and try again.");
      return;
    }
    setSubmitting(true);
    try {
      const result = await authClient.signUp.email({
        name: parsed.data.name,
        email: parsed.data.email,
        password: parsed.data.password,
      });
      if (result.error) {
        setError(
          authErrorMessage(
            result.error,
            "Could not create the account. That email may already be registered.",
          ),
        );
        setSubmitting(false);
        return;
      }
      setSignedInHint(true);
      router.replace("/app");
    } catch (error) {
      setError(
        authErrorMessage(error, "Could not reach the server. Check your connection and try again."),
      );
      setSubmitting(false);
    }
  }

  return (
    <div className="nv-enter">
      <h1 className="font-display text-[clamp(34px,4vw,44px)] leading-[1.02] font-medium tracking-[-0.03em] text-ink">
        Create your account
      </h1>
      <p className="mt-3 text-[15.5px] text-ink-2">
        One notebook for writing and drawing. Free to use.
      </p>

      <Providers mode="register" />

      <form onSubmit={onSubmit} noValidate className="mt-7">
        <div className="space-y-4">
          <div>
            <label htmlFor={nameId} className="mb-1.5 block text-[13px] font-medium text-ink">
              Name
            </label>
            <input
              id={nameId}
              type="text"
              autoComplete="name"
              className={inputClass}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="How your notes are signed"
              maxLength={80}
              required
            />
          </div>
          <div>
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
          </div>
          <div>
            <label htmlFor={passwordId} className="mb-1.5 block text-[13px] font-medium text-ink">
              Password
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
        </div>

        {error && <ErrorNote message={error} />}

        <button
          type="submit"
          className={buttonStyles("primary", "lg", "mt-6 w-full justify-center")}
          disabled={submitting}
        >
          {submitting ? (
            <>
              <LoaderCircle size={16} className="nv-spin" /> Creating account…
            </>
          ) : (
            "Create account"
          )}
        </button>

        <p className="mt-4 text-center text-[12px] leading-relaxed text-ink-3">
          By creating an account you agree to the{" "}
          <Link href="/terms" className="underline underline-offset-2 hover:text-ink">
            terms
          </Link>{" "}
          and{" "}
          <Link href="/privacy" className="underline underline-offset-2 hover:text-ink">
            privacy policy
          </Link>
          .
        </p>
      </form>

      <p className="mt-6 text-center text-[13.5px] text-ink-2">
        Already have an account?{" "}
        <Link href="/login" className="font-medium text-accent underline-offset-4 hover:underline">
          Log in
        </Link>
      </p>
    </div>
  );
}
