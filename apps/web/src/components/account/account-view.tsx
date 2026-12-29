"use client";

import {
  type AppConfig,
  changePasswordSchema,
  type ProfileAvatar as ProfileAvatarId,
  profileAvatarSchema,
  profileNameSchema,
  type UserDTO,
} from "@notesvault/shared";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CircleAlert,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  Trash2,
  UserRound,
} from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useId, useState } from "react";
import { buttonStyles } from "@/components/ui/button";
import { GoogleMark } from "@/components/ui/google-mark";
import { Logo } from "@/components/ui/logo";
import { AVATAR_PRESETS, avatarPresetLabel, ProfileAvatar } from "@/components/ui/profile-avatar";
import { useToast } from "@/components/ui/toast";
import { DeleteAccountDialog } from "@/components/workspace/delete-account-dialog";
import {
  cancelAccountDeletion,
  fetchAccountDeletion,
  scheduleAccountDeletion,
} from "@/lib/account-api";
import {
  authClient,
  authErrorMessage,
  linkAccountErrorMessage,
  oauthErrorMessage,
  verificationErrorMessage,
} from "@/lib/auth-client";
import { backupSummary, exportAllNotes } from "@/lib/backup-export";
import { clearAllLocalDrafts } from "@/lib/local-drafts";
import { fetchProfile, updateProfileAvatar } from "@/lib/profile-api";
import { getSession } from "@/lib/session";
import { setSignedInHint } from "@/lib/session-hint";
import { cn, formatFullDate } from "@/lib/utils";

const inputClass =
  "h-10 w-full rounded-lg border border-line-2 bg-surface px-3 text-[14px] text-ink outline-none transition-[border-color,box-shadow] placeholder:text-ink-3/70 focus:border-accent focus:ring-[3px] focus:ring-accent/15 aria-[invalid=true]:border-danger";

const cardClass = "rounded-2xl border border-line bg-surface p-5 sm:p-6";

export function AccountView() {
  const router = useRouter();
  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => getSession(signal),
    staleTime: 60_000,
    retry: 1,
  });

  useEffect(() => {
    if (sessionQuery.isSuccess && sessionQuery.data === null) {
      setSignedInHint(false);
      router.replace("/login");
    }
  }, [sessionQuery.isSuccess, sessionQuery.data, router]);

  if (sessionQuery.isError) {
    return (
      <AccountSplash
        error="The notebook server is not answering yet. On the free plan it can take up to a minute to wake up."
        onRetry={() => void sessionQuery.refetch()}
      />
    );
  }

  if (!sessionQuery.data?.user) {
    return <AccountSplash />;
  }

  return <AccountContent user={sessionQuery.data.user} />;
}

function AccountSplash({ error, onRetry }: { error?: string; onRetry?: () => void }) {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center bg-bg px-6 text-center">
      <Logo href="/" />
      <div className="mt-6 max-w-[330px]">
        {error ? (
          <>
            <p className="text-[14px] font-medium text-ink">Couldn&apos;t open your account</p>
            <p className="mt-1.5 text-[13px] leading-relaxed text-ink-2">{error}</p>
            <button
              type="button"
              onClick={onRetry}
              className={buttonStyles("secondary", "sm", "mt-4")}
            >
              Try again
            </button>
          </>
        ) : (
          <p className="inline-flex items-center gap-2 text-[13px] text-ink-2">
            <LoaderCircle size={15} className="nv-spin" /> Opening your account…
          </p>
        )}
      </div>
    </div>
  );
}

function SectionHeading({
  id,
  icon,
  title,
  description,
}: {
  id: string;
  icon: React.ReactNode;
  title: string;
  description: string;
}) {
  return (
    <div className="flex items-start gap-3">
      <span className="mt-0.5 flex h-9 w-9 flex-none items-center justify-center rounded-xl bg-accent-soft text-accent">
        {icon}
      </span>
      <div>
        <h2
          id={id}
          className="font-display text-[22px] leading-tight font-medium tracking-[-0.015em] text-ink"
        >
          {title}
        </h2>
        <p className="mt-1 text-[13px] leading-relaxed text-ink-2">{description}</p>
      </div>
    </div>
  );
}

function ErrorLine({ message }: { message: string }) {
  return (
    <p
      role="alert"
      className="mt-3 flex items-start gap-2 rounded-lg border border-danger/25 bg-danger-soft px-3 py-2 text-[12.5px] leading-relaxed text-danger"
    >
      <CircleAlert size={14} className="mt-0.5 flex-none" />
      <span>{message}</span>
    </p>
  );
}

function SuccessLine({ message }: { message: string }) {
  return (
    <p
      role="status"
      className="mt-3 flex items-start gap-2 rounded-lg border border-ok/25 bg-ok-soft px-3 py-2 text-[12.5px] leading-relaxed text-ok"
    >
      <Check size={14} className="mt-0.5 flex-none" />
      <span>{message}</span>
    </p>
  );
}

/** The auth adapter reports a wrong current password as invalid credentials; say so plainly. */
function changePasswordErrorMessage(error: unknown, fallback: string): string {
  const code = (error as { code?: unknown } | null)?.code;
  if (
    code === "invalid_credentials" ||
    code === "invalid_password" ||
    code === "INVALID_PASSWORD"
  ) {
    return "Current password is incorrect.";
  }
  return authErrorMessage(error, fallback);
}

function AccountContent({ user }: { user: UserDTO }) {
  const toast = useToast().toast;
  const queryClient = useQueryClient();

  const profileQuery = useQuery({
    queryKey: ["profile"],
    queryFn: ({ signal }) => fetchProfile(signal),
    staleTime: 30_000,
    retry: 0,
  });
  const deletionQuery = useQuery({
    queryKey: ["account-deletion"],
    queryFn: ({ signal }) => fetchAccountDeletion(signal),
    staleTime: 30_000,
    retry: 0,
  });

  // ── Profile ─────────────────────────────────────────────────────────────
  const [avatar, setAvatar] = useState<ProfileAvatarId>(
    profileQuery.data?.profile.avatar ?? "initials",
  );
  const [avatarSaving, setAvatarSaving] = useState(false);
  const [name, setName] = useState(user.name);
  const [nameSaving, setNameSaving] = useState(false);
  const [nameError, setNameError] = useState("");
  const [nameSaved, setNameSaved] = useState(false);

  useEffect(() => {
    if (profileQuery.data) setAvatar(profileQuery.data.profile.avatar);
  }, [profileQuery.data]);

  useEffect(() => {
    setName(user.name);
  }, [user.name]);

  const nameDirty = name.trim() !== user.name;

  async function chooseAvatar(next: ProfileAvatarId) {
    if (next === avatar || avatarSaving) return;
    if (!profileAvatarSchema.safeParse({ avatar: next }).success) return;
    const previous = avatar;
    setAvatar(next);
    setAvatarSaving(true);
    try {
      const res = await updateProfileAvatar(next);
      setAvatar(res.profile.avatar);
      queryClient.setQueryData(["profile"], res);
      toast(`Profile picture set to ${avatarPresetLabel(res.profile.avatar)}`);
    } catch (error) {
      setAvatar(previous);
      toast(
        error instanceof Error ? error.message : "Couldn't update your profile picture.",
        "err",
      );
    } finally {
      setAvatarSaving(false);
    }
  }

  async function saveName(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNameError("");
    setNameSaved(false);
    const parsed = profileNameSchema.safeParse({ name });
    if (!parsed.success) {
      setNameError(parsed.error.issues[0]?.message ?? "Check your name and try again.");
      return;
    }
    if (parsed.data.name === user.name) return;
    setNameSaving(true);
    try {
      const result = await authClient.updateUser({ name: parsed.data.name });
      if (result?.error) {
        setNameError(authErrorMessage(result.error, "Couldn't update your name. Try again."));
        return;
      }
      queryClient.setQueryData<{ user: UserDTO } | null>(["session"], (old) =>
        old ? { user: { ...old.user, name: parsed.data.name } } : old,
      );
      setName(parsed.data.name);
      setNameSaved(true);
      toast("Name updated");
    } catch (error) {
      setNameError(authErrorMessage(error, "Couldn't update your name. Try again."));
    } finally {
      setNameSaving(false);
    }
  }

  // ── Sign-in methods & email verification ────────────────────────────────
  const [accounts, setAccounts] = useState<Array<{ providerId?: string }> | null>(null);
  const [verifyStep, setVerifyStep] = useState<"idle" | "code">("idle");
  const [otp, setOtp] = useState("");
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [verifyError, setVerifyError] = useState("");
  const [verifyNotice, setVerifyNotice] = useState("");
  const [linkError, setLinkError] = useState("");
  const [linkSuccess, setLinkSuccess] = useState("");
  const [linkBusy, setLinkBusy] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [revokeOthers, setRevokeOthers] = useState(true);
  const [passwordError, setPasswordError] = useState("");
  const [passwordSaved, setPasswordSaved] = useState("");
  const [passwordSaving, setPasswordSaving] = useState(false);
  const currentPasswordId = useId();
  const newPasswordId = useId();
  const confirmPasswordId = useId();
  const verifyCodeId = useId();

  const configQuery = useQuery({
    queryKey: ["config"],
    queryFn: async ({ signal }) => {
      const res = await fetch("/api/config", { credentials: "include", signal });
      if (!res.ok) return null;
      return (await res.json()) as AppConfig;
    },
    staleTime: 60_000,
    retry: 0,
  });
  const googleEnabled = Boolean(configQuery.data?.providers.google);

  const refreshAccounts = useCallback(async () => {
    try {
      const result = await authClient.listAccounts();
      const raw = result as unknown;
      const list = Array.isArray(raw)
        ? raw
        : Array.isArray((raw as { data?: unknown })?.data)
          ? ((raw as { data: unknown[] }).data ?? [])
          : [];
      setAccounts(list as Array<{ providerId?: string }>);
    } catch {
      // Fall back to showing the password form if account lookup fails.
      setAccounts([{ providerId: "credential" }]);
    }
  }, []);

  useEffect(() => {
    void refreshAccounts();
  }, [refreshAccounts]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const linked = params.get("linked");
    const oauthError = params.get("error");
    if (!linked && !oauthError) return;
    if (linked === "google") {
      setLinkSuccess("Google is connected. You can now log in with Google using this email.");
    }
    if (oauthError) {
      setLinkError(oauthErrorMessage(oauthError));
    }
    void refreshAccounts();
    params.delete("linked");
    params.delete("error");
    params.delete("error_description");
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }, [refreshAccounts]);

  const accountsLoading = accounts === null;
  const hasPassword = accounts ? accounts.some((a) => a.providerId === "credential") : null;
  const googleLinked = Boolean(accounts?.some((a) => a.providerId === "google"));

  async function startEmailVerification() {
    setVerifyError("");
    setVerifyBusy(true);
    try {
      const result = await authClient.sendVerificationEmail({
        email: user.email,
        callbackURL: `${window.location.origin}/account`,
      });
      if (result?.error) {
        setVerifyError(
          verificationErrorMessage(result.error, "Couldn't send the code. Try again."),
        );
        return;
      }
      setVerifyStep("code");
      setOtp("");
      setVerifyNotice(`We sent a 6-digit code to ${user.email}. It expires in 5 minutes.`);
      toast("Verification code sent");
    } catch (error) {
      setVerifyError(verificationErrorMessage(error, "Couldn't send the code. Try again."));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function submitEmailCode(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setVerifyError("");
    const code = otp.trim();
    if (!/^\d{6}$/.test(code)) {
      setVerifyError("Enter the 6-digit code from your email.");
      return;
    }
    setVerifyBusy(true);
    try {
      const result = await authClient.emailOtp.verifyEmail({ email: user.email, otp: code });
      if (result?.error) {
        setVerifyError(
          verificationErrorMessage(result.error, "That code is incorrect or has expired."),
        );
        return;
      }
      await queryClient.invalidateQueries({ queryKey: ["session"] });
      setVerifyStep("idle");
      setOtp("");
      setVerifyError("");
      toast("Email verified. You can now connect Google.");
    } catch (error) {
      setVerifyError(verificationErrorMessage(error, "Couldn't verify that code. Try again."));
    } finally {
      setVerifyBusy(false);
    }
  }

  async function connectGoogle() {
    setLinkError("");
    setLinkSuccess("");
    if (!user.emailVerified) {
      setLinkError("Verify your email above first, then connect Google.");
      return;
    }
    setLinkBusy(true);
    try {
      const result = await authClient.linkSocial({
        provider: "google",
        callbackURL: `${window.location.origin}/account?linked=google`,
        errorCallbackURL: `${window.location.origin}/account`,
      });
      if (result?.error) {
        setLinkError(
          linkAccountErrorMessage(result.error, "Couldn't start Google connection. Try again."),
        );
        setLinkBusy(false);
      }
    } catch (error) {
      setLinkError(linkAccountErrorMessage(error, "Couldn't start Google connection. Try again."));
      setLinkBusy(false);
    }
  }

  async function savePassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPasswordError("");
    setPasswordSaved("");
    const parsed = changePasswordSchema.safeParse({
      currentPassword,
      newPassword,
      confirmPassword,
    });
    if (!parsed.success) {
      setPasswordError(parsed.error.issues[0]?.message ?? "Check your passwords and try again.");
      return;
    }
    setPasswordSaving(true);
    try {
      const result = await authClient.changePassword({
        currentPassword: parsed.data.currentPassword,
        newPassword: parsed.data.newPassword,
        revokeOtherSessions: revokeOthers,
      });
      if (result?.error) {
        setPasswordError(
          changePasswordErrorMessage(result.error, "Couldn't change your password. Try again."),
        );
        return;
      }
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPasswordSaved(
        revokeOthers
          ? "Password updated. Your other devices have been signed out."
          : "Password updated.",
      );
      toast("Password updated");
    } catch (error) {
      setPasswordError(
        changePasswordErrorMessage(error, "Couldn't change your password. Try again."),
      );
    } finally {
      setPasswordSaving(false);
    }
  }

  // ── Data & account ──────────────────────────────────────────────────────
  const [exporting, setExporting] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const deletion = deletionQuery.data?.deletion ?? null;

  async function downloadBackup(): Promise<void> {
    if (exporting) return;
    setExporting(true);
    try {
      const result = await exportAllNotes();
      if (result.notes === 0) {
        toast("There are no notes to export yet.", "info");
        return;
      }
      toast(backupSummary(result));
    } finally {
      setExporting(false);
    }
  }

  async function handleBackupClick() {
    try {
      await downloadBackup();
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't export all notes.", "err");
    }
  }

  async function handleScheduleDeletion() {
    const res = await scheduleAccountDeletion();
    queryClient.setQueryData(["account-deletion"], res);
    clearAllLocalDrafts();
    if (res.deletion) {
      toast(`Account scheduled for deletion on ${formatFullDate(res.deletion.executeAfter)}`);
    }
  }

  async function handleCancelDeletion() {
    await cancelAccountDeletion();
    queryClient.setQueryData(["account-deletion"], { deletion: null });
    toast("Account deletion cancelled");
  }

  async function handleDialogDownload() {
    if (exporting) return;
    setExporting(true);
    try {
      const result = await exportAllNotes();
      if (result.notes === 0) {
        toast("There are no notes to export yet.", "info");
        return;
      }
      toast(backupSummary(result));
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="nv-app min-h-svh bg-bg text-ink">
      <header className="border-b border-line bg-bg">
        <div className="mx-auto flex h-14 max-w-[820px] items-center justify-between gap-3 px-4 sm:px-6">
          <Logo href="/app" />
          <Link href="/app" className={buttonStyles("secondary", "sm", "gap-2")}>
            <ArrowLeft size={14} /> Back to notebook
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-[760px] px-4 py-8 sm:px-6 sm:py-10">
        <h1 className="font-display text-[clamp(30px,4vw,40px)] leading-[1.05] font-medium tracking-[-0.03em] text-ink">
          Account settings
        </h1>
        <p className="mt-2 max-w-[52ch] text-[14.5px] leading-relaxed text-ink-2">
          Choose how you appear in NotesVault, change your password and manage your data.
        </p>

        <div className="mt-8 space-y-5">
          {/* Profile */}
          <section className={cardClass} aria-labelledby="account-profile-heading">
            <SectionHeading
              id="account-profile-heading"
              icon={<UserRound size={17} />}
              title="Profile"
              description="Your name and the picture shown in the sidebar."
            />

            <div className="mt-5 flex flex-wrap items-center gap-4 rounded-xl border border-line bg-bg/50 p-4">
              <ProfileAvatar avatar={avatar} name={user.name} size="xl" />
              <div className="min-w-0">
                <p className="truncate text-[16px] font-medium text-ink">{user.name}</p>
                <p className="mt-0.5 truncate text-[13px] text-ink-2">{user.email}</p>
                <p className="mt-1 text-[11.5px] text-ink-3">
                  Profile picture: {avatarPresetLabel(avatar)}
                </p>
              </div>
            </div>

            <fieldset className="mt-5">
              <legend className="text-[13px] font-medium text-ink">Profile picture</legend>
              <p className="mt-0.5 text-[12px] leading-relaxed text-ink-2">
                Pick a stamp for your notebook. Initials use your name.
              </p>
              <div className="mt-3 grid grid-cols-6 gap-2 sm:grid-cols-11">
                <button
                  type="button"
                  onClick={() => void chooseAvatar("initials")}
                  aria-label="Use initials"
                  aria-pressed={avatar === "initials"}
                  title="Initials"
                  disabled={avatarSaving}
                  className={cn(
                    "flex h-11 w-11 items-center justify-center rounded-full transition-transform hover:scale-105 disabled:opacity-60",
                    avatar === "initials" && "ring-2 ring-accent ring-offset-2 ring-offset-surface",
                  )}
                >
                  <ProfileAvatar avatar="initials" name={user.name} size="md" />
                </button>
                {AVATAR_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => void chooseAvatar(preset.id)}
                    aria-label={`Use ${preset.label}`}
                    aria-pressed={avatar === preset.id}
                    title={preset.label}
                    disabled={avatarSaving}
                    className={cn(
                      "flex h-11 w-11 items-center justify-center rounded-full transition-transform hover:scale-105 disabled:opacity-60",
                      avatar === preset.id &&
                        "ring-2 ring-accent ring-offset-2 ring-offset-surface",
                    )}
                  >
                    <ProfileAvatar avatar={preset.id} name={user.name} size="md" />
                  </button>
                ))}
              </div>
            </fieldset>

            <form onSubmit={saveName} noValidate className="mt-6">
              <label
                htmlFor="account-name"
                className="mb-1.5 block text-[13px] font-medium text-ink"
              >
                Display name
              </label>
              <input
                id="account-name"
                type="text"
                autoComplete="name"
                maxLength={80}
                className={inputClass}
                value={name}
                onChange={(event) => {
                  setName(event.target.value);
                  setNameSaved(false);
                }}
                placeholder="How your notes are signed"
                required
              />
              <div className="mt-3 flex flex-wrap items-center gap-3">
                <button
                  type="submit"
                  className={buttonStyles("primary", "sm")}
                  disabled={!nameDirty || nameSaving}
                >
                  {nameSaving ? <LoaderCircle size={14} className="nv-spin" /> : null}
                  Save name
                </button>
                {nameSaved && !nameDirty && (
                  <span
                    role="status"
                    className="inline-flex items-center gap-1.5 text-[12.5px] text-ok"
                  >
                    <Check size={14} /> Name saved
                  </span>
                )}
              </div>
              {nameError && <ErrorLine message={nameError} />}
            </form>

            <div className="mt-6 border-t border-line pt-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-[13px] font-medium text-ink">Email</p>
                  <p className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-ink-2">
                    <span className="font-medium text-ink">{user.email}</span>
                    {user.emailVerified ? (
                      <span className="inline-flex items-center gap-1 rounded-full border border-ok/25 bg-ok-soft px-2 py-0.5 text-[11px] font-medium text-ok">
                        <Check size={11} /> Verified
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded-full border border-warn/35 bg-warn-soft px-2 py-0.5 text-[11px] font-medium text-warn">
                        <AlertTriangle size={11} /> Not verified
                      </span>
                    )}
                  </p>
                </div>
                {!user.emailVerified && verifyStep === "idle" && (
                  <button
                    type="button"
                    onClick={() => void startEmailVerification()}
                    disabled={verifyBusy}
                    className={buttonStyles("secondary", "sm", "flex-none")}
                  >
                    {verifyBusy ? <LoaderCircle size={14} className="nv-spin" /> : null}
                    Verify email
                  </button>
                )}
              </div>
              <p className="mt-1.5 text-[12px] leading-relaxed text-ink-3">
                {user.emailVerified
                  ? "Verified emails can be used to connect Google sign-in and recover your password. Email changes aren't available with Neon Auth yet."
                  : "Verify your email to connect Google sign-in with this same address. Email changes aren't available with Neon Auth yet."}
              </p>

              {!user.emailVerified && verifyStep === "code" && (
                <form
                  onSubmit={submitEmailCode}
                  className="mt-3 rounded-xl border border-line bg-bg/50 p-3.5"
                >
                  <p className="text-[12.5px] leading-relaxed text-ink-2">{verifyNotice}</p>
                  <div className="mt-2.5 flex flex-wrap items-center gap-2">
                    <label htmlFor={verifyCodeId} className="sr-only">
                      Verification code
                    </label>
                    <input
                      id={verifyCodeId}
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={6}
                      value={otp}
                      onChange={(event) =>
                        setOtp(event.target.value.replace(/\D/g, "").slice(0, 6))
                      }
                      placeholder="6-digit code"
                      className="h-10 w-[136px] rounded-lg border border-line-2 bg-surface px-3 text-center font-mono text-[15px] tracking-[0.18em] text-ink outline-none transition-[border-color,box-shadow] placeholder:text-[12px] placeholder:tracking-normal placeholder:text-ink-3/70 focus:border-accent focus:ring-[3px] focus:ring-accent/15"
                    />
                    <button
                      type="submit"
                      className={buttonStyles("primary", "sm")}
                      disabled={verifyBusy}
                    >
                      {verifyBusy ? <LoaderCircle size={14} className="nv-spin" /> : null}
                      Verify
                    </button>
                    <button
                      type="button"
                      onClick={() => void startEmailVerification()}
                      disabled={verifyBusy}
                      className={buttonStyles("secondary", "sm")}
                    >
                      Resend code
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setVerifyStep("idle");
                        setOtp("");
                        setVerifyError("");
                      }}
                      disabled={verifyBusy}
                      className="text-[12.5px] font-medium text-ink-3 transition-colors hover:text-ink"
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              )}
              {verifyError && <ErrorLine message={verifyError} />}
            </div>
          </section>

          {/* Sign-in methods & password */}
          <section className={cardClass} aria-labelledby="account-password-heading">
            <SectionHeading
              id="account-password-heading"
              icon={<KeyRound size={17} />}
              title="Sign-in & security"
              description="How you log in to NotesVault, and your password."
            />

            {googleEnabled && (
              <div className="mt-5">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-bg/50 p-4">
                  <div className="flex min-w-0 items-start gap-3">
                    <span className="flex h-9 w-9 flex-none items-center justify-center rounded-lg border border-line bg-surface">
                      <GoogleMark />
                    </span>
                    <div className="min-w-0">
                      <p className="text-[13px] font-medium text-ink">Google</p>
                      <p className="mt-0.5 text-[12.5px] leading-relaxed text-ink-2">
                        {googleLinked
                          ? "Connected. You can log in with Google using the same email."
                          : "Connect Google to log in with one click using the same email."}
                      </p>
                    </div>
                  </div>
                  {googleLinked ? (
                    <span className="inline-flex flex-none items-center gap-1.5 rounded-full border border-ok/25 bg-ok-soft px-2.5 py-1 text-[12px] font-medium text-ok">
                      <Check size={13} /> Connected
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void connectGoogle()}
                      disabled={linkBusy || accountsLoading || !user.emailVerified}
                      title={!user.emailVerified ? "Verify your email first" : undefined}
                      className={buttonStyles("secondary", "sm", "flex-none gap-2")}
                    >
                      {linkBusy ? (
                        <LoaderCircle size={14} className="nv-spin" />
                      ) : (
                        <GoogleMark size={16} />
                      )}
                      Connect Google
                    </button>
                  )}
                </div>
                {!googleLinked && !user.emailVerified && (
                  <p className="mt-1.5 px-1 text-[12px] text-ink-3">
                    Verify your email above first — Google sign-in needs a verified address.
                  </p>
                )}
                {linkError && <ErrorLine message={linkError} />}
                {linkSuccess && <SuccessLine message={linkSuccess} />}
              </div>
            )}

            <div className="mt-6 border-t border-line pt-5">
              <p className="text-[13px] font-medium text-ink">Password</p>
              <p className="mt-0.5 text-[12px] leading-relaxed text-ink-2">
                Change the password you use to log in with email.
              </p>
              {hasPassword === null ? (
                <p className="mt-4 inline-flex items-center gap-2 text-[13px] text-ink-2">
                  <LoaderCircle size={14} className="nv-spin" /> Checking your sign-in method…
                </p>
              ) : hasPassword === false ? (
                <div className="mt-4 rounded-xl border border-line bg-bg/50 px-4 py-3.5 text-[13px] leading-relaxed text-ink-2">
                  You sign in with Google, so there&apos;s no NotesVault password on this account.
                </div>
              ) : (
                <form onSubmit={savePassword} noValidate className="mt-4">
                  <input
                    type="email"
                    name="username"
                    autoComplete="username"
                    value={user.email}
                    readOnly
                    tabIndex={-1}
                    aria-hidden="true"
                    className="sr-only"
                  />
                  <div className="space-y-4">
                    <div>
                      <label
                        htmlFor={currentPasswordId}
                        className="mb-1.5 block text-[13px] font-medium text-ink"
                      >
                        Current password
                      </label>
                      <input
                        id={currentPasswordId}
                        type="password"
                        autoComplete="current-password"
                        className={inputClass}
                        value={currentPassword}
                        onChange={(event) => setCurrentPassword(event.target.value)}
                        placeholder="Your current password"
                        required
                      />
                    </div>
                    <div>
                      <label
                        htmlFor={newPasswordId}
                        className="mb-1.5 block text-[13px] font-medium text-ink"
                      >
                        New password
                      </label>
                      <div className="relative">
                        <input
                          id={newPasswordId}
                          type={showNewPassword ? "text" : "password"}
                          autoComplete="new-password"
                          className={cn(inputClass, "pr-11")}
                          value={newPassword}
                          onChange={(event) => setNewPassword(event.target.value)}
                          placeholder="At least 8 characters"
                          minLength={8}
                          required
                        />
                        <button
                          type="button"
                          aria-label={showNewPassword ? "Hide password" : "Show password"}
                          aria-pressed={showNewPassword}
                          className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-ink-3 transition-colors hover:text-ink"
                          onClick={() => setShowNewPassword((value) => !value)}
                        >
                          {showNewPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                      </div>
                    </div>
                    <div>
                      <label
                        htmlFor={confirmPasswordId}
                        className="mb-1.5 block text-[13px] font-medium text-ink"
                      >
                        Confirm new password
                      </label>
                      <input
                        id={confirmPasswordId}
                        type={showNewPassword ? "text" : "password"}
                        autoComplete="new-password"
                        className={inputClass}
                        value={confirmPassword}
                        onChange={(event) => setConfirmPassword(event.target.value)}
                        placeholder="Type it again"
                        required
                      />
                    </div>
                  </div>

                  <label className="mt-4 flex cursor-pointer items-start gap-2.5 rounded-xl border border-line bg-bg/50 px-3.5 py-3">
                    <input
                      type="checkbox"
                      checked={revokeOthers}
                      onChange={(event) => setRevokeOthers(event.target.checked)}
                      className="mt-0.5 h-4 w-4 flex-none accent-[var(--accent)]"
                    />
                    <span>
                      <span className="block text-[13px] font-medium text-ink">
                        Sign out other devices
                      </span>
                      <span className="mt-0.5 block text-[12px] leading-relaxed text-ink-2">
                        Keep this device signed in and sign out everywhere else.
                      </span>
                    </span>
                  </label>

                  {passwordError && <ErrorLine message={passwordError} />}
                  {passwordSaved && <SuccessLine message={passwordSaved} />}

                  <button
                    type="submit"
                    className={buttonStyles("primary", "sm", "mt-4")}
                    disabled={passwordSaving}
                  >
                    {passwordSaving ? <LoaderCircle size={14} className="nv-spin" /> : null}
                    Update password
                  </button>
                </form>
              )}
            </div>
          </section>

          {/* Data & account */}
          <section className={cardClass} aria-labelledby="account-data-heading">
            <SectionHeading
              id="account-data-heading"
              icon={<Download size={17} />}
              title="Data & account"
              description="Take a copy of your notebook or delete your account."
            />

            <div className="mt-5 rounded-xl border border-line bg-bg/50 p-4">
              <p className="text-[13px] font-medium text-ink">Download a copy</p>
              <p className="mt-0.5 text-[12.5px] leading-relaxed text-ink-2">
                Every note as Markdown, plus every drawing as a PNG and JSON file, in one zip.
              </p>
              <button
                type="button"
                onClick={() => void handleBackupClick()}
                disabled={exporting}
                className={buttonStyles("secondary", "sm", "mt-3 gap-2")}
              >
                {exporting ? (
                  <LoaderCircle size={14} className="nv-spin" />
                ) : (
                  <Download size={14} />
                )}
                {exporting ? "Preparing zip…" : "Download notes & drawings (.zip)"}
              </button>
            </div>

            {deletion ? (
              <div className="mt-4 rounded-xl border border-warn/35 bg-warn-soft px-4 py-3.5">
                <p className="flex items-start gap-2 text-[13px] font-medium text-ink">
                  <AlertTriangle size={15} className="mt-0.5 flex-none text-warn" />
                  <span>
                    Account deletion scheduled for{" "}
                    <strong className="font-medium">{formatFullDate(deletion.executeAfter)}</strong>
                    .
                  </span>
                </p>
                <p className="mt-1 pl-[23px] text-[12.5px] leading-relaxed text-ink-2">
                  You can keep using NotesVault, download a copy or cancel any time before then.
                </p>
                <div className="mt-3 flex flex-wrap gap-2 pl-[23px]">
                  <button
                    type="button"
                    onClick={() => void handleBackupClick()}
                    disabled={exporting}
                    className={buttonStyles("secondary", "sm", "gap-2")}
                  >
                    {exporting ? (
                      <LoaderCircle size={14} className="nv-spin" />
                    ) : (
                      <Download size={14} />
                    )}
                    Download backup
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      void handleCancelDeletion().catch((error: unknown) => {
                        toast(
                          error instanceof Error ? error.message : "Couldn't cancel deletion.",
                          "err",
                        );
                      });
                    }}
                    className={buttonStyles("primary", "sm")}
                  >
                    Cancel deletion
                  </button>
                  <button
                    type="button"
                    onClick={() => setDialogOpen(true)}
                    className={buttonStyles("secondary", "sm")}
                  >
                    Details
                  </button>
                </div>
              </div>
            ) : (
              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-bg/50 p-4">
                <div className="min-w-0">
                  <p className="text-[13px] font-medium text-ink">Delete account</p>
                  <p className="mt-0.5 text-[12.5px] leading-relaxed text-ink-2">
                    Notes, drawings and your account are removed after a 7-day grace period.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setDialogOpen(true)}
                  className={buttonStyles("danger", "sm", "gap-2")}
                >
                  <Trash2 size={14} /> Delete account…
                </button>
              </div>
            )}
          </section>
        </div>
      </main>

      <DeleteAccountDialog
        open={dialogOpen}
        deletion={deletion}
        exporting={exporting}
        onClose={() => setDialogOpen(false)}
        onDownloadAll={handleDialogDownload}
        onSchedule={handleScheduleDeletion}
        onCancelDeletion={handleCancelDeletion}
      />
    </div>
  );
}
