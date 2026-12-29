import type { Metadata } from "next";
import { AuthShell } from "@/components/auth/auth-shell";
import { ResetPasswordForm } from "@/components/auth/password-reset-forms";

export const metadata: Metadata = {
  title: "Reset password",
  description: "Choose a new password for your NotesVault account.",
};

export default function ResetPasswordPage() {
  return (
    <AuthShell
      footer={
        <span>
          Free to use · <span className="text-ink-2">NotesVault</span>
        </span>
      }
    >
      <ResetPasswordForm />
    </AuthShell>
  );
}
