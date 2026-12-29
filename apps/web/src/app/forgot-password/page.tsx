import type { Metadata } from "next";
import { AuthShell } from "@/components/auth/auth-shell";
import { ForgotPasswordForm } from "@/components/auth/password-reset-forms";

export const metadata: Metadata = {
  title: "Forgot password",
  description: "Request a link to reset your NotesVault password.",
};

export default function ForgotPasswordPage() {
  return (
    <AuthShell
      footer={
        <span>
          Free to use · <span className="text-ink-2">NotesVault</span>
        </span>
      }
    >
      <ForgotPasswordForm />
    </AuthShell>
  );
}
