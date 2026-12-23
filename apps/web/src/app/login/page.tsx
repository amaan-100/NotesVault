import type { Metadata } from "next";
import { LoginForm } from "@/components/auth/auth-forms";
import { AuthShell } from "@/components/auth/auth-shell";

export const metadata: Metadata = {
  title: "Log in",
  description: "Log in to your NotesVault notebook.",
};

export default function LoginPage() {
  return (
    <AuthShell
      footer={
        <span>
          Free to use · <span className="text-ink-2">NotesVault</span>
        </span>
      }
    >
      <LoginForm />
    </AuthShell>
  );
}
