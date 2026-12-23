import type { Metadata } from "next";
import { RegisterForm } from "@/components/auth/auth-forms";
import { AuthShell } from "@/components/auth/auth-shell";

export const metadata: Metadata = {
  title: "Create an account",
  description: "Create a free NotesVault account for writing and drawing.",
};

export default function RegisterPage() {
  return (
    <AuthShell
      footer={
        <span>
          Free to use · <span className="text-ink-2">NotesVault</span>
        </span>
      }
    >
      <RegisterForm />
    </AuthShell>
  );
}
