import type { Metadata } from "next";
import { QueryProvider } from "@/components/providers";
import { ToastProvider } from "@/components/ui/toast";
import { ThemeProvider } from "@/lib/theme";

export const metadata: Metadata = {
  title: "Workspace",
  description: "Write, draw and search your notes.",
};

export default function AppLayout({ children }: { children: React.ReactNode }) {
  return (
    <ThemeProvider>
      <QueryProvider>
        <ToastProvider>{children}</ToastProvider>
      </QueryProvider>
    </ThemeProvider>
  );
}
