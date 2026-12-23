import { Suspense } from "react";
import { Workspace } from "@/components/workspace/workspace";

export default function AppPage() {
  return (
    <Suspense fallback={null}>
      <Workspace />
    </Suspense>
  );
}
