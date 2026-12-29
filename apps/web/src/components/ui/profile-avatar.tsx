import type { ProfileAvatar as ProfileAvatarId } from "@notesvault/shared";
import {
  Book,
  Coffee,
  Compass,
  Droplet,
  Feather,
  Leaf,
  type LucideIcon,
  Moon,
  Mountain,
  Send,
  Sparkles,
} from "lucide-react";
import { cn, initials } from "@/lib/utils";

export interface AvatarPreset {
  id: Exclude<ProfileAvatarId, "initials">;
  label: string;
  icon: LucideIcon;
  /** Fixed pastel/stamp colours that read well on both light and dark themes. */
  background: string;
  foreground: string;
}

export const AVATAR_PRESETS: AvatarPreset[] = [
  {
    id: "quill",
    label: "Quill",
    icon: Feather,
    background: "#EAD9C4",
    foreground: "#7A4B2A",
  },
  { id: "ink", label: "Ink drop", icon: Droplet, background: "#D9E2EC", foreground: "#2B4A6F" },
  {
    id: "notebook",
    label: "Notebook",
    icon: Book,
    background: "#E7DFD3",
    foreground: "#5B4A36",
  },
  {
    id: "compass",
    label: "Compass",
    icon: Compass,
    background: "#DCE6DC",
    foreground: "#3B5D45",
  },
  {
    id: "plane",
    label: "Paper plane",
    icon: Send,
    background: "#E5E0F0",
    foreground: "#4B3F72",
  },
  { id: "moon", label: "Moon", icon: Moon, background: "#D9DEEA", foreground: "#33406B" },
  { id: "leaf", label: "Leaf", icon: Leaf, background: "#D6E6DA", foreground: "#2F5D45" },
  {
    id: "mountain",
    label: "Mountain",
    icon: Mountain,
    background: "#E5DAD1",
    foreground: "#6A4B3A",
  },
  { id: "coffee", label: "Coffee", icon: Coffee, background: "#EBDCC8", foreground: "#6E4726" },
  { id: "spark", label: "Spark", icon: Sparkles, background: "#EFE3BF", foreground: "#7A5A12" },
];

const SIZES = {
  sm: { box: 32, icon: 15, text: 11 },
  md: { box: 40, icon: 18, text: 13 },
  lg: { box: 64, icon: 28, text: 21 },
  xl: { box: 88, icon: 38, text: 28 },
} as const;

export function avatarPresetLabel(avatar: ProfileAvatarId): string {
  if (avatar === "initials") return "Initials";
  return AVATAR_PRESETS.find((preset) => preset.id === avatar)?.label ?? "Initials";
}

export function ProfileAvatar({
  avatar,
  name,
  size = "md",
  className,
}: {
  avatar: ProfileAvatarId;
  name: string;
  size?: keyof typeof SIZES;
  className?: string;
}) {
  const dims = SIZES[size];
  const preset = avatar === "initials" ? undefined : AVATAR_PRESETS.find((p) => p.id === avatar);

  if (preset) {
    const Icon = preset.icon;
    return (
      <span
        aria-hidden
        className={cn(
          "inline-flex flex-none items-center justify-center rounded-full border border-black/10",
          className,
        )}
        style={{
          width: dims.box,
          height: dims.box,
          background: preset.background,
          color: preset.foreground,
        }}
      >
        <Icon size={dims.icon} strokeWidth={1.8} />
      </span>
    );
  }

  return (
    <span
      aria-hidden
      className={cn(
        "inline-flex flex-none items-center justify-center rounded-full bg-accent-soft font-semibold text-accent",
        className,
      )}
      style={{ width: dims.box, height: dims.box, fontSize: dims.text, letterSpacing: "-0.02em" }}
    >
      {initials(name)}
    </span>
  );
}
