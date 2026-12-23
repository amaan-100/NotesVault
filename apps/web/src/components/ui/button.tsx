import type { ButtonHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

type Variant = "primary" | "secondary" | "ghost" | "danger" | "ink" | "ink-ghost";
type Size = "sm" | "md" | "lg";

const VARIANTS: Record<Variant, string> = {
  primary: "bg-accent text-accent-fg hover:bg-accent-hover shadow-[0_1px_2px_rgb(26_24_21/0.12)]",
  secondary: "bg-surface text-ink border border-line-2 hover:border-ink-3 hover:bg-surface-2/50",
  ghost: "bg-transparent text-ink-2 hover:bg-surface-2 hover:text-ink",
  danger: "bg-danger text-danger-fg hover:bg-danger-hover",
  ink: "bg-ink text-bg hover:bg-ink/90",
  "ink-ghost": "bg-transparent text-ink-2 hover:bg-line/60 hover:text-ink",
};

const SIZES: Record<Size, string> = {
  sm: "h-9 px-3.5 text-[13.5px] gap-1.5 rounded-[9px]",
  md: "h-11 px-5 text-[15px] gap-2 rounded-[10px]",
  lg: "h-12 px-6 text-[15.5px] gap-2 rounded-[11px]",
};

export function buttonStyles(variant: Variant = "primary", size: Size = "md", className?: string) {
  return cn(
    "inline-flex select-none items-center justify-center font-medium leading-none transition-[background-color,border-color,color,transform,box-shadow] duration-150 active:translate-y-px disabled:pointer-events-none disabled:opacity-50",
    VARIANTS[variant],
    SIZES[size],
    className,
  );
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
}

export function Button({
  variant = "primary",
  size = "md",
  className,
  type = "button",
  ...props
}: ButtonProps) {
  return <button type={type} className={buttonStyles(variant, size, className)} {...props} />;
}

/** Small square icon button used in toolbars and headers. */
export function iconButtonStyles(
  tone: "default" | "danger" | "accent" = "default",
  active = false,
  className?: string,
) {
  return cn(
    "inline-flex h-8 w-8 flex-none items-center justify-center rounded-lg transition-colors duration-150 disabled:pointer-events-none disabled:opacity-35",
    tone === "default" && "text-ink-2 hover:bg-surface-2 hover:text-ink",
    tone === "danger" && "text-ink-2 hover:bg-danger-soft hover:text-danger",
    tone === "accent" && "text-ink-2 hover:bg-accent-soft hover:text-accent",
    active && tone === "default" && "bg-accent-soft text-accent",
    active && tone === "accent" && "bg-accent-soft text-accent",
    className,
  );
}
