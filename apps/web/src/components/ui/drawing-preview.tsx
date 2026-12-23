"use client";

import type { Drawing } from "@notesvault/shared";
import { useEffect, useRef } from "react";
import { type InkTheme, renderDrawing } from "@/lib/drawing";
import { cn } from "@/lib/utils";

export function DrawingPreview({
  drawing,
  className,
  label,
  theme = "light",
}: {
  drawing: Drawing | null | undefined;
  className?: string;
  label?: string;
  theme?: InkTheme;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const parent = canvas.parentElement;
    if (!parent) return;

    const paint = () => {
      const width = parent.clientWidth;
      const height = parent.clientHeight;
      if (width === 0 || height === 0) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      renderDrawing(ctx, drawing, width, height, undefined, theme);
    };

    paint();
    const observer = new ResizeObserver(paint);
    observer.observe(parent);
    return () => observer.disconnect();
  }, [drawing, theme]);

  if (!drawing || drawing.strokes.length === 0) return null;

  return (
    <div className={cn("relative overflow-hidden", className)}>
      <canvas
        ref={canvasRef}
        className="block"
        role={label ? "img" : undefined}
        aria-label={label}
        aria-hidden={label ? undefined : true}
      />
    </div>
  );
}
