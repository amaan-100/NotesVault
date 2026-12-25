import type { Drawing } from "@notesvault/shared";
import { DEFAULT_DRAWING_ASPECT, renderDrawing } from "./drawing";

const MAX_SIDE = 1600;
const EXPORT_BACKGROUND = "#fbf9f4";

/**
 * Renders a vector drawing onto a paper-coloured PNG at up to 1600px on its longest side.
 * Always rendered with light-theme ink so the file looks right wherever it is opened.
 */
export async function drawingToPngBlob(drawing: Drawing, maxSide = MAX_SIDE): Promise<Blob> {
  if (!drawing.strokes.length) throw new Error("There is no drawing to export.");
  const aspect = Math.min(8, Math.max(0.2, drawing.aspect ?? DEFAULT_DRAWING_ASPECT));
  const width = Math.max(1, aspect >= 1 ? maxSide : Math.round(maxSide * aspect));
  const height = Math.max(1, aspect >= 1 ? Math.round(maxSide / aspect) : maxSide);

  const layer = document.createElement("canvas");
  layer.width = width;
  layer.height = height;
  const layerCtx = layer.getContext("2d");
  if (!layerCtx) throw new Error("Couldn't prepare the drawing export.");
  renderDrawing(layerCtx, drawing, width, height, undefined, "light");

  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Couldn't prepare the drawing export.");
  ctx.fillStyle = EXPORT_BACKGROUND;
  ctx.fillRect(0, 0, width, height);
  ctx.drawImage(layer, 0, 0);

  const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
  if (!blob) throw new Error("Couldn't export the drawing.");
  return blob;
}
