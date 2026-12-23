import { existsSync } from "node:fs";
import { defineConfig } from "drizzle-kit";

for (const file of ["../../.env", ".env"]) {
  if (existsSync(file)) {
    try {
      process.loadEnvFile(file);
      break;
    } catch {
      // ignore
    }
  }
}

const url = process.env.DATABASE_URL_UNPOOLED ?? process.env.DATABASE_URL;
if (!url) throw new Error("DATABASE_URL_UNPOOLED or DATABASE_URL must be set");

export default defineConfig({
  schema: "./src/db/schema.ts",
  out: "./drizzle",
  dialect: "postgresql",
  dbCredentials: { url },
  strict: true,
  verbose: true,
});
