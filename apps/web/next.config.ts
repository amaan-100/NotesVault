import type { NextConfig } from "next";

const apiOrigin = (process.env.API_ORIGIN ?? "http://localhost:8787").replace(/\/$/, "");

const nextConfig: NextConfig = {
  transpilePackages: ["@notesvault/shared"],
  poweredByHeader: false,
  async rewrites() {
    // `/api/auth/*` (Neon Auth proxy) and `/api/config` are handled by Next.js
    // route handlers in this app. External rewrites are checked before dynamic
    // routes, so list the API paths that go to the Hono service explicitly
    // instead of proxying all of `/api/*`.
    const proxied = [
      "/api/health",
      "/api/notes",
      "/api/notes/:path*",
      "/api/tags",
      "/api/account",
      "/api/account/:path*",
      "/api/profile",
    ];
    return proxied.map((source) => ({
      source,
      destination: `${apiOrigin}${source}`,
    }));
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default nextConfig;
