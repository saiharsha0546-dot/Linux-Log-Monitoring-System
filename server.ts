/**
 * Local server: serves the API plus the React app.
 *   npm run dev   -> Vite dev middleware with HMR
 *   npm start     -> serves the production build from dist/
 * On Vercel this file is not used: the frontend is served statically and
 * api/index.ts runs as a serverless function.
 */
import "dotenv/config";
import express from "express";
import path from "path";
import api from "./api/index.ts";

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  const isProduction = process.env.NODE_ENV === "production";

  app.use(api);

  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath, { index: false }));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`SentinelLog Pro running on http://localhost:${PORT} (${isProduction ? "production" : "development"})`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
