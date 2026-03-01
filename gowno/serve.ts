import { existsSync } from "fs";
import { join } from "path";

const DIST = "./dist";
const PORT = Number(process.env.PORT) || 3000;

Bun.serve({
  port: PORT,
  async fetch(req) {
    const url = new URL(req.url);
    let path = join(DIST, url.pathname);

    // Serve static file if it exists.
    if (existsSync(path) && !Bun.file(path).name?.endsWith("/")) {
      return new Response(Bun.file(path));
    }

    // SPA fallback: serve index.html for all routes.
    return new Response(Bun.file(join(DIST, "index.html")));
  },
});

console.log(`Serving on http://localhost:${PORT}`);
