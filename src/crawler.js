const HOSTS = [
  "txguard.app",
  "api.txguard.app",
  "txguard.aiutino-sfida.workers.dev",
];
export const SITEMAP_PATHS = [
  "/",
  "/docs",
  "/x402-guide",
  "/llms.txt",
  "/openapi.json",
  "/.well-known/402index-verify.txt",
  "/.well-known/a2a-marketplace-claim.txt",
  "/.well-known/agent-card.json",
  "/.well-known/agent-registration.json",
  "/.well-known/agent.json",
  "/.well-known/ai-catalog.json",
  "/.well-known/apis.json",
  "/.well-known/mcp-registry-auth",
  "/.well-known/mcp.json",
  "/.well-known/mcp/server-card.json",
  "/.well-known/x402",
  "/.well-known/x402-service.json",
  "/.well-known/x402-trust.txt",
  "/.well-known/x402.json",
];
const ROBOTS_COMMENTS = [];

export function crawlerDocument(req, cors = {}) {
  const url = new URL(req.url);
  if (url.pathname !== "/sitemap.xml" && url.pathname !== "/robots.txt") return null;
  if (req.method !== "GET" && req.method !== "HEAD") {
    return new Response("Method Not Allowed\n", { status: 405, headers: { ...cors, "content-type": "text/plain; charset=utf-8", allow: "GET, HEAD, OPTIONS" } });
  }
  // Only advertise configured hosts; unknown hosts use the primary canonical domain.
  const origin = "https://" + (HOSTS.includes(url.hostname) ? url.hostname : HOSTS[0]);
  let body, type;
  if (url.pathname === "/sitemap.xml") {
    const entries = SITEMAP_PATHS.map(path => "  <url><loc>" + origin + path + "</loc></url>");
    body = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + entries.join("\n") + "\n</urlset>\n";
    type = "application/xml; charset=utf-8";
  } else {
    body = ["User-agent: *", "Allow: /", "", ...ROBOTS_COMMENTS, "Sitemap: " + origin + "/sitemap.xml", ""].join("\n");
    type = "text/plain; charset=utf-8";
  }
  return new Response(req.method === "HEAD" ? null : body, { status: 200, headers: { ...cors, "content-type": type, "cache-control": "public, max-age=300", "x-content-type-options": "nosniff" } });
}
