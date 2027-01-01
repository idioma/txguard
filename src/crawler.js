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
  "/.well-known/security.txt",
  "/.well-known/x402",
  "/.well-known/x402-service.json",
  "/.well-known/x402-trust.txt",
  "/.well-known/x402.json",
];
const ROBOTS_COMMENTS = [];

export const SECURITY_EXPIRES = "2027-12-31T23:59:59Z";
const SECURITY_CONTACT = "mailto:9yzaksc2@mail.grokbot.com";
const SECURITY_POLICY = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>TxGuard \u2013 security policy</title>\n<link rel=\"canonical\" href=\"https://txguard.app/security\">\n<style>body{font:16px/1.55 system-ui,sans-serif;max-width:760px;margin:2em auto;padding:0 18px;color:#14201b}a{color:#0b5438}</style>\n</head><body><main>\n<p><a href=\"/\">TxGuard</a></p>\n<h1>Reporting a security vulnerability</h1>\n<p>To report a suspected security vulnerability in TxGuard (<a href=\"https://txguard.app\">txguard.app</a>) or its <a href=\"https://github.com/idioma/txguard\">source code</a>, email <a href=\"mailto:9yzaksc2@mail.grokbot.com\">9yzaksc2@mail.grokbot.com</a>.</p>\n<p>Include the affected URL or component, a description of the issue and its potential impact, and steps to reproduce it. Do not send private keys, seed phrases, passwords, or credit-pass keys. Please report privately by email rather than in a public GitHub issue.</p>\n<p>We accept reports in English and Italian.</p>\n<p><a href=\"/.well-known/security.txt\">security.txt</a></p>\n</main></body></html>\n";

function securityDocument(req, url, cors) {
 const path=url.pathname;
 if (!["/.well-known/security.txt","/security.txt","/security"].includes(path)) return null;
 if (req.method!=="GET" && req.method!=="HEAD") {
  return new Response("Method Not Allowed\n",{status:405,headers:{...cors,"content-type":"text/plain; charset=utf-8",allow:"GET, HEAD, OPTIONS"}});
 }
 const origin="https://"+(HOSTS.includes(url.hostname)?url.hostname:HOSTS[0]);
 const canonical="https://"+HOSTS[0];
 if(path==="/security.txt") return new Response(null,{status:301,headers:{...cors,location:origin+"/.well-known/security.txt","cache-control":"public, max-age=300"}});
 const isPolicy=path==="/security";
 const body=isPolicy ? SECURITY_POLICY : [
  "Contact: "+SECURITY_CONTACT,
  "Expires: "+SECURITY_EXPIRES,
  "Preferred-Languages: en, it",
  "Canonical: "+origin+"/.well-known/security.txt",
  "Policy: "+canonical+"/security",
  ""
 ].join("\n");
 return new Response(req.method==="HEAD"?null:body,{status:200,headers:{...cors,"content-type":isPolicy?"text/html; charset=utf-8":"text/plain; charset=utf-8","cache-control":"public, max-age=300","x-content-type-options":"nosniff"}});
}

export function crawlerDocument(req, cors = {}) {
  const url = new URL(req.url);
  const security = securityDocument(req, url, cors);
  if (security) return security;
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
