import { createServer } from "node:http";
import { handleVms } from "../src/vms.js";
import {
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
} from "./constants.mjs";
import { openInitializedDemoDatabase } from "./local-demo-runtime.mjs";

const demoDatabase = openInitializedDemoDatabase();
const env = {
  VMS_DEMO_MODE: "true",
  VMS_DEMO_DATABASE_NAME: DEMO_DATABASE_NAME,
  VMS_DEMO_INSTANCE_ID: DEMO_INSTANCE_ID,
  VMS_DEMO_DB: demoDatabase,
  ALLOWED_ORIGINS: "http://localhost:8000",
  WEBAUTHN_RP_ID: "localhost",
  WEBAUTHN_ORIGINS: "http://localhost:8000",
};

const server = createServer(async (incoming, outgoing) => {
  try {
    const chunks = [];
    let length = 0;
    for await (const chunk of incoming) {
      length += chunk.length;
      if (length > 1024 * 1024) {
        outgoing.writeHead(413, { "Content-Type": "application/json" });
        outgoing.end(JSON.stringify({ error: "request_too_large" }));
        return;
      }
      chunks.push(chunk);
    }

    const headers = new Headers(incoming.headers);
    headers.set("CF-Connecting-IP", "127.0.0.1");
    const method = incoming.method || "GET";
    const request = new Request(
      `http://localhost:8787${incoming.url || "/"}`,
      {
        method,
        headers,
        body: method === "GET" || method === "HEAD"
          ? undefined
          : Buffer.concat(chunks),
      },
    );
    const response = await handleVms(request, env);
    outgoing.statusCode = response.status;
    response.headers.forEach((value, name) => outgoing.setHeader(name, value));
    outgoing.end(Buffer.from(await response.arrayBuffer()));
  } catch (error) {
    console.error("Local demo request failed:", error.message);
    if (!outgoing.headersSent) {
      outgoing.writeHead(500, { "Content-Type": "application/json" });
    }
    outgoing.end(JSON.stringify({ error: "demo_request_failed" }));
  }
});

server.listen(8787, "localhost", () => {
  console.log("American Corner Mtaani VMS — DEMO mode (local synthetic database).");
  console.log("Worker API: http://localhost:8787");
});

function stop() {
  server.close(() => {
    demoDatabase.close();
    process.exit(0);
  });
}

process.on("SIGINT", stop);
process.on("SIGTERM", stop);
