const localDemoHost = location.hostname === "localhost";
const localDemoRequested =
  localDemoHost && new URLSearchParams(location.search).get("demo") === "1";

window.AMERICAN_SPACES_DEMO_MODE = localDemoRequested;
window.AMERICAN_SPACES_CHAT_API_URL = "https://american-spaces-chat-api.american-corner-mtaani.workers.dev/api/chat";
window.AMERICAN_SPACES_VMS_API_URL = localDemoRequested
  ? `http://${location.hostname}:8787`
  : "https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev";
