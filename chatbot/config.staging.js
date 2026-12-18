const stagingWorkerOrigin =
  "https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev";
const sameOriginStaging =
  location.origin === stagingWorkerOrigin;

window.AMERICAN_SPACES_CHAT_API_URL =
  `${sameOriginStaging ? location.origin : stagingWorkerOrigin}/api/chat`;
window.AMERICAN_SPACES_VMS_API_URL =
  sameOriginStaging ? location.origin : stagingWorkerOrigin;
