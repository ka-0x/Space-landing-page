(() => {
  const panel = document.getElementById("chat");
  const launcher = document.getElementById("fab");
  const input = document.getElementById("q");
  const form = document.getElementById("chat-form");
  const messagesElement = document.getElementById("msgs");
  const welcome = document.getElementById("chat-welcome");
  const status = document.getElementById("chat-status");
  const sendButton = document.getElementById("chat-send");
  const suggestions = document.getElementById("chips");
  const conversation = [];
  let busy = false;
  let closeTimer;
  let generation = 0;
  let activeRequest = null;
  let launcherFrame = 0;

  function syncLauncher() {
    launcherFrame = 0;
    if (chatOpen) {
      document.body.classList.remove("fab-obstructed");
      return;
    }

    const slide = document.querySelector(".slide.on");
    if (!slide) return;
    const slideRect = slide.getBoundingClientRect();
    const buttonRect = launcher.getBoundingClientRect();
    const obstructed = [...slide.querySelectorAll("h1,h2,h3,p,a,button,input,textarea,select,[role='button']")]
      .some((element) => {
        if (element.closest(".hc:not(.on)")) return false;
        const rect = element.getBoundingClientRect();
        const left = Math.max(rect.left, slideRect.left);
        const right = Math.min(rect.right, slideRect.right);
        const top = Math.max(rect.top, slideRect.top);
        const bottom = Math.min(rect.bottom, slideRect.bottom);
        return right > left && bottom > top &&
          right > buttonRect.left && left < buttonRect.right &&
          bottom > buttonRect.top && top < buttonRect.bottom;
      });
    document.body.classList.toggle("fab-obstructed", obstructed);
  }

  function scheduleLauncherSync() {
    if (!launcherFrame) launcherFrame = requestAnimationFrame(syncLauncher);
  }

  function setOpen(open, returnFocus = false) {
    clearTimeout(closeTimer);
    chatOpen = open;
    launcher.setAttribute("aria-expanded", String(open));
    panel.setAttribute("aria-hidden", String(!open));
    if (open) {
      panel.hidden = false;
      panel.inert = false;
      launcher.hidden = true;
      launcher.classList.add("seen");
      requestAnimationFrame(() => {
        panel.classList.add("open");
        setTimeout(() => {
          if (chatOpen) input.focus();
        }, 220);
      });
    } else {
      panel.classList.remove("open");
      panel.inert = true;
      launcher.hidden = false;
      scheduleLauncherSync();
      closeTimer = setTimeout(() => {
        if (!chatOpen) panel.hidden = true;
      }, 220);
      if (returnFocus) launcher.focus();
    }
    sched();
  }

  window.chat = (open) => setOpen(Boolean(open));

  function addLinkGroup(item, label, values) {
    if (!values.length) return;
    const group = document.createElement("div");
    group.className = "chat-link-group";
    const heading = document.createElement("span");
    heading.textContent = label;
    const links = document.createElement("div");
    links.className = "chat-sources";
    values.forEach((source) => {
      const link = document.createElement("a");
      link.href = source.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = source.title;
      links.append(link);
    });
    group.append(heading, links);
    item.append(group);
  }

  function addMessage(role, text, sources = [], resources = []) {
    const item = document.createElement("article");
    item.className = `chat-message ${role}`;

    const label = document.createElement("span");
    label.className = "chat-message-label";
    label.textContent = role === "user" ? "You" : "American Spaces assistant";

    const bubble = document.createElement("div");
    bubble.className = "chat-bubble";
    bubble.textContent = text;
    item.append(label, bubble);

    const safeSources = sources.filter((source) => {
      if (!source || typeof source.title !== "string" || typeof source.url !== "string") return false;
      try {
        return new URL(source.url).protocol === "https:";
      } catch {
        return false;
      }
    }).slice(0, 5);

    if (role === "assistant") {
      addLinkGroup(item, "Sources", safeSources);
      addLinkGroup(item, "Related official resources", safeResources(resources));
    }

    messagesElement.append(item);
    messagesElement.scrollTop = messagesElement.scrollHeight;
  }

  function safeResources(resources) {
    return resources.filter((resource) => {
      if (!resource || typeof resource.title !== "string" || typeof resource.url !== "string") return false;
      try {
        return new URL(resource.url).protocol === "https:";
      } catch {
        return false;
      }
    }).slice(0, 5);
  }

  function setStatus(message = "", loading = false) {
    status.textContent = message;
    status.hidden = !message;
    status.classList.toggle("loading", loading);
  }

  function getEndpoint() {
    const endpoint = window.AMERICAN_SPACES_CHAT_API_URL;
    if (typeof endpoint !== "string" || !endpoint.trim()) return null;
    try {
      const url = new URL(endpoint);
      return url.protocol === "https:" ? url.href : null;
    } catch {
      return null;
    }
  }

  async function submitMessage(text) {
    const content = text.trim();
    if (!content || busy) return;
    welcome.hidden = true;
    suggestions.hidden = true;
    messagesElement.classList.remove("empty");
    conversation.push({ role: "user", content });
    addMessage("user", content);
    input.value = "";
    input.style.height = "auto";

    const endpoint = getEndpoint();
    if (!endpoint) {
      addMessage("assistant", "The AI service has not been connected yet. Please contact American Corner Mtaani using the Contact section.");
      return;
    }

    busy = true;
    sendButton.disabled = true;
    setStatus("The assistant is thinking…", true);
    const requestId = ++generation;
    const controller = new AbortController();
    activeRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 30000);

    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ messages: conversation.slice(-12) }),
        signal: controller.signal,
      });
      const result = await response.json().catch(() => null);
      if (!response.ok || !result || typeof result.message !== "string") {
        throw new Error("Chat service returned an invalid response.");
      }
      conversation.push({ role: "assistant", content: result.message });
      addMessage(
        "assistant",
        result.message,
        Array.isArray(result.sources) ? result.sources : [],
        Array.isArray(result.resources) ? result.resources : [],
      );
    } catch {
      if (requestId === generation) {
        addMessage("assistant", "I couldn’t reach the assistant just now. Please try again, or contact the American Space directly.");
      }
    } finally {
      clearTimeout(timeout);
      if (requestId === generation) {
        activeRequest = null;
        busy = false;
        sendButton.disabled = false;
        setStatus();
        input.focus();
      }
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submitMessage(input.value);
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  input.addEventListener("input", () => {
    input.style.height = "auto";
    input.style.height = `${Math.min(input.scrollHeight, 116)}px`;
  });

  suggestions.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-prompt]");
    if (button) submitMessage(button.dataset.prompt);
  });

  document.getElementById("chat-minimize").addEventListener("click", () => setOpen(false, true));
  document.getElementById("chat-close").addEventListener("click", () => setOpen(false, true));
  document.getElementById("chat-reset").addEventListener("click", () => {
    generation += 1;
    activeRequest?.abort();
    activeRequest = null;
    busy = false;
    sendButton.disabled = false;
    conversation.length = 0;
    messagesElement.querySelectorAll(".chat-message").forEach((message) => message.remove());
    welcome.hidden = false;
    suggestions.hidden = false;
    messagesElement.classList.add("empty");
    setStatus();
    input.focus();
  });

  launcher.addEventListener("click", () => setOpen(true));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && chatOpen) setOpen(false, true);
  });

  document.querySelectorAll(".slide").forEach((slide) => {
    slide.addEventListener("scroll", scheduleLauncherSync, { passive: true });
    new MutationObserver(scheduleLauncherSync).observe(slide, { attributes: true, attributeFilter: ["class"] });
  });
  window.addEventListener("resize", scheduleLauncherSync, { passive: true });
  scheduleLauncherSync();
})();
