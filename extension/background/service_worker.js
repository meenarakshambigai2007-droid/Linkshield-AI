const DEFAULT_BACKEND_URL = "http://127.0.0.1:8000";

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== "LINKSHIELD_SCAN") {
    return false;
  }

  (async () => {
    try {
      const stored = await chrome.storage.sync.get({
        backendUrl: DEFAULT_BACKEND_URL,
        language: "en"
      });
      const baseUrl = String(stored.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, "");

      const resp = await fetch(`${baseUrl}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: message.url,
          message_text: message.messageText || null,
          language: stored.language || "en"
        })
      });

      if (!resp.ok) {
        sendResponse({
          ok: false,
          result: {
            verdict: "could_not_check",
            risk_score: 0,
            reasons: ["LinkShield server returned an error."],
            recommended_action: "Do not open this link until you verify it."
          }
        });
        return;
      }

      const data = await resp.json();
      sendResponse({ ok: true, result: data });
    } catch (_err) {
      sendResponse({
        ok: false,
        result: {
          verdict: "could_not_check",
          risk_score: 0,
          reasons: ["Could not connect to LinkShield backend."],
          recommended_action: "Make sure the LinkShield backend is running before opening unknown links."
        }
      });
    }
  })();

  return true;
});
