const backendUrlEl = document.getElementById("backendUrl");
const languageEl = document.getElementById("language");
const manualUrlEl = document.getElementById("manualUrl");
const resultBox = document.getElementById("resultBox");

chrome.storage.sync.get({ backendUrl: "http://127.0.0.1:8000", language: "en" }, (items) => {
  backendUrlEl.value = items.backendUrl;
  languageEl.value = items.language;
});

document.getElementById("saveSettings").addEventListener("click", () => {
  chrome.storage.sync.set(
    {
      backendUrl: backendUrlEl.value.trim() || "http://127.0.0.1:8000",
      language: languageEl.value
    },
    () => {
      resultBox.style.display = "block";
      resultBox.textContent = "Settings saved.";
    }
  );
});

document.getElementById("scanNow").addEventListener("click", () => {
  const url = manualUrlEl.value.trim();
  if (!url) return;

  resultBox.style.display = "block";
  resultBox.textContent = "Checking safely...";

  chrome.runtime.sendMessage({ type: "LINKSHIELD_SCAN", url, messageText: null }, (resp) => {
    const res = resp?.result;
    if (!res) {
      resultBox.textContent = "Could not check this link.";
      return;
    }
    const reason = (res.reasons || []).join(" ");
    resultBox.textContent = "";
    const titleEl = document.createElement("strong");
    titleEl.textContent = res.verdict.toUpperCase();
    const reasonEl = document.createElement("div");
    reasonEl.textContent = reason;
    const actionEl = document.createElement("em");
    actionEl.textContent = res.recommended_action || "";
    resultBox.appendChild(titleEl);
    resultBox.appendChild(reasonEl);
    resultBox.appendChild(actionEl);
  });
});
