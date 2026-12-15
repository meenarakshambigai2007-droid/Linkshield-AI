(() => {
  const PROCESSED_ATTR = "data-linkshield-bound";

  const VERDICT_META = {
    scam: { label: "SCAM", className: "ls-badge-scam" },
    suspicious: { label: "SUSPICIOUS", className: "ls-badge-suspicious" },
    no_known_threat: { label: "NO KNOWN THREAT", className: "ls-badge-safe" },
    could_not_check: { label: "COULD NOT CHECK", className: "ls-badge-unknown" }
  };

  function getMessageContext(anchorEl) {
    const container =
      anchorEl.closest("[data-testid='msg-container']") ||
      anchorEl.closest(".message-in, .message-out") ||
      anchorEl.parentElement;
    if (!container) return "";
    const text = (container.innerText || "").trim();
    return text.slice(0, 1500);
  }

  function renderResultBadge(wrapper, result) {
    const meta = VERDICT_META[result.verdict] || VERDICT_META.could_not_check;
    const badge = wrapper.querySelector(".ls-verdict-badge");
    const detailBox = wrapper.querySelector(".ls-detail-box");

    badge.className = `ls-verdict-badge ${meta.className}`;
    badge.textContent = meta.label;
    badge.hidden = false;

    const reasonsText = (result.reasons || []).slice(0, 2).join(" ");
    detailBox.textContent = `${reasonsText} ${result.recommended_action || ""}`.trim();
    detailBox.hidden = false;
  }

  function attachScannerToLink(anchorEl) {
    if (anchorEl.getAttribute(PROCESSED_ATTR) === "1") return;
    const href = anchorEl.getAttribute("href") || "";
    if (!href.startsWith("http://") && !href.startsWith("https://")) return;

    anchorEl.setAttribute(PROCESSED_ATTR, "1");

    const wrapper = document.createElement("span");
    wrapper.className = "ls-inline-wrap";

    const scanBtn = document.createElement("button");
    scanBtn.type = "button";
    scanBtn.className = "ls-scan-btn";
    scanBtn.textContent = "Scan Link";

    const badge = document.createElement("span");
    badge.className = "ls-verdict-badge";
    badge.hidden = true;

    const detailBox = document.createElement("div");
    detailBox.className = "ls-detail-box";
    detailBox.hidden = true;

    scanBtn.addEventListener("click", (event) => {
      event.preventDefault();
      event.stopPropagation();
      scanBtn.disabled = true;
      scanBtn.textContent = "Checking...";

      chrome.runtime.sendMessage(
        {
          type: "LINKSHIELD_SCAN",
          url: href,
          messageText: getMessageContext(anchorEl)
        },
        (response) => {
          scanBtn.disabled = false;
          scanBtn.textContent = "Scan Again";
          if (response?.result) {
            renderResultBadge(wrapper, response.result);
          }
        }
      );
    });

    wrapper.appendChild(scanBtn);
    wrapper.appendChild(badge);
    wrapper.appendChild(detailBox);
    anchorEl.insertAdjacentElement("afterend", wrapper);
  }

  function scanVisibleLinks() {
    const anchors = document.querySelectorAll("a[href^='http']");
    anchors.forEach(attachScannerToLink);
  }

  const observer = new MutationObserver(() => scanVisibleLinks());
  observer.observe(document.body, { childList: true, subtree: true });
  scanVisibleLinks();
})();
