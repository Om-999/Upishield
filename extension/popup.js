const urlInput = document.getElementById("url-input");
const apiInput = document.getElementById("api-input");
const scanBtn = document.getElementById("scan-btn");
const tabBtn = document.getElementById("tab-btn");
const statusBox = document.getElementById("status-box");
const resultCard = document.getElementById("result-card");
const scoreValue = document.getElementById("score-value");
const levelPill = document.getElementById("level-pill");
const summaryText = document.getElementById("summary-text");
const findingsList = document.getElementById("findings-list");

function showError(message) {
  statusBox.textContent = message;
  statusBox.classList.remove("hidden");
  resultCard.classList.add("hidden");
}

function clearError() {
  statusBox.textContent = "";
  statusBox.classList.add("hidden");
}

function loadActiveTabUrl() {
  if (!chrome?.tabs?.query) return;
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const activeUrl = tabs?.[0]?.url || "";
    if (activeUrl.startsWith("http://") || activeUrl.startsWith("https://")) {
      urlInput.value = activeUrl;
    }
  });
}

function renderResult(data) {
  clearError();
  scoreValue.textContent = `${data.score} / 100`;
  summaryText.textContent = data.summary || "";

  levelPill.className = "level-pill";
  if (data.level === "Low risk") {
    levelPill.classList.add("level-low");
  } else if (data.level === "Suspicious") {
    levelPill.classList.add("level-suspicious");
  } else {
    levelPill.classList.add("level-high");
  }
  levelPill.textContent = data.level;

  findingsList.replaceChildren();
  const findings = Array.isArray(data.findings) ? data.findings : [];
  if (findings.length === 0) {
    const empty = document.createElement("div");
    empty.className = "finding";
    empty.textContent = "No scam or phishing indicators detected.";
    findingsList.appendChild(empty);
  } else {
    for (const f of findings) {
      const item = document.createElement("div");
      item.className = `finding finding-${f.severity || "low"}`;

      const title = document.createElement("div");
      title.className = "finding-title";
      const pts = f.points > 0 ? `+${f.points} pts` : "0 pts";
      title.textContent = `[${f.rule_id}] ${f.title} (${pts})`;

      const desc = document.createElement("div");
      desc.className = "finding-desc";
      desc.textContent = f.explanation || "";

      item.appendChild(title);
      item.appendChild(desc);
      findingsList.appendChild(item);
    }
  }

  resultCard.classList.remove("hidden");
}

async function scanUrl() {
  const targetUrl = urlInput.value.trim();
  const apiBase = apiInput.value.trim().replace(/\/+$/, "");

  if (!targetUrl) {
    showError("Please enter a URL to scan.");
    return;
  }

  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  clearError();

  try {
    const resp = await fetch(`${apiBase}/analyze/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
    });
    const payload = await resp.json();
    if (!resp.ok) {
      showError(payload.detail || `API returned status ${resp.status}`);
      return;
    }
    renderResult(payload);
  } catch (err) {
    showError(
      "Could not reach the UPIShield API. Start FastAPI with: .venv\\Scripts\\uvicorn.exe api.main:app --reload"
    );
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan Link";
  }
}

tabBtn.addEventListener("click", loadActiveTabUrl);
scanBtn.addEventListener("click", scanUrl);
urlInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") scanUrl();
});

document.addEventListener("DOMContentLoaded", loadActiveTabUrl);
