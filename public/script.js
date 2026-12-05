
const $ = (id) => document.getElementById(id);

let isSending = false;
let stopRequested = false;
let selectedImage = null;
let richMode = true;

async function api(url, body = {}) {
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Request failed.");
  return data;
}

function showMessage(text, error = false) {
  $("composeMessage").textContent = text;
  $("composeMessage").classList.toggle("error", error);
}

function setStatus(text) {
  $("statusPill").textContent = text;
}

function updateRecipientPreview() {
  const value = $("recipient").value.trim();
  $("recipientPreview").textContent = value || "Recipient address will appear here.";
}

function setCount(id, value) {
  $(id).textContent = String(value);
}

function resetStats() {
  setCount("attempted", 0);
  setCount("accepted", 0);
  setCount("failed", 0);
  setCount("remaining", 0);
  $("progressBar").style.width = "0%";
  $("individualStatus").textContent = "Individual recipient results will appear here.";
}

function showLogin() {
  $("loginView").hidden = false;
  $("appView").hidden = true;
}

function showApp() {
  $("loginView").hidden = true;
  $("appView").hidden = false;
}

async function checkLogin() {
  try {
    const response = await fetch("/api/status", { credentials: "same-origin" });
    const data = await response.json();
    data.authenticated ? showApp() : showLogin();
  } catch {
    showLogin();
  }
}

$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("loginMessage").textContent = "Checking password...";

  try {
    await api("/api/auth", { password: $("loginPassword").value });
    $("loginPassword").value = "";
    $("loginMessage").textContent = "";
    showApp();
  } catch (error) {
    $("loginMessage").textContent = error.message;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  try {
    await api("/api/logout");
  } finally {
    showLogin();
  }
});

$("recipient").addEventListener("input", updateRecipientPreview);

$("verifyBtn").addEventListener("click", async () => {
  $("verifyBtn").disabled = true;
  setStatus("Verifying");

  try {
    const result = await api("/api/verify-gmail", {
      email: $("gmail").value.trim(),
      appPassword: $("appPassword").value
    });
    showMessage(result.message);
    setStatus("Verified");
  } catch (error) {
    showMessage(error.message, true);
    setStatus("Error");
  } finally {
    $("verifyBtn").disabled = false;
  }
});

function normalizeRecipient(value) {
  return value.trim();
}

$("sendBtn").addEventListener("click", async () => {
  if (isSending) return;

  const recipient = normalizeRecipient($("recipient").value);
  if (!recipient || /[,;\n]/.test(recipient)) {
    showMessage("Enter exactly one recipient email address.", true);
    return;
  }

  if (!$("consent").checked) {
    showMessage("Please confirm recipient consent first.", true);
    return;
  }

  const messageBody = richMode
    ? $("messageEditor").innerHTML
    : $("messageEditor").innerText;

  isSending = true;
  stopRequested = false;
  $("sendBtn").disabled = true;
  $("stopBtn").disabled = false;
  $("verifyBtn").disabled = true;

  setStatus("Sending");
  setCount("attempted", 1);
  setCount("remaining", 1);
  setCount("accepted", 0);
  setCount("failed", 0);
  $("progressBar").style.width = "0%";
  $("individualStatus").textContent = `Sending to ${recipient}...`;
  showMessage("Sending email...");

  try {
    if (stopRequested) throw new Error("Stopped.");

    const result = await api("/api/send", {
      senderName: $("senderName").value,
      email: $("gmail").value.trim(),
      appPassword: $("appPassword").value,
      recipient,
      subject: $("subject").value,
      body: messageBody,
      isHtml: richMode,
      consent: $("consent").checked
    });

    setCount("accepted", 1);
    setCount("remaining", 0);
    $("progressBar").style.width = "100%";
    $("individualStatus").textContent =
      `${result.message} Recipient: ${recipient}. Message ID: ${result.messageId || "not provided"}`;
    showMessage(result.message);
    setStatus("Accepted");
  } catch (error) {
    setCount("failed", 1);
    setCount("remaining", 0);
    $("individualStatus").textContent = error.message;
    showMessage(error.message, true);
    setStatus("Failed");
  } finally {
    isSending = false;
    $("sendBtn").disabled = false;
    $("stopBtn").disabled = true;
    $("verifyBtn").disabled = false;
  }
});

$("stopBtn").addEventListener("click", () => {
  stopRequested = true;
  $("stopBtn").disabled = true;
  showMessage("Stop requested. The current SMTP operation may finish before stopping.");
  setStatus("Stopping");
});

$("clearBtn").addEventListener("click", () => {
  if (isSending) return;

  ["senderName", "gmail", "appPassword", "subject", "recipient"].forEach((id) => {
    $(id).value = "";
  });

  $("messageEditor").innerHTML = "";
  $("consent").checked = false;
  selectedImage = null;
  updateRecipientPreview();
  resetStats();
  showMessage("Cleared.");
  setStatus("Ready");
});

$("richToggle").addEventListener("click", () => {
  richMode = !richMode;
  $("messageEditor").contentEditable = String(richMode);
  $("richToggle").textContent = richMode ? "Rich text" : "Plain text";
});

function insertImageData(dataUrl) {
  const image = document.createElement("img");
  image.src = dataUrl;
  image.style.width = `${$("imageWidth").value}px`;
  image.style.maxWidth = "100%";
  image.style.height = "auto";
  image.style.display = "block";
  image.style.margin = "8px 0";
  image.dataset.pastedImage = "true";

  $("messageEditor").appendChild(image);
  selectImage(image);
}

function selectImage(image) {
  if (selectedImage) selectedImage.classList.remove("selected-image");
  selectedImage = image;
  selectedImage.classList.add("selected-image");
}

$("messageEditor").addEventListener("click", (event) => {
  if (event.target.tagName === "IMG") {
    selectImage(event.target);
  }
});

$("imageWidth").addEventListener("input", () => {
  const width = $("imageWidth").value;
  $("imageWidthLabel").textContent = `${width} px`;
  if (selectedImage) selectedImage.style.width = `${width}px`;
});

$("imageFile").addEventListener("change", () => {
  const file = $("imageFile").files[0];
  if (!file) return;

  if (!file.type.startsWith("image/")) {
    showMessage("Please choose an image file.", true);
    return;
  }

  if (file.size > 1024 * 1024) {
    showMessage("Image must be 1 MB or smaller.", true);
    return;
  }

  const reader = new FileReader();
  reader.onload = () => insertImageData(reader.result);
  reader.readAsDataURL(file);
  $("imageFile").value = "";
});

$("messageEditor").addEventListener("paste", (event) => {
  const items = event.clipboardData?.items || [];

  for (const item of items) {
    if (item.type.startsWith("image/")) {
      const file = item.getAsFile();
      if (!file) continue;

      if (file.size > 1024 * 1024) {
        event.preventDefault();
        showMessage("Pasted image must be 1 MB or smaller.", true);
        return;
      }

      event.preventDefault();
      const reader = new FileReader();
      reader.onload = () => insertImageData(reader.result);
      reader.readAsDataURL(file);
      return;
    }
  }
});

checkLogin();
updateRecipientPreview();
