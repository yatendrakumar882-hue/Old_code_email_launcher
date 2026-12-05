
'use strict';

const $ = (id) => document.getElementById(id);

const loginView = $('loginView');
const appView = $('appView');
const editor = $('messageEditor');

let selectedImage = null;
let busy = false;
let activeController = null;
let attempted = 0;
let accepted = 0;
let failed = 0;

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {})
    }
  });

  let data;

  try {
    data = await response.json();
  } catch {
    data = {
      success: false,
      message: `Server returned an invalid response (${response.status}).`
    };
  }

  if (!response.ok) {
    throw new Error(data.message || `Request failed (${response.status}).`);
  }

  return data;
}

function showApp() {
  loginView.classList.add('hidden');
  appView.classList.remove('hidden');
}

function showLogin() {
  appView.classList.add('hidden');
  loginView.classList.remove('hidden');
}

function setBusy(value) {
  busy = value;
  $('sendBtn').disabled = value;
  $('verifyBtn').disabled = value;
  $('stopBtn').disabled = !value;
  $('statusPill').textContent = value ? 'Sending' : 'Ready';
}

function updateStats() {
  $('attempted').textContent = attempted;
  $('accepted').textContent = accepted;
  $('failed').textContent = failed;

  $('remaining').textContent = Math.max(
    0,
    attempted - accepted - failed
  );

  $('progressBar').style.width = attempted
    ? `${Math.min(100, ((accepted + failed) / attempted) * 100)}%`
    : '0%';
}

function setMessage(message, isError = false) {
  $('sendMessage').textContent = message;
  $('sendMessage').style.color = isError ? '#c43e55' : '';
  $('detailStatus').textContent = message;
}

function updateRecipientPreview() {
  $('recipientPreview').textContent =
    $('recipient').value.trim() ||
    'Recipient address will appear here.';
}

function insertImageFile(file) {
  if (!file || !/^image\/(png|jpeg|gif|webp)$/.test(file.type)) {
    return;
  }

  if (file.size > 2 * 1024 * 1024) {
    setMessage('Image must be 2 MB or smaller.', true);
    return;
  }

  const reader = new FileReader();

  reader.onload = () => insertImageData(String(reader.result));
  reader.readAsDataURL(file);
}

function insertImageData(dataUrl) {
  editor.focus();

  const img = document.createElement('img');
  img.src = dataUrl;
  img.alt = 'Pasted image';
  img.style.width = `${$('imageWidth').value}px`;
  img.dataset.width = $('imageWidth').value;

  img.addEventListener('click', () => selectImage(img));

  const selection = window.getSelection();

  if (
    selection &&
    selection.rangeCount &&
    editor.contains(selection.anchorNode)
  ) {
    const range = selection.getRangeAt(0);
    range.deleteContents();
    range.insertNode(img);
    range.setStartAfter(img);
    range.collapse(true);
    selection.removeAllRanges();
    selection.addRange(range);
  } else {
    editor.appendChild(img);
  }

  selectImage(img);
}

function selectImage(img) {
  editor.querySelectorAll('img').forEach((item) => {
    item.classList.remove('selected');
  });

  selectedImage = img;
  img.classList.add('selected');

  const width = Math.round(
    img.getBoundingClientRect().width ||
    Number(img.dataset.width) ||
    250
  );

  $('imageWidth').value = Math.max(50, Math.min(700, width));
  $('widthValue').textContent = `${$('imageWidth').value} px`;
}

editor.addEventListener('paste', (event) => {
  const items = [...(event.clipboardData?.items || [])];
  const imageItem = items.find((item) => item.type.startsWith('image/'));

  if (imageItem) {
    event.preventDefault();
    insertImageFile(imageItem.getAsFile());
  }
});

editor.addEventListener('click', (event) => {
  if (event.target?.tagName === 'IMG') {
    selectImage(event.target);
  } else if (!event.target.closest('img')) {
    selectedImage?.classList.remove('selected');
    selectedImage = null;
  }
});

$('imagePicker').addEventListener('change', (event) => {
  insertImageFile(event.target.files?.[0]);
  event.target.value = '';
});

$('imageWidth').addEventListener('input', () => {
  const width = Number($('imageWidth').value);

  $('widthValue').textContent = `${width} px`;

  if (selectedImage) {
    selectedImage.style.width = `${width}px`;
    selectedImage.dataset.width = String(width);
  }
});

$('recipient').addEventListener('input', updateRecipientPreview);

$('loginForm').addEventListener('submit', async (event) => {
  event.preventDefault();

  $('loginMessage').textContent = 'Checking password…';

  try {
    await api('/api/auth', {
      method: 'POST',
      body: JSON.stringify({
        password: $('loginPassword').value
      })
    });

    $('loginPassword').value = '';
    showApp();
  } catch (error) {
    $('loginMessage').textContent = error.message;
  }
});

$('logoutBtn').addEventListener('click', async () => {
  try {
    await api('/api/logout', {
      method: 'POST',
      body: '{}'
    });
  } catch {}

  showLogin();
});

$('verifyBtn').addEventListener('click', async () => {
  if (busy) return;

  const email = $('gmail').value.trim();
  const appPassword = $('appPassword').value.trim();

  setMessage('Verifying Gmail SMTP…');
  $('verifyBtn').disabled = true;

  try {
    const result = await api('/api/verify', {
      method: 'POST',
      body: JSON.stringify({ email, appPassword })
    });

    setMessage(result.message);
  } catch (error) {
    setMessage(error.message, true);
  } finally {
    $('verifyBtn').disabled = false;
  }
});

$('sendBtn').addEventListener('click', async () => {
  if (busy) return;

  const payload = {
    senderName: $('senderName').value.trim(),
    email: $('gmail').value.trim(),
    appPassword: $('appPassword').value.trim(),
    recipient: $('recipient').value.trim(),
    subject: $('subject').value.trim(),
    bodyHtml: editor.innerHTML.trim(),
    consent: $('consent').checked
  };

  if (!payload.consent) {
    setMessage('Please confirm recipient consent before sending.', true);
    return;
  }

  if (
    !payload.bodyHtml ||
    (editor.textContent.trim() === '' && !editor.querySelector('img'))
  ) {
    setMessage('Enter a message first.', true);
    return;
  }

  attempted = 1;
  accepted = 0;
  failed = 0;

  updateStats();
  setBusy(true);

  activeController = new AbortController();

  setMessage('Sending one email…');

  try {
    const result = await api('/api/send', {
      method: 'POST',
      body: JSON.stringify(payload),
      signal: activeController.signal
    });

    if (result.success) {
      accepted = 1;
      setMessage(
        `${result.message} Message ID: ${result.messageId || 'not provided'}`
      );
    } else {
      failed = 1;
      setMessage(result.message || 'Send failed.', true);
    }
  } catch (error) {
    failed = 1;

    setMessage(
      error.name === 'AbortError'
        ? 'Stopped. If SMTP had already accepted the message, it cannot be recalled.'
        : error.message,
      true
    );
  } finally {
    updateStats();
    setBusy(false);
    activeController = null;
  }
});

$('stopBtn').addEventListener('click', () => {
  if (!busy) return;

  activeController?.abort();

  setMessage(
    'Stop requested. A message already handed to Gmail may still be delivered.'
  );
});

$('clearBtn').addEventListener('click', () => {
  $('senderName').value = '';
  $('gmail').value = '';
  $('appPassword').value = '';
  $('recipient').value = '';
  $('subject').value = '';
  $('consent').checked = false;

  editor.innerHTML = '';
  selectedImage = null;

  updateRecipientPreview();

  attempted = 0;
  accepted = 0;
  failed = 0;

  updateStats();
  setMessage('Cleared.');
});

(async function init() {
  updateRecipientPreview();

  try {
    await api('/api/session');
    showApp();
  } catch {
    showLogin();
  }
})();
