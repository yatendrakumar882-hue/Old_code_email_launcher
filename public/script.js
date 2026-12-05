
(() => {
  'use strict';

  const $ = id => document.getElementById(id);

  const loginScreen = $('login-screen');
  const app = $('app');
  const loginForm = $('login-form');
  const loginPassword = $('login-password');
  const loginError = $('login-error');
  const editor = $('message-editor');
  const imageFile = $('image-file');
  const imageWidth = $('image-width');
  const widthLabel = $('width-label');

  let selectedImage = null;
  let plainMode = true;
  let isBusy = false;

  async function api(url, options = {}) {
    const response = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers: {
        ...(options.headers || {})
      }
    });

    let data = {};

    try {
      data = await response.json();
    } catch {
      data = {};
    }

    if (!response.ok) {
      throw new Error(
        data.message || `Server returned ${response.status}`
      );
    }

    return data;
  }

  function showApp() {
    loginScreen.classList.add('hidden');
    app.classList.remove('hidden');
  }

  function showLogin() {
    app.classList.add('hidden');
    loginScreen.classList.remove('hidden');
  }

  async function checkSession() {
    try {
      await api('/api/session');
      showApp();
    } catch {
      showLogin();
    }
  }

  loginForm.addEventListener('submit', async event => {
    event.preventDefault();

    $('login-btn').disabled = true;
    loginError.textContent = '';

    try {
      await api('/api/auth', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          password: loginPassword.value
        })
      });

      loginPassword.value = '';
      showApp();
    } catch (error) {
      loginError.textContent = error.message;
    } finally {
      $('login-btn').disabled = false;
    }
  });

  /*
   * Logout requires a double click.
   */
  $('logout-btn').addEventListener('dblclick', async () => {
    try {
      await api('/api/logout', {
        method: 'POST'
      });
    } catch {
      // Show login even if the session has already expired.
    } finally {
      showLogin();
    }
  });

  /*
   * Plain text / HTML editor mode.
   */
  $('plain-mode').addEventListener('click', () => {
    plainMode = true;

    $('plain-mode').classList.add('active');
    $('html-mode').classList.remove('active');

    editor.style.whiteSpace = 'pre-wrap';
  });

  $('html-mode').addEventListener('click', () => {
    plainMode = false;

    $('html-mode').classList.add('active');
    $('plain-mode').classList.remove('active');

    editor.style.whiteSpace = 'normal';
  });

  /*
   * Select an image inside the editor.
   */
  function selectImage(img) {
    editor.querySelectorAll('img.selected-image')
      .forEach(image => {
        image.classList.remove('selected-image');
      });

    selectedImage = img || null;

    if (selectedImage) {
      selectedImage.classList.add('selected-image');

      const width = Math.round(
        selectedImage.getBoundingClientRect().width ||
        selectedImage.width ||
        420
      );

      imageWidth.value = Math.max(
        80,
        Math.min(700, width)
      );

      widthLabel.textContent = `${imageWidth.value} px`;
    }
  }

  editor.addEventListener('click', event => {
    if (event.target instanceof HTMLImageElement) {
      selectImage(event.target);
    } else if (!event.target.closest('img')) {
      selectImage(null);
    }
  });

  /*
   * Resize selected image using the slider.
   */
  imageWidth.addEventListener('input', () => {
    widthLabel.textContent = `${imageWidth.value} px`;

    if (selectedImage) {
      selectedImage.style.width = `${imageWidth.value}px`;
      selectedImage.style.maxWidth = '100%';
      selectedImage.style.height = 'auto';
    }
  });

  /*
   * Resize image before inserting it into the editor.
   */
  function resizeImage(file, maxWidth = 1400) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const img = new Image();

      img.onload = () => {
        const scale = Math.min(
          1,
          maxWidth / img.width
        );

        const canvas = document.createElement('canvas');

        canvas.width = Math.max(
          1,
          Math.round(img.width * scale)
        );

        canvas.height = Math.max(
          1,
          Math.round(img.height * scale)
        );

        const ctx = canvas.getContext('2d');

        if (!ctx) {
          URL.revokeObjectURL(url);
          reject(new Error('Image processing is not supported.'));
          return;
        }

        ctx.drawImage(
          img,
          0,
          0,
          canvas.width,
          canvas.height
        );

        URL.revokeObjectURL(url);

        resolve(canvas.toDataURL('image/png'));
      };

      img.onerror = () => {
        URL.revokeObjectURL(url);
        reject(new Error('Could not read image.'));
      };

      img.src = url;
    });
  }

  /*
   * Insert a pasted or selected image.
   */
  async function insertImageFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      return;
    }

    try {
      const dataUrl = await resizeImage(file);

      const img = document.createElement('img');

      img.src = dataUrl;
      img.alt = 'Pasted image';
      img.dataset.inlineImage = 'true';
      img.dataset.cid = `img-${crypto.randomUUID()}`;

      img.style.width = `${imageWidth.value}px`;
      img.style.maxWidth = '100%';
      img.style.height = 'auto';

      editor.focus();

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
    } catch (error) {
      alert(error.message);
    }
  }

  /*
   * Paste image or text directly into Message body.
   */
  editor.addEventListener('paste', async event => {
    const items = [
      ...(event.clipboardData?.items || [])
    ];

    const imageItem = items.find(item =>
      item.type.startsWith('image/')
    );

    if (imageItem) {
      event.preventDefault();

      await insertImageFile(
        imageItem.getAsFile()
      );

      return;
    }

    if (plainMode) {
      event.preventDefault();

      const text =
        event.clipboardData?.getData('text/plain') || '';

      document.execCommand(
        'insertText',
        false,
        text
      );
    }
  });

  /*
   * Image picker button.
   */
  $('insert-image').addEventListener('click', () => {
    imageFile.click();
  });

  imageFile.addEventListener('change', async () => {
    await insertImageFile(
      imageFile.files?.[0]
    );

    imageFile.value = '';
  });

  /*
   * Recipient preview.
   */
  $('recipient').addEventListener('input', () => {
    $('recipient-preview').textContent =
      $('recipient').value.trim() ||
      'No recipient entered';
  });

  /*
   * Clear message body.
   */
  $('clear-btn').addEventListener('click', () => {
    editor.innerHTML = '';
    selectImage(null);

    $('compose-status').textContent =
      'Message cleared.';
  });

  /*
   * Collect embedded images before sending.
   */
  function getInlineImages() {
    const images = [];

    editor.querySelectorAll(
      'img[data-inline-image="true"]'
    ).forEach((img, index) => {
      const data = img.src;

      if (!data.startsWith('data:image/')) {
        return;
      }

      const cid =
        img.dataset.cid ||
        `inline-${index + 1}`;

      img.dataset.cid = cid;

      images.push({
        data,
        cid
      });

      img.src = `cid:${cid}`;
      img.removeAttribute('data-inline-image');
    });

    return images;
  }

  /*
   * Restore images in the editor after send attempt.
   */
  function restoreImageData(images) {
    editor.querySelectorAll(
      'img[src^="cid:"]'
    ).forEach(img => {
      const cid = img
        .getAttribute('src')
        .slice(4);

      const item = images.find(
        image => image.cid === cid
      );

      if (item) {
        img.src = item.data;
        img.dataset.inlineImage = 'true';
      }
    });
  }

  /*
   * Verify Gmail SMTP credentials.
   */
  $('verify-btn').addEventListener('click', async () => {
    if (isBusy) {
      return;
    }

    isBusy = true;

    $('compose-status').textContent =
      'Verifying Gmail SMTP…';

    try {
      const result = await api('/api/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          email: $('sender-email').value.trim(),
          appPassword: $('app-password').value
        })
      });

      $('compose-status').textContent =
        result.message;
    } catch (error) {
      $('compose-status').textContent =
        error.message;
    } finally {
      isBusy = false;
    }
  });

  /*
   * Send one email to one recipient.
   */
  $('compose-form').addEventListener('submit', async event => {
    event.preventDefault();

    if (isBusy) {
      return;
    }

    if (!$('consent').checked) {
      alert(
        'Confirm recipient consent before sending.'
      );
      return;
    }

    isBusy = true;
    $('send-btn').disabled = true;

    $('state-pill').textContent = 'Sending';

    $('stat-total').textContent = '1';
    $('stat-accepted').textContent = '0';
    $('stat-failed').textContent = '0';
    $('stat-remaining').textContent = '1';

    $('progress-bar').style.width = '0%';

    $('activity').textContent =
      'Sending to ' +
      $('recipient').value.trim() +
      '…';

    const images = getInlineImages();

    const html = editor.innerHTML;
    const text =
      editor.innerText ||
      editor.textContent ||
      '';

    try {
      const result = await api('/api/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          email: $('sender-email').value.trim(),
          appPassword: $('app-password').value,
          senderName: $('sender-name').value.trim(),
          subject: $('subject').value.trim(),
          recipient: $('recipient').value.trim(),
          html,
          text,
          images
        })
      });

      $('stat-accepted').textContent = '1';
      $('stat-remaining').textContent = '0';

      $('progress-bar').style.width = '100%';
      $('state-pill').textContent = 'Accepted';

      $('activity').textContent =
        `${result.message} Recipient: ${result.recipient}. ` +
        `Message ID: ${result.messageId || 'not returned'}`;

      $('compose-status').textContent =
        'SMTP accepted the message. Inbox placement is not guaranteed.';
    } catch (error) {
      $('stat-failed').textContent = '1';
      $('stat-remaining').textContent = '0';

      $('progress-bar').style.width = '100%';
      $('state-pill').textContent = 'Failed';

      $('activity').textContent =
        error.message;

      $('compose-status').textContent =
        error.message;
    } finally {
      restoreImageData(images);

      isBusy = false;
      $('send-btn').disabled = false;
    }
  });

  /*
   * Check existing login session.
   */
  checkSession();
})();
