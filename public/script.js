
document.addEventListener('DOMContentLoaded', () => {
    'use strict';

    const $ = (id) => document.getElementById(id);

    // Login elements
    const passwordGate = $('password-gate');
    const mainApp = $('main-app');
    const gateForm = $('gate-form');
    const gatePassword = $('gate-password');
    const gateError = $('gate-error');
    const gateSubmitBtn = $('gate-submit-btn');
    const toggleGatePassword = $('toggle-gate-password');
    const logoutBtn = $('logout-btn');

    // Mail form elements
    const dashboardEmail = $('dashboard-email');
    const dashboardPassword = $('dashboard-password');
    const togglePasswordBtn = $('toggle-password');

    const senderName = $('sender-name');
    const subject = $('subject');
    const messageBody = $('message-body');

    const recipientsInput = $('recipients-input');
    const detectedCount = $('detected-count');
    const emailValidationError = $('email-validation-error');

    // Progress elements
    const statTotal = $('stat-total');
    const statSent = $('stat-sent');
    const statFailed = $('stat-failed');
    const statRemaining = $('stat-remaining');
    const progressBar = $('progress-bar');
    const statusIcon = $('status-icon');
    const statusText = $('status-text');

    const sendBtn = $('send-btn');
    const stopBtn = $('stop-btn');

    let extractedEmails = [];
    let isSending = false;
    let stopRequested = false;
    let activeReader = null;

    // --------------------------------------------------
    // Helpers
    // --------------------------------------------------

    function setStatus(message, iconClass = 'fa-solid fa-circle-info') {
        if (statusText) statusText.textContent = message;
        if (statusIcon) statusIcon.className = iconClass;
    }

    function showApp() {
        passwordGate?.classList.add('hidden');
        mainApp?.classList.remove('hidden');
    }

    function showLogin() {
        passwordGate?.classList.remove('hidden');
        mainApp?.classList.add('hidden');
    }

    async function readJsonResponse(response) {
        const text = await response.text();

        try {
            return text ? JSON.parse(text) : {};
        } catch {
            throw new Error(
                `Server returned an invalid response (${response.status}).`
            );
        }
    }

    function setButtonLoading(button, loading, loadingText, normalHtml) {
        if (!button) return;

        button.disabled = loading;
        button.innerHTML = loading ? loadingText : normalHtml;
    }

    function getUniqueEmails(text) {
        const regex =
            /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;

        const matches = String(text || '').match(regex) || [];

        return [...new Set(
            matches.map(email => email.trim().toLowerCase())
        )];
    }

    function updateRecipientCount() {
        extractedEmails = getUniqueEmails(
            recipientsInput?.value || ''
        );

        if (detectedCount) {
            detectedCount.textContent =
                `${extractedEmails.length} found`;
        }

        if (extractedEmails.length > 0) {
            emailValidationError?.classList.add('hidden');
        }
    }

    function updateProgress(sent, failed, total) {
        const completed = sent + failed;
        const remaining = Math.max(0, total - completed);

        if (statSent) statSent.textContent = String(sent);
        if (statFailed) statFailed.textContent = String(failed);
        if (statRemaining) statRemaining.textContent = String(remaining);
        if (statTotal) statTotal.textContent = String(total);

        const percent = total > 0
            ? Math.min(100, Math.round((completed / total) * 100))
            : 0;

        if (progressBar) {
            progressBar.style.width = `${percent}%`;
        }
    }

    function startSendingUI(total) {
        isSending = true;
        stopRequested = false;

        updateProgress(0, 0, total);

        setStatus(
            'Connecting to Gmail...',
            'fa-solid fa-circle-notch fa-spin text-primary'
        );

        sendBtn?.classList.add('hidden');
        stopBtn?.classList.remove('hidden');

        if (stopBtn) stopBtn.disabled = false;
    }

    function finishSendingUI() {
        isSending = false;
        activeReader = null;

        sendBtn?.classList.remove('hidden');
        stopBtn?.classList.add('hidden');

        if (sendBtn) {
            sendBtn.disabled = false;
            sendBtn.innerHTML =
                '<i class="fa-solid fa-paper-plane"></i> Send';
        }

        if (stopBtn) stopBtn.disabled = false;
    }

    async function logout() {
        try {
            await fetch('/api/logout', {
                method: 'POST',
                credentials: 'same-origin'
            });
        } catch (error) {
            console.error('Logout request failed:', error);
        }

        sessionStorage.removeItem('authenticated');
        window.location.replace(window.location.pathname);
    }

    // --------------------------------------------------
    // Login
    // --------------------------------------------------

    // Server cookie is the real authentication.
    // sessionStorage is only used for UI state.
    showLogin();

    if (toggleGatePassword && gatePassword) {
        toggleGatePassword.addEventListener('click', (event) => {
            event.preventDefault();

            const show =
                gatePassword.getAttribute('type') === 'password';

            gatePassword.setAttribute(
                'type',
                show ? 'text' : 'password'
            );

            toggleGatePassword.innerHTML = show
                ? '<i class="fa-regular fa-eye-slash"></i>'
                : '<i class="fa-regular fa-eye"></i>';
        });
    }

    if (gateForm) {
        gateForm.addEventListener('submit', async (event) => {
            event.preventDefault();

            const password = gatePassword?.value || '';

            if (!password) {
                gateError?.classList.remove('hidden');
                return;
            }

            setButtonLoading(
                gateSubmitBtn,
                true,
                '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...',
                '<i class="fa-solid fa-arrow-right-to-bracket"></i> Enter'
            );

            gateError?.classList.add('hidden');

            try {
                const response = await fetch('/api/auth', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ password })
                });

                const result = await readJsonResponse(response);

                if (!response.ok || !result.success) {
                    gateError?.classList.remove('hidden');

                    if (gatePassword) {
                        gatePassword.value = '';
                        gatePassword.focus();
                    }

                    return;
                }

                sessionStorage.setItem('authenticated', 'true');
                showApp();

            } catch (error) {
                console.error('Login error:', error);
                alert(error.message || 'Connection error. Please try again.');
            } finally {
                setButtonLoading(
                    gateSubmitBtn,
                    false,
                    '',
                    '<i class="fa-solid fa-arrow-right-to-bracket"></i> Enter'
                );
            }
        });
    }

    // Double-click logout
    if (logoutBtn) {
        logoutBtn.addEventListener('dblclick', async (event) => {
            event.preventDefault();

            if (logoutBtn.disabled) return;

            logoutBtn.disabled = true;
            logoutBtn.innerHTML =
                '<i class="fa-solid fa-spinner fa-spin"></i> Logging out...';

            await logout();
        });
    }

    // --------------------------------------------------
    // Gmail App Password visibility
    // --------------------------------------------------

    if (togglePasswordBtn && dashboardPassword) {
        togglePasswordBtn.addEventListener('click', (event) => {
            event.preventDefault();

            const show =
                dashboardPassword.getAttribute('type') === 'password';

            dashboardPassword.setAttribute(
                'type',
                show ? 'text' : 'password'
            );

            togglePasswordBtn.innerHTML = show
                ? '<i class="fa-regular fa-eye-slash"></i>'
                : '<i class="fa-regular fa-eye"></i>';
        });
    }

    // --------------------------------------------------
    // Recipient parsing
    // --------------------------------------------------

    if (recipientsInput) {
        recipientsInput.addEventListener(
            'input',
            updateRecipientCount
        );

        updateRecipientCount();
    }

    // --------------------------------------------------
    // Send one email
    // --------------------------------------------------

    if (sendBtn) {
        sendBtn.addEventListener('click', async (event) => {
            event.preventDefault();

            if (isSending) return;

            const emailVal =
                dashboardEmail?.value.trim().toLowerCase() || '';

            const appPasswordVal =
                dashboardPassword?.value.trim() || '';

            const senderNameVal =
                senderName?.value.trim() || '';

            const subjectVal =
                subject?.value.trim() || '';

            const messageBodyVal =
                messageBody?.value.trim() || '';

            updateRecipientCount();

            if (
                !emailVal ||
                !appPasswordVal ||
                !senderNameVal ||
                !subjectVal ||
                !messageBodyVal
            ) {
                alert('Please fill in all required fields.');
                return;
            }

            if (extractedEmails.length === 0) {
                emailValidationError?.classList.remove('hidden');
                alert('Please enter a valid recipient email.');
                return;
            }

            // Current Vercel server accepts one recipient per request.
            if (extractedEmails.length !== 1) {
                alert(
                    'Please enter exactly one recipient email per send request.'
                );
                return;
            }

            const recipient = extractedEmails[0];

            setButtonLoading(
                sendBtn,
                true,
                '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...',
                '<i class="fa-solid fa-paper-plane"></i> Send'
            );

            try {
                // First verify SMTP credentials
                const verifyResponse = await fetch('/api/verify', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        email: emailVal,
                        appPassword: appPasswordVal
                    })
                });

                const verifyResult =
                    await readJsonResponse(verifyResponse);

                if (
                    verifyResponse.status === 401
                ) {
                    sessionStorage.removeItem('authenticated');
                    showLogin();

                    alert('Your login session expired. Please login again.');
                    return;
                }

                if (!verifyResponse.ok || !verifyResult.success) {
                    alert(
                        verifyResult.message ||
                        verifyResult.error ||
                        'SMTP verification failed.'
                    );
                    return;
                }

                startSendingUI(1);

                let sentCount = 0;
                let failedCount = 0;
                let serverReportedError = '';

                setStatus(
                    `Sending to ${recipient}...`,
                    'fa-solid fa-circle-notch fa-spin text-primary'
                );

                const response = await fetch('/api/send-stream', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        email: emailVal,
                        appPassword: appPasswordVal,
                        senderName: senderNameVal,
                        subject: subjectVal,
                        messageBody: messageBodyVal,
                        recipients: [recipient]
                    })
                });

                if (response.status === 401) {
                    sessionStorage.removeItem('authenticated');
                    showLogin();

                    throw new Error(
                        'Your login session expired. Please login again.'
                    );
                }

                if (!response.ok) {
                    const errorResult =
                        await readJsonResponse(response);

                    throw new Error(
                        errorResult.error ||
                        errorResult.message ||
                        `Send request failed (${response.status}).`
                    );
                }

                if (!response.body) {
                    throw new Error('Streaming response unavailable.');
                }

                const reader = response.body.getReader();
                activeReader = reader;

                const decoder = new TextDecoder();
                let buffer = '';
                let doneReceived = false;

                while (!doneReceived) {
                    if (stopRequested) {
                        try {
                            await reader.cancel();
                        } catch {}
                        break;
                    }

                    const { done, value } = await reader.read();

                    if (done) break;

                    buffer += decoder.decode(value, { stream: true });

                    const chunks = buffer.split('\n\n');
                    buffer = chunks.pop() || '';

                    for (const chunk of chunks) {
                        const lines = chunk.split('\n');

                        for (const line of lines) {
                            const trimmed = line.trim();

                            if (!trimmed.startsWith('data:')) {
                                continue;
                            }

                            const dataStr =
                                trimmed.slice(5).trim();

                            if (dataStr === '[DONE]') {
                                doneReceived = true;
                                break;
                            }

                            try {
                                const data = JSON.parse(dataStr);

                                if (data.success) {
                                    sentCount++;
                                    updateProgress(
                                        sentCount,
                                        failedCount,
                                        1
                                    );

                                    setStatus(
                                        `SMTP accepted: ${data.recipient}`,
                                        'fa-solid fa-circle-check text-success'
                                    );
                                } else {
                                    failedCount++;
                                    serverReportedError =
                                        data.error || 'SMTP send failed.';

                                    updateProgress(
                                        sentCount,
                                        failedCount,
                                        1
                                    );

                                    setStatus(
                                        `Failed: ${data.recipient}`,
                                        'fa-solid fa-circle-exclamation text-danger'
                                    );
                                }
                            } catch {
                                // Ignore invalid or empty SSE lines.
                            }
                        }

                        if (doneReceived) break;
                    }
                }

                if (stopRequested) {
                    setStatus(
                        'Stopped by user. Check Gmail Sent folder to confirm status.',
                        'fa-solid fa-circle-stop text-warning'
                    );
                } else if (sentCount === 1) {
                    setStatus(
                        'SMTP accepted the message. Inbox placement is not guaranteed.',
                        'fa-solid fa-circle-check text-success'
                    );

                    alert(
                        'SMTP accepted the message. This does not guarantee Primary Inbox placement.'
                    );
                } else {
                    setStatus(
                        serverReportedError || 'Message was not accepted.',
                        'fa-solid fa-circle-exclamation text-danger'
                    );

                    alert(
                        serverReportedError ||
                        'Message sending failed.'
                    );
                }

            } catch (error) {
                console.error('Send error:', error);

                setStatus(
                    error.message || 'Sending failed.',
                    'fa-solid fa-circle-exclamation text-danger'
                );

                alert(error.message || 'Connection error occurred.');

            } finally {
                finishSendingUI();
            }
        });
    }

    // --------------------------------------------------
    // Stop request
    // --------------------------------------------------

    if (stopBtn) {
        stopBtn.addEventListener('click', async (event) => {
            event.preventDefault();

            if (!isSending) return;

            stopRequested = true;
            stopBtn.disabled = true;

            setStatus(
                'Stopping browser stream. The message may already have been sent.',
                'fa-solid fa-spinner fa-spin text-warning'
            );

            if (activeReader) {
                try {
                    await activeReader.cancel();
                } catch {}
            }

            // Serverless SMTP send may already be in progress.
            // Do not claim it was cancelled on the server.
        });
    }
});
