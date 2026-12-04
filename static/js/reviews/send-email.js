(function () {
    const element = document.getElementById('review-send-email-modal');
    const modal = bootstrap.Modal.getOrCreateInstance(element);
    const form = element.querySelector('form');
    const recordLabel = document.getElementById('review-email-record');
    const status = document.getElementById('review-send-email-status');
    const fields = form.querySelector('fieldset');
    const send = form.querySelector('[type="submit"]');
    const sendLabel = send.querySelector('.send-label');
    const spinner = send.querySelector('.spinner-border');
    const cancel = form.querySelector('.modal-footer [data-bs-dismiss]');
    const dismissButtons = form.querySelectorAll('[data-bs-dismiss]');
    const recipients = Object.fromEntries(['to', 'cc', 'bcc'].map(function (kind) {
        return [kind, new RecipientInputs(document.getElementById('review-email-' + kind), kind)];
    }));
    let selectedId;
    let pending = false;
    let opener;
    let parentModal;

    function showStatus(message, kind) {
        status.textContent = message;
        status.className = message ? 'alert alert-' + kind : 'alert d-none';
    }

    function setSending(value) {
        pending = value;
        fields.disabled = value;
        send.disabled = value;
        spinner.classList.toggle('d-none', !value);
        sendLabel.textContent = t(value ? 'Sending email…' : 'Send email');
        dismissButtons.forEach((button) => { button.disabled = value; });
    }

    function open(item, button) {
        if (selectedId) return;
        selectedId = item.selection_id;
        opener = button;
        parentModal = button.closest('.modal.show');
        const title = [item.document?.cve, item.document?.title, selectedId]
            .find((value) => typeof value === 'string' && value.trim());
        recordLabel.textContent = title.length > 180 ? title.slice(0, 179) + '…' : title;
        Object.values(recipients).forEach((list) => list.render([]));
        setSending(false);
        showStatus('');
        send.classList.remove('d-none');
        cancel.textContent = t('Cancel');
        if (parentModal) {
            parentModal.addEventListener('hidden.bs.modal', () => modal.show(button), {once: true});
            bootstrap.Modal.getOrCreateInstance(parentModal).hide();
        } else {
            modal.show(button);
        }
    }

    form.querySelectorAll('[data-add-recipient]').forEach((button) => {
        button.addEventListener('click', () => recipients[button.dataset.addRecipient].add().focus());
    });
    element.addEventListener('shown.bs.modal', () => recipients.to.list.querySelector('input').focus());
    element.addEventListener('hide.bs.modal', (event) => {
        if (pending) event.preventDefault();
    });
    element.addEventListener('hidden.bs.modal', () => {
        const button = opener;
        const previous = parentModal;
        opener = parentModal = selectedId = null;
        if (previous) {
            previous.addEventListener('shown.bs.modal', () => button?.focus(), {once: true});
            bootstrap.Modal.getOrCreateInstance(previous).show();
        } else {
            button?.focus();
        }
    });

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (!selectedId || send.disabled) return;
        showStatus('');
        setSending(true);
        try {
            const response = await fetch(form.dataset.sendUrl, {
                method: 'POST',
                mode: 'same-origin',
                redirect: 'error',
                headers: {'Content-Type': 'application/json', Accept: 'application/json'},
                body: JSON.stringify({
                    selection_id: selectedId,
                    emails: recipients.to.values(),
                    cc: recipients.cc.values(),
                    bcc: recipients.bcc.values(),
                }),
            });
            const body = await response.json();
            if (!response.ok || body.sent !== true) {
                showStatus(t(body.error || 'Email delivery could not be confirmed.'), 'danger');
                return;
            }
            showStatus(t('Email sent.'), 'success');
            send.classList.add('d-none');
            cancel.textContent = t('Close');
        } catch {
            showStatus(t('Email delivery could not be confirmed.'), 'danger');
        } finally {
            setSending(false);
            if (send.classList.contains('d-none')) {
                fields.disabled = true;
                send.disabled = true;
                cancel.focus();
            }
        }
    });

    window.appendReviewSendEmailAction = function (actions, item) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-outline-primary btn-sm text-nowrap';
        const icon = document.createElement('i');
        icon.className = 'bi bi-envelope me-1';
        icon.setAttribute('aria-hidden', 'true');
        button.append(icon, t('Send email'));
        button.addEventListener('click', () => open(item, button));
        actions.append(button);
    };
})();
