(function () {
    class RecipientInputs {
        constructor(list, kind) {
            this.list = list;
            this.kind = kind;
        }

        render(emails, readOnly) {
            this.list.replaceChildren();
            const values = Array.isArray(emails) && emails.length ? emails : [''];
            values.forEach((email) => this.add(email, readOnly));
        }

        add(email = '', readOnly = false) {
            const row = document.createElement('div');
            row.className = 'input-group';
            const input = document.createElement('input');
            input.type = 'email';
            input.className = 'form-control recipient-input recipient-input-' + this.kind;
            input.placeholder = t('recipient@example.com');
            input.value = email || '';
            input.required = this.kind === 'to';
            input.readOnly = readOnly;
            input.autocomplete = 'email';
            input.setAttribute('aria-label', this.kind === 'to' ? t('Email recipient') : this.kind.toUpperCase() + ' ' + t('Email recipient'));
            row.append(input);
            if (!readOnly) {
                const remove = document.createElement('button');
                remove.type = 'button';
                remove.className = 'btn btn-outline-danger remove-recipient';
                remove.innerHTML = '<i class="bi bi-dash-lg" aria-hidden="true"></i>';
                remove.setAttribute('aria-label', t('Remove recipient'));
                remove.onclick = () => {
                    const next = row.nextElementSibling || row.previousElementSibling;
                    row.remove();
                    this.updateRemoveButtons();
                    if (next) next.querySelector('input').focus();
                    else this.list.parentElement.querySelector('button')?.focus();
                };
                row.append(remove);
            }
            this.list.append(row);
            this.updateRemoveButtons();
            return input;
        }

        updateRemoveButtons() {
            const disabled = this.kind === 'to' && this.list.children.length <= 1;
            this.list.querySelectorAll('.remove-recipient').forEach((button) => {
                button.disabled = disabled;
            });
        }

        values() {
            return Array.from(this.list.querySelectorAll('.recipient-input'), (input) => input.value.trim())
                .filter((value) => this.kind === 'to' || value.length > 0);
        }
    }

    window.RecipientInputs = RecipientInputs;
})();
