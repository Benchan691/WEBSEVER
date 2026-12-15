(function () {
    const {
        subscriptionsUrl,
        previewUrl,
        newsletterEmailPreviewUrl,
        manageSubscriptionsUrl,
        deleteAccountUrl,
        reviewsUrl,
        vendorProductImportUrl,
        vendorProductTemplateUrl,
        isAdmin,
        accountHubEnabled,
        organizationDashboard,
        selfManagement,
        currentUsername,
        currentEmail,
        currentAccountHubEmail,
        accountHubUser,
        currentOrganization,
    } = JSON.parse(document.getElementById('page-config').textContent);
    const modalElement = document.getElementById('subscription-modal');
    const modal = new bootstrap.Modal(modalElement);
    const newsletterCollections = new CollectionPicker('newsletter', {emptySelectionMeansAll: false});
    const reportCollections = new CollectionPicker('report', {emptySelectionMeansAll: true});
    const rows = document.getElementById('rows');
    const message = document.getElementById('message');
    const organizationFilter = document.getElementById('subscription-organization-filter');
    const subscriptionSearch = document.getElementById('subscription-search');
    const clearSubscriptionFilters = document.getElementById('clear-subscription-filters');
    const emptySubscriptions = document.getElementById('empty');
    const noMatchingSubscriptions = document.getElementById('no-matching-subscriptions');
    let collections = [], subscriptions = [], editingId = null, recipientLocked = false, editorLocalSubscription = false;
    let listRequestId = 0;
    let editorDirty = false, saving = false;
    let initialNewsletterFilters = '';
    let initialCombineRelatedCves = false;
    let initialNewsletterEmailSettings = '';
    let initialSubscriptionPayload = '';
    let newsletterVendorProductFilter = emptyVendorProductFilter();
    let reportVendorProductFilter = emptyVendorProductFilter();
    let reportLegacyKeywords = [];
    let reportOriginalLegacyKeywords = [];
    let reportHasLegacyKeywords = false;
    let vendorProductImportBusy = false;
    let vendorProductImportRequestId = 0;
    let previewTimer = null;
    let previewAbortController = null;
    let previewRequestId = 0;
    let newsletterEmailPreviewRequestId = 0;
    const newsletterEmailFields = ['subject', 'extra', 'footer'].map(function (name) {
        return {
            name,
            input: document.getElementById('newsletter-email-' + name),
            inherit: document.getElementById('newsletter-email-' + name + '-inherit'),
        };
    });
    const newsletterEmailPreview = {
        source: document.getElementById('newsletter-email-preview-source'),
        button: document.getElementById('newsletter-email-preview-btn'),
        status: document.getElementById('newsletter-email-preview-status'),
        panel: document.getElementById('newsletter-email-preview'),
        subject: document.getElementById('newsletter-email-preview-subject'),
        frame: document.getElementById('newsletter-email-preview-frame'),
    };

    const severityLevels = ['Critical', 'High', 'Medium', 'Low'];
    function emptyVendorProductFilter() {
        return {
            enabled: false,
            schema_version: 1,
            include_possible_matches: false,
            rows: []
        };
    }
    function getVendorProductFilter(prefix) {
        return prefix === 'newsletter' ? newsletterVendorProductFilter : reportVendorProductFilter;
    }
    function setVendorProductFilter(prefix, value) {
        if (prefix === 'newsletter') {
            newsletterVendorProductFilter = value;
        } else {
            reportVendorProductFilter = value;
        }
    }
    function vendorProductImportMarkup(prefix, options) {
        options = options || {};
        const warning = options.matchWarning
            || t('CVE vendor and product data may be incomplete. Matching can produce false positives or false negatives.');
        const legacyWarning = options.includeLegacyWarning
            ? '<div id="' + prefix + '-legacy-keywords-warning" class="alert alert-warning small py-2 mt-2 mb-0 d-none" role="alert"></div>'
            : '';
        return '<div class="col-12"><div id="' + prefix + '-vendor-product-import" class="subscription-vendor-product-import border rounded p-3">' +
        '<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2"><label class="form-label small fw-semibold mb-0" for="' + prefix + '-vendor-product-file">' + t('Product inventory (CSV)') + '</label><div class="d-flex flex-wrap gap-2"><a id="' + prefix + '-vendor-product-download" class="btn btn-outline-primary btn-sm d-none" download><i class="bi bi-download me-1"></i>' + t('Download saved CSV') + '</a><a id="' + prefix + '-vendor-product-template" class="btn btn-outline-secondary btn-sm" href="#" download><i class="bi bi-download me-1"></i>' + t('Download CSV template') + '</a></div></div>' +
        '<input id="' + prefix + '-vendor-product-file" class="form-control form-control-sm" type="file" accept=".csv,text/csv" aria-describedby="' + prefix + '-vendor-product-help">' +
        '<div id="' + prefix + '-vendor-product-help" class="form-text">' + t('Choose a CSV with vendor and product rows. It is validated and loaded into this form; changes apply only after you save.') + '</div>' +
        '<div class="subscription-match-warning small mt-2"><i class="bi bi-exclamation-triangle me-1"></i>' + warning + '</div>' +
        legacyWarning +
        '<div id="' + prefix + '-vendor-product-status" class="alert small py-2 mt-2 mb-0 d-none" role="status" aria-live="polite"></div>' +
        '<div id="' + prefix + '-vendor-product-summary" class="small text-muted mt-2"></div>' +
        '<div id="' + prefix + '-vendor-product-preview" class="table-responsive subscription-vendor-product-preview mt-2 d-none"><table class="table table-sm table-bordered align-middle mb-0"><thead class="table-light"><tr><th>' + t('CSV row') + '</th><th>' + t('Vendor') + '</th><th>' + t('Product') + '</th><th>' + t('Vendor aliases') + '</th><th>' + t('Product aliases') + '</th></tr></thead><tbody id="' + prefix + '-vendor-product-rows"></tbody></table></div>' +
        '<div id="' + prefix + '-vendor-product-preview-note" class="form-text d-none"></div>' +
        '<div class="d-flex flex-wrap justify-content-between align-items-start gap-2 mt-2"><div class="form-check"><input id="' + prefix + '-include-possible-matches" class="form-check-input" type="checkbox" aria-describedby="' + prefix + '-include-possible-help"><label class="form-check-label small" for="' + prefix + '-include-possible-matches">' + t('Include product-only possible matches when structured vendor data is missing') + '</label><div id="' + prefix + '-include-possible-help" class="form-text">' + t('This may reduce false negatives but increases false-positive risk. Ambiguous products and known conflicting inventory vendors are suppressed.') + '</div></div><button id="' + prefix + '-vendor-product-clear" class="btn btn-outline-danger btn-sm" type="button">' + t('Clear inventory') + '</button></div>' +
        '</div></div>';
    }
    function sourcePickerMarkup(prefix) {
        const isReport = prefix === 'report';
        const reset = isReport
            ? '<button type="button" class="btn btn-link btn-sm p-0 collections-action" data-action="reset">' + t('All sources') + '</button>'
            : '<button type="button" class="btn btn-link btn-sm p-0 text-muted collections-action" data-action="clear">' + t('Clear all') + '</button>' +
            '<button type="button" class="btn btn-link btn-sm p-0 collections-action" data-action="all">' + t('Select all') + '</button>';
        return '<div class="col-md-6">' +
        '<label for="' + prefix + '-collections-toggle" class="form-label small">' + t('Sources') + '</label>' +
        '<div class="dropdown w-100">' +
        '<button id="' + prefix + '-collections-toggle" type="button" class="form-select form-select-sm dropdown-toggle subscription-collections-toggle text-start w-100" data-bs-toggle="dropdown" data-bs-auto-close="outside" aria-expanded="false">' + t('No sources') + '</button>' +
        '<div id="' + prefix + '-collections-menu" class="dropdown-menu w-100 shadow-sm p-2">' +
        '<input id="' + prefix + '-collections-search" type="search" class="form-control form-control-sm mb-2" placeholder="' + t('Search sources...') + '" autocomplete="off">' +
        '<div id="' + prefix + '-collections-options" class="subscription-collections-options"></div>' +
        '<div class="dropdown-divider my-2"></div>' +
        '<div class="d-flex justify-content-between px-1">' + reset + '</div></div></div></div>';
    }

    function newsletterFilterMarkup() {
        return '<div class="row g-2">' + sourcePickerMarkup('newsletter') +
        '<div class="col-12"><label class="form-label small">' + t('Severity / status') + '</label><div class="d-flex flex-wrap gap-3">' +
        severityLevels.map(function (level) {
            return '<div class="form-check"><input id="newsletter-status-' + level + '" class="form-check-input newsletter-status-checkbox" type="checkbox" value="' + level + '"><label class="form-check-label small" for="newsletter-status-' + level + '">' + t(level) + '</label></div>';
        }).join('') +
        '</div><div class="form-text">' + t('Severity applies to security advisories. Leave all unchecked to match all known severities.') + '</div><div class="form-check mt-2"><input id="newsletter-include-unknown" class="form-check-input" type="checkbox"><label class="form-check-label small" for="newsletter-include-unknown">' + t('Include unknown severity') + '</label></div></div>' +
        vendorProductImportMarkup('newsletter', {
            matchWarning: t('A saved inventory matches advisory product data and news article text. Selecting Wiz delivers all new Wiz incidents.')
        }) +
        '</div>';
    }

    function reportFilterMarkup() {
        return '<div class="row g-2">' + sourcePickerMarkup('report') +
        '<div class="col-12"><label class="form-label small">' + t('Severity / status') + '</label><div class="d-flex flex-wrap gap-3">' +
        severityLevels.map(function (level) {
            return '<div class="form-check"><input id="report-status-' + level + '" class="form-check-input report-status-checkbox" type="checkbox" value="' + level + '"><label class="form-check-label small" for="report-status-' + level + '">' + t(level) + '</label></div>';
        }).join('') +
        '</div><div class="form-text">' + t('Leave all unchecked to match all known severities.') + '</div></div>' +
        vendorProductImportMarkup('report', {
            matchWarning: t('Review the preview to verify vendor and product matches before saving.'),
            includeLegacyWarning: true
        }) +
        '<div class="col-md-6 d-flex align-items-end"><div class="form-check mb-2"><input id="report-include-unknown" class="form-check-input" type="checkbox"><label class="form-check-label small" for="report-include-unknown">' + t('Include unknown severity') + '</label></div></div>' +
        timeWindowMarkup('report') +
        '</div>';
    }

    function timeWindowMarkup(prefix) {
        return '<div class="col-md-6"><label class="form-label small">' + t('Time window') + '</label><select id="' + prefix + '-time-window" class="form-select form-select-sm"><option value="all">' + t('All time') + '</option><option value="daily">' + t('Today') + '</option><option value="week">' + t('Last 7 days') + '</option><option value="custom">' + t('Custom') + '</option></select></div>' +
        '<div id="' + prefix + '-custom-window" class="col-12 d-none"><div class="row g-2">' +
        '<div class="col-md-6"><label class="form-label small">' + t('Start') + '</label><input id="' + prefix + '-start" type="datetime-local" class="form-control form-control-sm"></div>' +
        '<div class="col-md-6"><label class="form-label small">' + t('End') + '</label><input id="' + prefix + '-end" type="datetime-local" class="form-control form-control-sm"></div></div></div>';
    }

    document.getElementById('newsletter-fields').innerHTML = newsletterFilterMarkup();
    document.getElementById('report-fields').innerHTML = reportFilterMarkup();
    document.getElementById('newsletter-vendor-product-template').href = vendorProductTemplateUrl;
    document.getElementById('report-vendor-product-template').href = vendorProductTemplateUrl;

    function showMessage(text, kind) { message.textContent = text; message.className = 'alert alert-' + kind; }
    function showModalMessage(text, kind) {
        const modalMessage = document.getElementById('subscription-modal-message');
        modalMessage.textContent = text || '';
        modalMessage.className = text ? 'alert alert-' + kind : 'alert d-none';
    }
    function markEditorDirty(event) {
        if (!saving && event?.target !== newsletterEmailPreview.source) editorDirty = true;
    }
    const recipientInputs = Object.fromEntries(['to', 'cc', 'bcc'].map(function (kind) {
        const list = document.getElementById(kind === 'to' ? 'recipient-list' : kind + '-recipient-list');
        return [kind, new RecipientInputs(list, kind)];
    }));
    function renderRecipientInputs(emails, locked, kind = 'to') {
        const canEditRecipients = kind !== 'to' || isAdmin || editorLocalSubscription || accountHubUser;
        recipientInputs[kind].render(emails, locked || !canEditRecipients);
    }
    function recipientValues(kind = 'to') {
        return recipientInputs[kind].values();
    }
    function setSendStatisticStatus(text, kind) {
        const status = document.getElementById('newsletter-send-statistic-status');
        if (!text) {
            status.textContent = '';
            status.className = 'alert small mt-2 mb-0 d-none';
            return;
        }
        status.textContent = text;
        status.className = 'alert alert-' + kind + ' small mt-2 mb-0';
    }
    function setSendStatisticBusy(busy) {
        const button = document.getElementById('newsletter-send-statistic');
        const label = button.querySelector('.send-statistic-label');
        button.disabled = busy;
        if (busy) {
            label.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>' + t('Sending...');
        } else {
            label.textContent = t('Send monthly statistics');
        }
    }
    function requestJson(url, options) {
        return fetch(url, options).then(function (response) {
            const contentType = (response.headers.get('content-type') || '').toLowerCase();
            if (!contentType.includes('application/json')) {
                return response.text().then(function () {
                    throw new Error(t('Server returned HTML instead of JSON.'));
                });
            }
            return response.json().then(function (body) {
                if (!response.ok) throw new Error(body.error || t('Request failed.'));
                return body;
            });
        });
    }
    function apiUrl(id, suffix) { return manageSubscriptionsUrl + '/' + encodeURIComponent(id) + (suffix || ''); }

    function setNewsletterEmailFieldState(field) {
        field.input.disabled = field.inherit.checked;
        field.input.required = field.name === 'subject' && !field.inherit.checked;
    }

    function readNewsletterEmailSettings() {
        const settings = {};
        newsletterEmailFields.forEach(function (field) {
            if (!field.inherit.checked) settings[field.name] = field.input.value;
        });
        return Object.keys(settings).length ? settings : null;
    }

    function setNewsletterEmailPreviewStatus(text, isError) {
        const status = newsletterEmailPreview.status;
        status.textContent = text;
        status.classList.toggle('d-none', !text);
        status.classList.toggle('text-danger', Boolean(isError));
        status.classList.toggle('text-muted', !isError);
    }

    function clearNewsletterEmailPreview() {
        newsletterEmailPreviewRequestId += 1;
        newsletterEmailPreview.panel.classList.add('d-none');
        newsletterEmailPreview.subject.textContent = '';
        newsletterEmailPreview.frame.removeAttribute('srcdoc');
        newsletterEmailPreview.button.disabled = false;
        setNewsletterEmailPreviewStatus('');
    }

    function updateNewsletterEmailPreviewSources() {
        const select = newsletterEmailPreview.source;
        const previous = select.value;
        const selected = newsletterCollections.selectedValues();
        select.replaceChildren(...selected.map(function (name) {
            const source = collections.find(function (source) { return source.name === name; });
            return new Option(source && source.label ? source.label : name, name);
        }));
        if (!selected.length) select.add(new Option(t('NVD sample'), ''));
        if (selected.includes(previous)) select.value = previous;
        select.disabled = !selected.length;
        clearNewsletterEmailPreview();
    }

    function setNewsletterEmailSettings(settings) {
        document.getElementById('newsletter-email-settings').open = false;
        newsletterEmailFields.forEach(function (field) {
            const value = settings && settings[field.name];
            field.inherit.checked = typeof value !== 'string';
            field.input.value = field.inherit.checked ? '' : value;
            setNewsletterEmailFieldState(field);
        });
        updateNewsletterEmailPreviewSources();
    }

    function previewNewsletterEmail() {
        const subjectField = newsletterEmailFields[0].input;
        if (!subjectField.reportValidity()) return;
        clearNewsletterEmailPreview();
        const requestId = newsletterEmailPreviewRequestId;
        const payload = {email_settings: readNewsletterEmailSettings()};
        if (editingId) payload.subscription_id = editingId;
        if (newsletterEmailPreview.source.value) payload.source = newsletterEmailPreview.source.value;
        newsletterEmailPreview.button.disabled = true;
        setNewsletterEmailPreviewStatus(t('Previewing email...'));
        requestJson(newsletterEmailPreviewUrl, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(payload),
        }).then(function (body) {
            if (requestId !== newsletterEmailPreviewRequestId) return;
            newsletterEmailPreview.subject.textContent = t('Subject: {subject}', {subject: body.subject});
            newsletterEmailPreview.frame.srcdoc = body.html;
            newsletterEmailPreview.panel.classList.remove('d-none');
            setNewsletterEmailPreviewStatus('');
        }).catch(function (error) {
            if (requestId !== newsletterEmailPreviewRequestId) return;
            setNewsletterEmailPreviewStatus(error.message, true);
        }).finally(function () {
            if (requestId === newsletterEmailPreviewRequestId) newsletterEmailPreview.button.disabled = false;
        });
    }

    function inventoryDownloadUrl(id, profile) {
        return apiUrl(id, '/vendor-products.csv') + '?profile=' + encodeURIComponent(profile);
    }
    function hasSavedInventory(subscription, profile) {
        const rows = subscription && subscription[profile + '_profile']
            && subscription[profile + '_profile'].filters
            && subscription[profile + '_profile'].filters.vendor_product_filter
            && subscription[profile + '_profile'].filters.vendor_product_filter.rows;
        return Array.isArray(rows) && rows.length > 0;
    }
    function setReportPreview(summary, kind, examples) {
        const box = document.getElementById('report-preview');
        const target = document.getElementById('report-preview-summary');
        const exampleList = document.getElementById('report-preview-examples');
        box.className = 'alert border small mt-3 mb-0 alert-' + kind;
        target.textContent = summary;
        exampleList.replaceChildren();
        const confidenceLabels = {
            confirmed: t('Confirmed'),
            probable: t('Probable'),
            possible: t('Possible')
        };
        (Array.isArray(examples) ? examples : []).forEach(function (example) {
            const evidence = example.evidence && typeof example.evidence === 'object'
                ? example.evidence : {};
            const evidenceSummary = evidence.text || evidence.product || [
                evidence.vendor,
                evidence.product
            ].filter(Boolean).join(' / ') || evidence.source || evidence.type || '—';
            const item = document.createElement('li');
            item.textContent = t('{record} — {confidence} vendor/product match: {vendor} / {product}. Evidence: {evidence}', {
                record: example.record || example.cve || '—',
                confidence: confidenceLabels[example.confidence] || example.confidence || '—',
                vendor: example.matched_vendor || '—',
                product: example.matched_product || '—',
                evidence: evidence.source
                    ? evidence.source + ': ' + evidenceSummary
                    : evidenceSummary
            });
            exampleList.append(item);
        });
        exampleList.classList.toggle('d-none', exampleList.children.length === 0);
    }
    function isReportEnriched() {
        return document.getElementById('report-generation-mode').value === 'enriched_weekly';
    }
    function updateReportSearchPromptVisibility() {
        const wrap = document.getElementById('report-search-prompt-wrap');
        if (wrap) {
            wrap.classList.toggle('d-none', !isReportEnriched());
        }
    }
    function normalizeVendorProductRow(value) {
        if (!value || typeof value !== 'object') return null;
        const vendor = typeof value.vendor === 'string' ? value.vendor.trim() : '';
        const product = typeof value.product === 'string' ? value.product.trim() : '';
        if (!vendor || !product) return null;
        function aliases(items) {
            if (!Array.isArray(items)) return [];
            return items.filter(function (item) { return typeof item === 'string' && item.trim(); })
                .map(function (item) { return item.trim(); });
        }
        const normalized = {
            vendor: vendor,
            product: product,
            vendor_aliases: aliases(value.vendor_aliases),
            product_aliases: aliases(value.product_aliases)
        };
        if (Number.isInteger(value.row_number) && value.row_number >= 2) {
            normalized.row_number = value.row_number;
        }
        return normalized;
    }
    function normalizeVendorProductFilter(value) {
        value = value && typeof value === 'object' ? value : {};
        const normalizedRows = Array.isArray(value.rows) ? value.rows.map(normalizeVendorProductRow).filter(Boolean) : [];
        return {
            enabled: value.enabled === true && normalizedRows.length > 0,
            schema_version: 1,
            include_possible_matches: value.include_possible_matches === true,
            rows: normalizedRows
        };
    }
    function hasValidVendorProductInventory(prefix) {
        const inventory = getVendorProductFilter(prefix);
        return inventory.enabled === true && inventory.rows.length > 0;
    }
    function vendorProductFilterPayload(prefix) {
        const inventory = getVendorProductFilter(prefix);
        return {
            enabled: hasValidVendorProductInventory(prefix),
            schema_version: 1,
            include_possible_matches: document.getElementById(prefix + '-include-possible-matches').checked,
            rows: inventory.rows.map(function (row) {
                const payloadRow = {
                    vendor: row.vendor,
                    product: row.product,
                    vendor_aliases: row.vendor_aliases.slice(),
                    product_aliases: row.product_aliases.slice()
                };
                if (Number.isInteger(row.row_number) && row.row_number >= 2) {
                    payloadRow.row_number = row.row_number;
                }
                return payloadRow;
            })
        };
    }
    function renderLegacyKeywordWarning() {
        const warning = document.getElementById('report-legacy-keywords-warning');
        if (!warning) return;
        warning.classList.toggle('d-none', !reportHasLegacyKeywords);
        warning.textContent = reportHasLegacyKeywords
            ? (reportLegacyKeywords.length
                ? t('This subscription contains a legacy keyword filter. It remains unchanged unless you load a valid product CSV and save the subscription.')
                : t('A valid product inventory is ready. It will replace the legacy keyword filter when you save.'))
            : '';
    }
    function renderVendorProductInventory(prefix) {
        const preview = document.getElementById(prefix + '-vendor-product-preview');
        const previewRows = document.getElementById(prefix + '-vendor-product-rows');
        const summary = document.getElementById(prefix + '-vendor-product-summary');
        const note = document.getElementById(prefix + '-vendor-product-preview-note');
        const clearButton = document.getElementById(prefix + '-vendor-product-clear');
        const inventoryRows = getVendorProductFilter(prefix).rows;
        const shownRows = inventoryRows.slice(0, 25);
        const emptyHint = prefix === 'newsletter'
            ? t('No vendor/product inventory loaded. Newsletter delivery may include all vendors and products in the selected collections.')
            : t('No vendor/product inventory loaded. Other report filters may match all vendors and products.');

        previewRows.replaceChildren();
        summary.textContent = inventoryRows.length
            ? t('{count} vendor/product row(s) loaded and ready to save.', {count: inventoryRows.length})
            : emptyHint;
        preview.classList.toggle('d-none', inventoryRows.length === 0);
        clearButton.disabled = vendorProductImportBusy || inventoryRows.length === 0;

        shownRows.forEach(function (row, index) {
            const tr = document.createElement('tr');
            [
                row.row_number || index + 2,
                row.vendor,
                row.product,
                row.vendor_aliases.join(', ') || '—',
                row.product_aliases.join(', ') || '—'
            ].forEach(function (value) {
                const td = document.createElement('td');
                td.textContent = value;
                tr.append(td);
            });
            previewRows.append(tr);
        });

        const truncated = inventoryRows.length > shownRows.length;
        note.classList.toggle('d-none', !truncated);
        note.textContent = truncated
            ? t('Showing the first {shown} of {count} loaded rows.', {shown: shownRows.length, count: inventoryRows.length})
            : '';
        if (prefix === 'report') {
            renderLegacyKeywordWarning();
        }
    }
    function setVendorProductImportStatus(prefix, text, kind, warnings) {
        const status = document.getElementById(prefix + '-vendor-product-status');
        status.replaceChildren();
        if (!text && (!warnings || !warnings.length)) {
            status.className = 'alert small py-2 mt-2 mb-0 d-none';
            return;
        }
        status.className = 'alert alert-' + kind + ' small py-2 mt-2 mb-0';
        if (text) {
            const messageText = document.createElement('div');
            messageText.textContent = text;
            status.append(messageText);
        }
        if (Array.isArray(warnings) && warnings.length) {
            const list = document.createElement('ul');
            list.className = 'mb-0 mt-1 ps-3';
            warnings.forEach(function (warning) {
                const item = document.createElement('li');
                item.textContent = String(warning);
                list.append(item);
            });
            status.append(list);
        }
    }
    function setVendorProductImportBusy(busy) {
        vendorProductImportBusy = busy;
        const saveButton = document.querySelector('#subscription-form button[type="submit"]');
        saveButton.disabled = busy;
        ['newsletter', 'report'].forEach(function (prefix) {
            const container = document.getElementById(prefix + '-vendor-product-import');
            const input = document.getElementById(prefix + '-vendor-product-file');
            const includePossible = document.getElementById(prefix + '-include-possible-matches');
            container.setAttribute('aria-busy', busy ? 'true' : 'false');
            input.disabled = busy;
            includePossible.disabled = busy;
            renderVendorProductInventory(prefix);
        });
    }
    function importVendorProductCsv(prefix, file) {
        if (!file || vendorProductImportBusy) return;
        const requestId = ++vendorProductImportRequestId;
        const includePossibleMatches = document.getElementById(prefix + '-include-possible-matches').checked;
        const form = new FormData();
        form.append('file', file);
        setVendorProductImportBusy(true);
        setVendorProductImportStatus(prefix, t('Validating CSV...'), 'info');
        requestJson(vendorProductImportUrl, {method: 'POST', body: form})
            .then(function (body) {
                if (requestId !== vendorProductImportRequestId) return;
                const imported = normalizeVendorProductFilter(body.vendor_product_filter);
                if (!imported.enabled || !imported.rows.length) {
                    throw new Error(t('The CSV did not contain any valid vendor/product rows.'));
                }
                imported.include_possible_matches = includePossibleMatches;
                setVendorProductFilter(prefix, imported);
                if (prefix === 'report') {
                    reportLegacyKeywords = [];
                }
                document.getElementById(prefix + '-include-possible-matches').checked = includePossibleMatches;
                renderVendorProductInventory(prefix);
                setVendorProductImportStatus(
                    prefix,
                    t('Validated and loaded {count} vendor/product row(s). Save the subscription to apply them.', {count: imported.rows.length}),
                    body.warnings && body.warnings.length ? 'warning' : 'success',
                    body.warnings
                );
                if (prefix === 'report') {
                    scheduleReportPreview();
                }
            })
            .catch(function (error) {
                if (requestId !== vendorProductImportRequestId) return;
                setVendorProductImportStatus(prefix, error.message, 'danger');
            })
            .finally(function () {
                if (requestId !== vendorProductImportRequestId) return;
                document.getElementById(prefix + '-vendor-product-file').value = '';
                setVendorProductImportBusy(false);
            });
    }
    function clearVendorProductInventory(prefix) {
        const confirmMessage = prefix === 'newsletter'
            ? t('Clear the product inventory? Newsletter delivery may then include all vendors and products in the selected collections.')
            : t('Clear the product inventory? Other report filters may then match all vendors and products.');
        if (!window.confirm(confirmMessage)) {
            return;
        }
        const includePossibleMatches = document.getElementById(prefix + '-include-possible-matches').checked;
        const cleared = emptyVendorProductFilter();
        cleared.include_possible_matches = includePossibleMatches;
        setVendorProductFilter(prefix, cleared);
        if (prefix === 'report') {
            reportLegacyKeywords = reportOriginalLegacyKeywords.slice();
        }
        document.getElementById(prefix + '-vendor-product-file').value = '';
        renderVendorProductInventory(prefix);
        setVendorProductImportStatus(prefix, t('Product inventory will be cleared when you save.'), 'secondary');
        if (prefix === 'report') {
            scheduleReportPreview();
        }
    }

    function toggleCustomWindow(prefix) {
        const custom = document.getElementById(prefix + '-time-window').value === 'custom';
        document.getElementById(prefix + '-custom-window').classList.toggle('d-none', !custom);
    }
    function setStatusFilters(prefix, status) {
        const selected = Array.isArray(status) ? status : (status ? [status] : []);
        if (prefix === 'report' || prefix === 'newsletter') {
            const selector = prefix === 'report'
                ? '#report-fields .report-status-checkbox'
                : '#newsletter-fields .newsletter-status-checkbox';
            document.querySelectorAll(selector).forEach(function (input) {
                input.checked = selected.includes(input.value);
            });
            return;
        }
        document.getElementById(prefix + '-status').value = selected[0] || '';
    }
    function readStatusFilters(prefix) {
        if (prefix === 'report' || prefix === 'newsletter') {
            const selector = prefix === 'report'
                ? '#report-fields .report-status-checkbox'
                : '#newsletter-fields .newsletter-status-checkbox';
            return Array.from(document.querySelectorAll(selector))
                .filter(function (input) { return input.checked; })
                .map(function (input) { return input.value; });
        }
        return document.getElementById(prefix + '-status').value;
    }
    function setFilters(prefix, filters) {
        filters = filters || {};
        if (prefix === 'newsletter') {
            newsletterCollections.render(collections, filters.collections || []);
            setVendorProductFilter(prefix, normalizeVendorProductFilter(filters.vendor_product_filter));
            document.getElementById(prefix + '-include-possible-matches').checked = getVendorProductFilter(prefix).include_possible_matches;
            document.getElementById(prefix + '-vendor-product-file').value = '';
            setVendorProductImportStatus(prefix, '', '');
            renderVendorProductInventory(prefix);
            setStatusFilters(prefix, filters.status || []);
            document.getElementById(prefix + '-include-unknown').checked = filters.include_unknown === true;
            return;
        }
        if (prefix === 'report') {
            const selected = Array.isArray(filters.collections) ? filters.collections : [];
            const initial = selected.length || filters.collections_mode === 'all' ? selected : ['cve'];
            const available = new Set(collections.map(source => typeof source === 'string' ? source : source.name));
            reportCollections.render(collections.concat(initial.filter(name => !available.has(name))), initial);
            const legacyKeywords = Array.isArray(filters.keywords)
                ? filters.keywords.filter(function (item) { return typeof item === 'string' && item.trim(); })
                : [];
            setVendorProductFilter(prefix, normalizeVendorProductFilter(filters.vendor_product_filter));
            reportOriginalLegacyKeywords = legacyKeywords.slice();
            reportHasLegacyKeywords = legacyKeywords.length > 0;
            reportLegacyKeywords = hasValidVendorProductInventory(prefix) ? [] : legacyKeywords.slice();
            document.getElementById(prefix + '-include-possible-matches').checked = getVendorProductFilter(prefix).include_possible_matches;
            document.getElementById(prefix + '-vendor-product-file').value = '';
            setVendorProductImportStatus(prefix, '', '');
            renderVendorProductInventory(prefix);
        }
        setStatusFilters(prefix, filters.status || []);
        document.getElementById(prefix + '-include-unknown').checked = filters.include_unknown === true;
        document.getElementById(prefix + '-time-window').value = filters.time_window || 'all';
        toggleCustomWindow(prefix);
    }
    function readFilters(prefix) {
        const filters = {};
        if (prefix === 'newsletter') {
            return {
                collections: newsletterCollections.selectedValues(),
                status: readStatusFilters(prefix),
                include_unknown: document.getElementById(prefix + '-include-unknown').checked,
                vendor_product_filter: vendorProductFilterPayload(prefix)
            };
        }
        filters.collections = reportCollections.selectedValues();
        filters.sources = filters.collections;
        filters.collections_mode = filters.collections.length ? 'selected' : 'all';
        filters.status = readStatusFilters(prefix);
        if (prefix === 'report') {
            filters.vendor_product_filter = vendorProductFilterPayload(prefix);
            if (reportLegacyKeywords.length && !hasValidVendorProductInventory(prefix)) {
                filters.keywords = reportLegacyKeywords.slice();
            }
        }
        filters.include_unknown = document.getElementById(prefix + '-include-unknown').checked;
        filters.time_window = document.getElementById(prefix + '-time-window').value;
        filters.start = document.getElementById(prefix + '-start').value;
        filters.end = document.getElementById(prefix + '-end').value;
        if (filters.time_window !== 'custom') { filters.start = ''; filters.end = ''; }
        return filters;
    }
    function buildReportProfilePayload() {
        const payload = {
            report_profile: {
                enabled: document.getElementById('report-enabled').checked,
                filters: readFilters('report'),
                generation_mode: document.getElementById('report-generation-mode').value,
                report_language: document.getElementById('report-language').value,
                schedule_enabled: document.getElementById('report-schedule-enabled').checked,
                cron_expression: document.getElementById('report-schedule-cron').value.trim()
            }
        };
        if (editingId) payload.subscription_id = editingId;
        if (isReportEnriched()) {
            payload.report_profile.search_prompt = (document.getElementById('report-search-prompt').value || '').trim();
        }
        return payload;
    }

    function buildSubscriptionPayload() {
        const organization = document.getElementById('organization');
        const payload = {
            newsletter_profile: {
                enabled: document.getElementById('newsletter-enabled').checked,
                send_updated_news: document.getElementById('newsletter-send-updated-news').checked,
                statistic_schedule_enabled: document.getElementById('newsletter-statistic-schedule-enabled').checked,
            },
            report_profile: buildReportProfilePayload().report_profile,
        };
        const combineRelatedCves = document.getElementById('newsletter-combine-related-cves').checked;
        if (!editingId || combineRelatedCves !== initialCombineRelatedCves) {
            payload.newsletter_profile.combine_related_cves = combineRelatedCves;
        }
        const newsletterFilters = readFilters('newsletter');
        // Preserve the saved delivery scope when only other settings changed.
        if (!editingId || JSON.stringify(newsletterFilters) !== initialNewsletterFilters) {
            payload.newsletter_profile.filters = newsletterFilters;
        }
        if (organization) payload.organization = organization.value;
        payload.cc = recipientValues('cc');
        payload.bcc = recipientValues('bcc');
        if (editorLocalSubscription) payload.local_subscription = true;
        if (isAdmin || organizationDashboard || (selfManagement && (!editingId || editorLocalSubscription))) {
            payload.username = document.getElementById('username').value;
        }
        if (isAdmin || organizationDashboard || accountHubUser || editorLocalSubscription || (selfManagement && !editingId)) {
            payload.emails = recipientValues();
        }
        return payload;
    }
    function refreshReportPreview() {
        const requestId = ++previewRequestId;
        if (previewAbortController) {
            previewAbortController.abort();
            previewAbortController = null;
        }
        if (!document.getElementById('report-enabled').checked) {
            setReportPreview(t('Report profile is disabled.'), 'secondary');
            return;
        }
        if (reportLegacyKeywords.length && !hasValidVendorProductInventory('report')) {
            setReportPreview(
                t('Import a vendor/product CSV to replace the legacy keyword filter and preview confidence levels.'),
                'warning'
            );
            return;
        }
        previewAbortController = new AbortController();
        setReportPreview(t('Loading preview...'), 'light');
        requestJson(previewUrl, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(buildReportProfilePayload()),
            signal: previewAbortController.signal
        }).then(function (body) {
            if (requestId !== previewRequestId) return;
            const examples = body.top_records || body.top_cves || [];
            const top = examples.length ? examples.join(', ') : '—';
            const summary = body.vendor_product_filter_enabled
                ? t('{count} records matched the inventory. Vendor/product match confidence: {confirmed} confirmed, {probable} probable, {possible} possible. Examples: {top}.', {
                    count: body.count || 0,
                    confirmed: body.confirmed_count || 0,
                    probable: body.probable_count || 0,
                    possible: body.possible_count || 0,
                    top: top
                })
                : t('{count} matching records. Examples: {top}.', {count: body.count || 0, top: top});
            setReportPreview(
                summary,
                body.count ? 'info' : 'warning',
                body.match_examples || []
            );
        }).catch(function (e) {
            if (e.name === 'AbortError') return;
            if (requestId !== previewRequestId) return;
            setReportPreview(e.message, 'danger');
        });
    }
    function scheduleReportPreview() {
        if (previewTimer) window.clearTimeout(previewTimer);
        previewTimer = window.setTimeout(refreshReportPreview, 400);
    }
    function openEditor(subscription) {
        editorDirty = false;
        saving = false;
        const defaultEmail = accountHubUser ? currentAccountHubEmail : currentEmail;
        if (!subscription && accountHubUser) {
            subscription = {
                local_subscription: true,
                username: '',
                email: '',
                emails: [''],
                organization: currentOrganization || ''
            };
        } else if (!subscription && selfManagement) {
            subscription = {
                username: currentUsername || '',
                email: defaultEmail || '',
                emails: defaultEmail ? [defaultEmail] : [],
                organization: currentOrganization || ''
            };
        }
        vendorProductImportRequestId += 1;
        setVendorProductImportBusy(false);
        showModalMessage('', '');
        editingId = subscription && subscription.id ? subscription.id : null;
        editorLocalSubscription = Boolean(subscription && subscription.local_subscription)
            || (isAdmin && !subscription);
        document.getElementById('modal-title').textContent = editingId
            ? t('Edit Subscription')
            : t('Add Subscription');
        const username = document.getElementById('username');
        username.value = subscription ? (subscription.username || '') : '';
        username.readOnly = !(isAdmin || editorLocalSubscription);
        recipientLocked = !editorLocalSubscription && !isAdmin && !accountHubUser;
        renderRecipientInputs(subscription ? (subscription.emails || (subscription.email ? [subscription.email] : [''])) : [''], recipientLocked);
        renderRecipientInputs(subscription && subscription.cc || [], false, 'cc');
        renderRecipientInputs(subscription && subscription.bcc || [], false, 'bcc');
        ['newsletter', 'report'].forEach(function (profile) {
            const link = document.getElementById(profile + '-vendor-product-download');
            const available = !!editingId && hasSavedInventory(subscription, profile);
            link.classList.toggle('d-none', !available);
            if (available) link.href = inventoryDownloadUrl(editingId, profile);
            else link.removeAttribute('href');
        });
        const addRecipientButton = document.getElementById('add-recipient-btn');
        if (addRecipientButton) addRecipientButton.classList.toggle('d-none', recipientLocked);
        const organization = document.getElementById('organization');
        if (organization) {
            organization.value = subscription ? (subscription.organization || currentOrganization || (isAdmin ? 'local' : '')) : (currentOrganization || (isAdmin ? 'local' : ''));
            organization.readOnly = organizationDashboard || (selfManagement && !accountHubUser);
        }
        const newsletter = subscription && subscription.newsletter_profile ? subscription.newsletter_profile : {enabled:false,filters:{}};
        const report = subscription && subscription.report_profile ? subscription.report_profile : {enabled:false,filters:{},generation_mode:'template',report_language:'en'};
        document.getElementById('newsletter-enabled').checked = newsletter.enabled;
        setFilters('newsletter', newsletter.filters);
        initialNewsletterFilters = JSON.stringify(readFilters('newsletter'));
        setNewsletterEmailSettings(newsletter.email_settings);
        initialNewsletterEmailSettings = JSON.stringify(readNewsletterEmailSettings());
        document.getElementById('newsletter-send-updated-news').checked = newsletter.send_updated_news === true;
        initialCombineRelatedCves = newsletter.combine_related_cves === true;
        document.getElementById('newsletter-combine-related-cves').checked = initialCombineRelatedCves;
        document.getElementById('newsletter-statistic-schedule-enabled').checked = newsletter.statistic_schedule_enabled === true;
        document.getElementById('report-enabled').checked = report.enabled; setFilters('report', report.filters);
        setVendorProductImportBusy(false);
        document.getElementById('report-generation-mode').value = report.generation_mode;
        document.getElementById('report-language').value = report.report_language;
        document.getElementById('report-search-prompt').value = report.search_prompt || '';
        document.getElementById('report-schedule-enabled').checked = report.schedule_enabled === true;
        document.getElementById('report-schedule-cron').value = report.cron_expression || '0 9 * * 1';
        setSendStatisticBusy(false);
        setSendStatisticStatus('', '');
        updateNewsletterSendStatisticVisibility();
        updateReportSearchPromptVisibility();
        initialSubscriptionPayload = JSON.stringify(buildSubscriptionPayload());
        refreshReportPreview();
        modal.show();
    }
    function updateNewsletterSendStatisticVisibility() {
        const wrap = document.getElementById('newsletter-send-statistic-wrap');
        const show = !!editingId && document.getElementById('newsletter-enabled').checked;
        wrap.classList.toggle('d-none', !show);
        const preview = document.getElementById('newsletter-statistic-preview');
        if (show) preview.href = apiUrl(editingId, '/statistic-preview');
        else preview.removeAttribute('href');
        if (!show) {
            setSendStatisticStatus('', '');
            setSendStatisticBusy(false);
        }
    }
    function inventorySummarySuffix(filters) {
        const inventory = (filters && filters.vendor_product_filter) || {};
        if (inventory.enabled && Array.isArray(inventory.rows) && inventory.rows.length) {
            return t('{count} product(s)', {count: inventory.rows.length});
        }
        return '';
    }
    function listedOrganization(item) {
        const organization = typeof item.organization === 'string' ? item.organization.trim() : '';
        const nested = organizationDashboard ? item.subscription?.organization : '';
        return organization || (typeof nested === 'string' ? nested.trim() : '');
    }
    function listedRecipientEmails(item) {
        if (organizationDashboard) {
            const subscription = item.subscription;
            const emails = subscription?.id && Array.isArray(subscription.emails)
                ? subscription.emails.filter(Boolean)
                : [];
            return emails.length ? emails : [item.zimbra_email].filter(Boolean);
        }
        const emails = Array.isArray(item.emails) && item.emails.length ? item.emails : [item.email];
        return emails.filter(Boolean);
    }
    function normalizeFilterText(value) {
        return typeof value === 'string' ? value.trim().toLowerCase() : '';
    }
    function organizationKey(name) {
        return 'organization:' + normalizeFilterText(name);
    }
    function updateOrganizationOptions() {
        const selected = organizationFilter.value;
        const organizations = new Map();
        for (const item of subscriptions) {
            const name = listedOrganization(item);
            const key = organizationKey(name);
            if (!organizations.has(key)) organizations.set(key, name);
        }
        const blank = organizationKey('');
        const hasBlank = organizations.delete(blank);
        const options = [...organizations.entries()]
            .sort((left, right) => left[1].localeCompare(right[1]))
            .map(([key, name]) => new Option(name, key));
        if (hasBlank) options.push(new Option(t('Unassigned organization'), blank));
        organizationFilter.replaceChildren(new Option(t('All organizations'), ''), ...options);
        organizationFilter.value = organizations.has(selected) || (selected === blank && hasBlank) ? selected : '';
    }
    function matchesSubscription(item, selected, keyword) {
        const organization = listedOrganization(item);
        if (selected && organizationKey(organization) !== selected) return false;
        if (!keyword) return true;
        const fields = [organization, item.username, ...listedRecipientEmails(item)];
        if (!organizationDashboard) {
            for (const kind of ['cc', 'bcc']) {
                if (Array.isArray(item[kind])) fields.push(...item[kind]);
            }
        }
        return fields.some(value => normalizeFilterText(value).includes(keyword));
    }
    function deleteButton(label, confirmation, url, success) {
        const remove = document.createElement('button');
        remove.className = 'btn btn-outline-danger btn-sm';
        remove.type = 'button';
        remove.textContent = label;
        remove.onclick = async function () {
            if (!window.confirm(confirmation)) return;
            remove.disabled = true;
            try {
                await requestJson(url, {method: 'DELETE'});
                showMessage(success, 'success');
                await load();
            } catch (error) {
                showMessage(error.message, 'danger');
            } finally {
                remove.disabled = false;
            }
        };
        return remove;
    }
    function renderSubscriptionRows(items) {
        items.forEach(function (item) {
            const tr = document.createElement('tr');
            tr.innerHTML = '<td><strong></strong><div class="text-muted small recipients"></div><div class="text-muted small organization"></div></td><td></td><td></td><td></td>';
            tr.children[0].querySelector('strong').textContent = item.username || t('Unnamed user');
            tr.children[0].querySelector('.recipients').textContent = listedRecipientEmails(item).join(', ');
            ['cc', 'bcc'].forEach(function (kind) {
                if (!Array.isArray(item[kind]) || !item[kind].length) return;
                const line = document.createElement('div');
                line.className = 'small text-muted';
                line.textContent = kind.toUpperCase() + ': ' + item[kind].join(', ');
                tr.children[0].append(line);
            });
            tr.children[0].querySelector('.organization').textContent = listedOrganization(item);
            if (item.newsletter_profile.enabled) {
                const newsletterFilters = item.newsletter_profile.filters || {};
                const selectedSources = Array.isArray(newsletterFilters.collections) ? newsletterFilters.collections : [];
                const sourceCount = selectedSources.length;
                const newsletterSummary = [
                    sourceCount
                        ? t('Enabled · {count} source(s)', {count: sourceCount})
                        : newsletterFilters.collections_mode !== 'selected'
                            ? t('Enabled · all source(s)')
                            : t('Enabled · no sources')
                ];
                const inventorySuffix = inventorySummarySuffix(item.newsletter_profile.filters);
                if (inventorySuffix) {
                    newsletterSummary.push(inventorySuffix);
                }
                if (Array.isArray(newsletterFilters.status) && newsletterFilters.status.length) {
                    newsletterSummary.push(t('Severity: {values}', {
                        values: newsletterFilters.status.map(function (value) { return t(value); }).join(', '),
                    }));
                }
                if (newsletterFilters.include_unknown) {
                    newsletterSummary.push(t('Unknown severity included'));
                }
                tr.children[1].textContent = newsletterSummary.join(' · ');
                if (sourceCount) {
                    const sourceNames = document.createElement('div');
                    sourceNames.className = 'small text-muted';
                    sourceNames.textContent = selectedSources.join(', ');
                    tr.children[1].append(sourceNames);
                }
            } else {
                tr.children[1].textContent = t('Disabled');
            }
            if (item.report_profile.enabled) {
                const reportSummary = [item.report_profile.schedule_enabled
                    ? t('Enabled · cron {expression} HKT', {expression: item.report_profile.cron_expression || '0 9 * * 1'})
                    : t('Enabled')];
                const inventorySuffix = inventorySummarySuffix(item.report_profile.filters);
                if (inventorySuffix) {
                    reportSummary.push(inventorySuffix);
                } else if (Array.isArray(item.report_profile.filters.keywords) && item.report_profile.filters.keywords.length) {
                    reportSummary.push(t('legacy keyword filter'));
                }
                tr.children[2].textContent = reportSummary.join(' · ');
            } else {
                tr.children[2].textContent = t('Disabled');
            }
            const actions = document.createElement('div'); actions.className = 'd-flex flex-wrap gap-1';
            actions.innerHTML = '<button class="btn btn-outline-primary btn-sm edit" type="button">' + t('Edit') + '</button>';
            actions.querySelector('.edit').onclick = function () { openEditor(item); };
            const username = item.username || t('Unnamed user');
            if ((deleteAccountUrl || selfManagement) && !item.auto_provisioned) {
                actions.append(deleteButton(
                    t('Delete subscription'), t('Delete subscription for {username}?', {username}),
                    apiUrl(item.id), t('Subscription deleted.'),
                ));
            }
            if (deleteAccountUrl && item.portal_account_id) {
                actions.append(deleteButton(
                    t('Delete account'),
                    t('Delete the Portal account for {username} and all its subscriptions? Signing in with Zimbra again can create a new account.', {username}),
                    deleteAccountUrl + '/' + encodeURIComponent(item.portal_account_id), t('Account and subscriptions deleted.'),
                ));
            }
            tr.children[3].append(actions); rows.append(tr);
        });
    }
    function profileStatus(profile, kind) {
        if (!profile || !profile.enabled) return t('Disabled');
        if (kind === 'newsletter') {
            const filters = profile.filters || {};
            const collections = Array.isArray(filters.collections) ? filters.collections : [];
            return collections.length
                ? t('Enabled · {count} source(s): {sources}', {count: collections.length, sources: collections.join(', ')})
                : filters.collections_mode !== 'selected'
                    ? t('Enabled · all source(s)')
                    : t('Enabled · no sources');
        }
        return profile.schedule_enabled
            ? t('Enabled · cron {expression} HKT', {expression: profile.cron_expression || '0 9 * * 1'})
            : t('Enabled');
    }
    function renderOrganizationRows(items) {
        items.forEach(function (item) {
            const tr = document.createElement('tr');
            tr.innerHTML = '<td><strong></strong><div class="text-muted small email"></div><div class="text-muted small organization"></div><div class="text-muted small role"></div></td><td></td><td></td><td></td><td></td>';
            const subscription = item.subscription && item.subscription.id ? item.subscription : null;
            const localSubscription = item.local_subscription === true;
            tr.children[0].querySelector('strong').textContent = item.username || t('Unnamed user');
            tr.children[0].querySelector('.email').textContent = listedRecipientEmails(item).join(', ')
                || t('Zimbra email unavailable');
            tr.children[0].querySelector('.organization').textContent = listedOrganization(item);
            tr.children[0].querySelector('.role').textContent = localSubscription
                ? t('Local subscription')
                : (item.organization_admin ? t('Organization administrator') : t('Organization member'));
            const status = document.createElement('span');
            status.className = localSubscription
                ? 'badge text-bg-info'
                : (item.disabled ? 'badge text-bg-secondary' : 'badge text-bg-success');
            status.textContent = localSubscription
                ? t('Local subscription')
                : (item.disabled ? t('Disabled') : t('Active'));
            tr.children[1].append(status);
            tr.children[2].textContent = subscription ? profileStatus(subscription.newsletter_profile, 'newsletter') : t('No subscription');
            tr.children[3].textContent = subscription ? profileStatus(subscription.report_profile, 'report') : t('No subscription');
            const actions = document.createElement('div'); actions.className = 'd-flex flex-wrap gap-1';
            if (subscription && localSubscription) {
                const edit = document.createElement('button'); edit.className = 'btn btn-outline-primary btn-sm'; edit.type = 'button'; edit.textContent = t('Edit');
                edit.onclick = function () {
                    openEditor(Object.assign({}, subscription, {
                        local_subscription: true,
                        recipientLocked: false
                    }));
                };
                const username = item.username || subscription.username || t('Unnamed user');
                const remove = deleteButton(
                    t('Delete subscription'), t('Delete subscription for {username}?', {username}),
                    apiUrl(subscription.id), t('Subscription deleted.'),
                );
                actions.append(edit, remove);
            } else if (subscription) {
                const edit = document.createElement('button'); edit.className = 'btn btn-outline-primary btn-sm'; edit.type = 'button'; edit.textContent = t('Edit');
                edit.onclick = function () {
                    openEditor(Object.assign({}, subscription, {
                        username: item.username || subscription.username,
                        email: subscription.email || item.zimbra_email,
                        emails: subscription.emails && subscription.emails.length
                            ? subscription.emails
                            : (subscription.email ? [subscription.email] : (item.zimbra_email ? [item.zimbra_email] : [])),
                        zimbra_email: item.zimbra_email || subscription.zimbra_email || '',
                        recipientLocked: true
                    }));
                };
                edit.disabled = !item.zimbra_email;
                if (edit.disabled) edit.title = t('Zimbra email unavailable');
                actions.append(edit);
            } else {
                const add = document.createElement('button'); add.className = 'btn btn-outline-primary btn-sm'; add.type = 'button'; add.textContent = t('Add Subscription');
                add.disabled = !item.zimbra_email;
                if (add.disabled) add.title = t('Zimbra email unavailable');
                add.onclick = function () { openEditor({username:item.username, email:item.zimbra_email || '', emails:item.zimbra_email ? [item.zimbra_email] : [], organization:item.organization || '', zimbra_email:item.zimbra_email || '', recipientLocked:true}); };
                actions.append(add);
            }
            tr.children[4].append(actions); rows.append(tr);
        });
    }
    function renderRows() {
        const selected = organizationFilter.value;
        const keyword = normalizeFilterText(subscriptionSearch.value);
        const visible = selected || keyword
            ? subscriptions.filter(item => matchesSubscription(item, selected, keyword))
            : subscriptions;
        rows.replaceChildren();
        emptySubscriptions.classList.toggle('d-none', subscriptions.length !== 0);
        noMatchingSubscriptions.classList.toggle('d-none', subscriptions.length === 0 || visible.length !== 0);
        clearSubscriptionFilters.disabled = !selected && !subscriptionSearch.value;
        if (organizationDashboard) {
            renderOrganizationRows(visible);
        } else {
            renderSubscriptionRows(visible);
        }
    }
    function load() {
        const requestId = ++listRequestId;
        return requestJson(subscriptionsUrl).then(function (body) {
            if (requestId !== listRequestId) return;
            subscriptions = body.data || [];
            updateOrganizationOptions();
            organizationFilter.disabled = false;
            subscriptionSearch.disabled = false;
            renderRows();
        }).catch(function (error) {
            if (requestId === listRequestId) showMessage(error.message, 'danger');
        }).finally(function () {
            if (requestId === listRequestId) document.getElementById('loading').classList.add('d-none');
        });
    }
    organizationFilter.addEventListener('change', renderRows);
    subscriptionSearch.addEventListener('input', renderRows);
    clearSubscriptionFilters.addEventListener('click', function () {
        organizationFilter.value = '';
        subscriptionSearch.value = '';
        renderRows();
        subscriptionSearch.focus();
    });
    const subscriptionForm = document.getElementById('subscription-form');
    subscriptionForm.addEventListener('input', markEditorDirty);
    subscriptionForm.addEventListener('change', markEditorDirty);
    subscriptionForm.addEventListener('click', function (event) {
        if (event.target.closest('.collections-action, .remove-recipient, #add-recipient-btn, .add-recipient, .subscription-vendor-product-clear')) {
            markEditorDirty();
        }
    });
    modalElement.addEventListener('hide.bs.modal', function (event) {
        if (editorDirty && !saving && !window.confirm(t('You have unsaved changes. Close without saving?'))) {
            event.preventDefault();
        }
    });
    modalElement.addEventListener('hidden.bs.modal', function () {
        editorDirty = false;
        saving = false;
        clearNewsletterEmailPreview();
    });
    newsletterCollections.wire();
    reportCollections.wire();
    document.getElementById('newsletter-collections-options').addEventListener('change', updateNewsletterEmailPreviewSources);
    document.getElementById('newsletter-collections-menu').addEventListener('click', function (event) {
        if (event.target.closest('.collections-action')) updateNewsletterEmailPreviewSources();
    });
    newsletterEmailFields.forEach(function (field) {
        field.inherit.addEventListener('change', function () {
            setNewsletterEmailFieldState(field);
            clearNewsletterEmailPreview();
        });
        field.input.addEventListener('input', clearNewsletterEmailPreview);
    });
    newsletterEmailPreview.source.addEventListener('change', clearNewsletterEmailPreview);
    newsletterEmailPreview.button.addEventListener('click', previewNewsletterEmail);
    document.getElementById('report-collections-options').addEventListener('change', scheduleReportPreview);
    document.getElementById('report-collections-menu').addEventListener('click', function (event) {
        if (event.target.closest('.collections-action')) scheduleReportPreview();
    });
    document.getElementById('report-time-window').addEventListener('change', function () { toggleCustomWindow('report'); });
    ['newsletter', 'report'].forEach(function (prefix) {
        document.getElementById(prefix + '-vendor-product-file').addEventListener('change', function (event) {
            importVendorProductCsv(prefix, event.target.files && event.target.files[0]);
        });
        document.getElementById(prefix + '-vendor-product-clear').addEventListener('click', function () {
            clearVendorProductInventory(prefix);
        });
        document.getElementById(prefix + '-include-possible-matches').addEventListener('change', function (event) {
            getVendorProductFilter(prefix).include_possible_matches = event.target.checked;
            if (prefix === 'report') {
                scheduleReportPreview();
            }
        });
    });
    document.getElementById('report-enabled').addEventListener('change', refreshReportPreview);
    document.getElementById('report-generation-mode').addEventListener('change', function () {
        updateReportSearchPromptVisibility();
        scheduleReportPreview();
    });
    document.getElementById('report-language').addEventListener('change', scheduleReportPreview);
    document.getElementById('report-schedule-enabled').addEventListener('change', scheduleReportPreview);
    document.getElementById('report-schedule-cron').addEventListener('input', scheduleReportPreview);
    document.getElementById('report-time-window').addEventListener('change', scheduleReportPreview);
    document.getElementById('report-start').addEventListener('input', scheduleReportPreview);
    document.getElementById('report-end').addEventListener('input', scheduleReportPreview);
    document.querySelectorAll('#report-fields .report-status-checkbox').forEach(function (input) {
        input.addEventListener('change', scheduleReportPreview);
    });
    document.getElementById('report-include-unknown').addEventListener('change', scheduleReportPreview);
    const addButton = document.getElementById('add-btn');
    if (addButton) addButton.onclick = function () { openEditor(null); };
    document.getElementById('newsletter-enabled').addEventListener('change', updateNewsletterSendStatisticVisibility);
    ['to', 'cc', 'bcc'].forEach(function (kind) {
        const button = document.getElementById(kind === 'to' ? 'add-recipient-btn' : 'add-' + kind + '-recipient-btn');
        if (button) button.onclick = function () {
            const values = recipientValues(kind);
            values.push('');
            renderRecipientInputs(values, kind === 'to' && recipientLocked, kind);
            recipientInputs[kind].list.lastElementChild.querySelector('input').focus();
        };
    });
    document.getElementById('newsletter-send-statistic').addEventListener('click', function () {
        if (!editingId || document.getElementById('newsletter-send-statistic').disabled) return;
        setSendStatisticBusy(true);
        setSendStatisticStatus(t('Sending statistics email...'), 'info');
        requestJson(apiUrl(editingId, '/send-statistic'), {method: 'POST'})
            .then(function (body) {
                const text = body.message || t('Newsletter statistics email sent.');
                setSendStatisticStatus(text, 'success');
                showMessage(text, 'success');
            })
            .catch(function (e) {
                setSendStatisticStatus(e.message, 'danger');
                showMessage(e.message, 'danger');
            })
            .finally(function () {
                setSendStatisticBusy(false);
            });
    });
    document.getElementById('subscription-form').onsubmit = function (event) {
        event.preventDefault();
        if (vendorProductImportBusy) {
            showModalMessage(t('Wait for CSV validation to finish before saving.'), 'warning');
            return;
        }
        showModalMessage('', '');
        let payload = buildSubscriptionPayload();
        const emailSettings = readNewsletterEmailSettings();
        const emailSettingsChanged = JSON.stringify(emailSettings) !== initialNewsletterEmailSettings;
        if (editingId && emailSettingsChanged && JSON.stringify(payload) === initialSubscriptionPayload) {
            payload = {newsletter_profile: {email_settings: emailSettings}};
        } else if (!editingId || emailSettingsChanged) {
            payload.newsletter_profile.email_settings = emailSettings;
        }
        requestJson(editingId ? apiUrl(editingId) : manageSubscriptionsUrl, {method:editingId?'PUT':'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}).then(function(){editorDirty=false;saving=true;modal.hide();showMessage(t('Subscription saved.'),'success');return load();}).catch(function(e){saving=false;showModalMessage(e.message,'danger');});
    };
    requestJson(reviewsUrl).then(function(body){collections=body.data;return load();}).catch(function(e){showMessage(e.message,'danger');});
})();
