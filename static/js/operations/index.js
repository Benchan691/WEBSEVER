(function () {
    const pageConfig = JSON.parse(document.getElementById('page-config').textContent);
    const refreshMs = 20000;
    let templatesLoaded = false;
    let sourceListLoaded = false;
    let newsletterDeliveriesLoaded = false;
    let sourceScrapeCountsLoaded = false;
    let newsletterDeliveryRequest = 0;
    let sourceScrapeCountRequest = 0;
    let selectedScrapeSource = '';
    let newsletterDeliverySearchTimer = null;
    let resettingNewsletterRecords = false;
    let newsletterRowCount = 0;
    const newsletterDeliveryState = { page: 1, pageSize: 50 };
    const editorState = { data: null, currentSource: '', dirty: false, previewToken: 0, commonBound: false };
    const failoverTab = document.getElementById('failover-tab');
    const failoverForm = document.getElementById('failover-form');
    const failoverState = { revision: null, dirty: false, busy: false, stale: false };
    const maintenanceTab = document.getElementById('maintenance-alerts-tab');
    const maintenanceForm = document.getElementById('maintenance-alerts-form');
    const maintenanceRecipients = ['to', 'cc', 'bcc'];
    let maintenanceRevision = null;
    let maintenanceBusy = false;

    function showMessage(text, type) {
        const box = document.getElementById('message');
        box.className = 'alert alert-' + type;
        box.textContent = text;
        box.classList.remove('d-none');
    }

    function clearMessage() {
        document.getElementById('message').classList.add('d-none');
    }

    function escapeHtml(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function formatTime(value, timeZone) {
        if (!value) return '—';

        // MongoDB's extended JSON represents BSON dates as either
        // {$date: "..."} or {$date: {$numberLong: "..."}}. Passing that
        // object directly to Date turns the fallback into "[object Object]".
        let input = value;
        if (typeof value === 'object') {
            const extended = value.$date;
            if (typeof extended === 'string' || typeof extended === 'number') {
                input = extended;
            } else if (extended && typeof extended === 'object' && extended.$numberLong != null) {
                input = Number(extended.$numberLong);
            }
        }

        let date = new Date(input);
        if (Number.isNaN(date.getTime()) && typeof input === 'string') {
            // Rust's BSON formatter uses `YYYY-MM-DD H:MM:SS.sss +HH:MM:SS`.
            // Normalize that form for browsers that only accept ISO-8601.
            const bson = /^(\d{4}-\d{2}-\d{2})\s+(\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)\s+([+-]\d{2}):(\d{2})(?::\d{2})?$/.exec(input);
            if (bson) date = new Date(bson[1] + 'T' + bson[2] + bson[3] + ':' + bson[4]);
        }
        if (Number.isNaN(date.getTime())) {
            const fallback = typeof value === 'string' ? value : JSON.stringify(value);
            return escapeHtml(fallback || '—');
        }
        return escapeHtml(date.toLocaleString(undefined, timeZone ? { timeZone: timeZone } : undefined));
    }

    function requestJson(url, options) {
        const requestOptions = Object.assign({ headers: { Accept: 'application/json' } }, options || {});
        requestOptions.headers = Object.assign({ Accept: 'application/json' }, requestOptions.headers || {});
        return fetch(url, requestOptions).then(function (response) {
            return response.json().then(function (body) {
                if (!response.ok) {
                    throw new Error((body && body.error) || t('Request failed.'));
                }
                return body;
            });
        });
    }

    function renderScheduler(scheduler) {
        const banner = document.getElementById('scheduler-banner');
        const alive = Boolean(scheduler && scheduler.alive);
        banner.className = 'alert mb-4 ' + (alive ? 'alert-success' : 'alert-warning');
        const retention = (scheduler && scheduler.retention) || {};
        const zimbra = (scheduler && scheduler.zimbra) || {};
        const retentionResult = retention.last_result
            ? JSON.stringify(retention.last_result)
            : '—';
        banner.innerHTML =
            '<div class="d-flex flex-wrap justify-content-between gap-2">' +
            '<div><strong>' + t('Scheduler:') + '</strong> ' + (alive ? t('Alive') : t('Stale / not running')) + '</div>' +
            '<div class="small">' + t('Last tick:') + ' ' + formatTime(scheduler && scheduler.last_tick_at) + '</div>' +
            '</div>' +
            '<div class="small mt-2">' +
            t('Host:') + ' ' + escapeHtml((scheduler && scheduler.hostname) || '—') +
            ' · ' + t('PID:') + ' ' + escapeHtml((scheduler && scheduler.pid) != null ? scheduler.pid : '—') +
            ' · ' + t('Retention last run:') + ' ' + formatTime(retention.last_run_at) +
            ' · ' + t('Retention result:') + ' ' + escapeHtml(retentionResult) +
            '</div><div class="small mt-1">' +
            t('Email delivery:') + ' ' + escapeHtml(zimbra.smtp_delivery ? 'SMTP' : t('Disabled')) +
            '</div>';
    }

    function renderReports(rows) {
        const body = document.getElementById('report-rows');
        const empty = document.getElementById('reports-empty');
        body.innerHTML = '';
        if (!rows.length) {
            empty.classList.remove('d-none');
            return;
        }
        empty.classList.add('d-none');
        rows.forEach(function (row) {
            const delivery = row.delivery || {};
            const recipients = Array.isArray(row.emails) && row.emails.length
                ? row.emails.join(', ')
                : row.email;
            const schedule = row.schedule_enabled
                ? escapeHtml(row.cron_expression || '') + ' ' + t('HKT')
                : t('Off');
            const next = row.due
                ? '<span class="badge text-bg-warning">' + t('Due') + '</span> ' + formatTime(row.next_run_at)
                : formatTime(row.next_run_at);
            const deliveryText = delivery.delivery_status
                ? escapeHtml(delivery.delivery_status) + ' / ' + escapeHtml(delivery.status || '—')
                : '—';
            const tr = document.createElement('tr');
            tr.innerHTML =
                '<td><div class="fw-semibold">' + escapeHtml(row.username || row.email) + '</div>' +
                '<div class="small text-muted">' + escapeHtml(recipients || '') + '</div>' +
                '<div class="small text-muted">' + escapeHtml(row.organization || '') + '</div>' +
                '<div class="small">' + escapeHtml(row.delivery_mode || 'individual') + '</div>' +
                '<div class="small">' + (row.enabled ? t('Enabled') : t('Disabled')) +
                ' · ' + escapeHtml(row.generation_mode || '') + '</div></td>' +
                '<td>' + schedule + '</td>' +
                '<td>' + next +
                (row.schedule_claim_owner
                    ? '<div class="small text-muted">' + t('Claim:') + ' ' + escapeHtml(row.schedule_claim_owner) + '</div>'
                    : '') +
                '</td>' +
                '<td>' + formatTime(row.last_run_at) +
                (row.last_job_id
                    ? '<div class="small text-muted">' + t('Job') + ' ' + escapeHtml(row.last_job_id) + '</div>'
                    : '') +
                (row.last_match_count != null
                    ? '<div class="small text-muted">' + t('Matches') + ' ' + escapeHtml(row.last_match_count) + '</div>'
                    : '') +
                '</td>' +
                '<td>' + deliveryText +
                (delivery.delivery_error
                    ? '<div class="small text-danger">' + escapeHtml(delivery.delivery_error) + '</div>'
                    : '') +
                '</td>' +
                '<td class="small text-danger">' + escapeHtml(row.last_error || '—') + '</td>';
            body.appendChild(tr);
        });
    }

    function renderNewsletters(rows) {
        newsletterRowCount = rows.length;
        document.getElementById('reset-all-newsletter-records').disabled = resettingNewsletterRecords || !rows.length;
        const body = document.getElementById('newsletter-rows');
        const empty = document.getElementById('newsletters-empty');
        body.innerHTML = '';
        if (!rows.length) {
            empty.classList.remove('d-none');
            return;
        }
        empty.classList.add('d-none');
        rows.forEach(function (row) {
            const tr = document.createElement('tr');
            const recipients = Array.isArray(row.emails) && row.emails.length
                ? row.emails.join(', ')
                : row.email;
            tr.innerHTML =
                '<td><div class="fw-semibold">' + escapeHtml(row.username || row.email) + '</div>' +
                '<div class="small text-muted">' + escapeHtml(recipients || '') + '</div>' +
                '<div class="small text-muted">' + escapeHtml(row.organization || '') + '</div>' +
                '<div class="small">' + escapeHtml(row.delivery_mode || 'individual') + '</div></td>' +
                '<td>' + (row.enabled ? t('Yes') : t('No')) + '</td>' +
                '<td class="small">' + escapeHtml(row.delivery_cursor || '—') +
                (row.last_error
                    ? '<div class="text-danger mt-1">' + escapeHtml(row.last_error) + '</div>' +
                      '<div class="text-muted">' + formatTime(row.last_error_at) + '</div>'
                    : (row.last_success_at
                        ? '<div class="text-success mt-1">' + t('Last successful delivery:') + ' ' + formatTime(row.last_success_at) + '</div>'
                        : '')) + '</td>' +
                '<td class="small">' + formatTime(row.records_since, 'Asia/Hong_Kong') + '</td>' +
                '<td>' + escapeHtml(row.total_delivered != null ? row.total_delivered : 0) + '</td>';
            const latestCell = document.createElement('td');
            latestCell.className = 'small operations-latest-email';
            const actionCell = document.createElement('td');
            actionCell.className = 'text-end';
            const latest = row.latest_delivery;
            if (!latest) {
                latestCell.innerHTML = '<span class="text-muted">' + t('No emails in this period') + '</span>';
            } else {
                latestCell.innerHTML =
                    '<div class="fw-semibold text-truncate" title="' + escapeHtml(latest.title || latest.source_collection || '') + '">' +
                    escapeHtml(latest.title || latest.source_collection || latest.selection_id || t('Newsletter')) + '</div>' +
                    '<div class="text-muted">' + formatTime(latest.sent_at) + '</div>' +
                    '<div class="text-muted text-truncate" title="' + escapeHtml(latest.email || '') + '">' +
                    escapeHtml(latest.email || '') + '</div>';
                if (latest.preview_url) {
                    const button = document.createElement('button');
                    button.type = 'button';
                    button.className = 'btn btn-outline-primary btn-sm';
                    button.innerHTML = '<i class="bi bi-eye me-1" aria-hidden="true"></i>' + escapeHtml(t('View'));
                    button.addEventListener('click', function () {
                        openNewsletterPreview(latest, row);
                    });
                    actionCell.appendChild(button);
                }
            }
            if (row.subscription_id) {
                const reset = document.createElement('button');
                reset.type = 'button';
                reset.className = 'btn btn-outline-secondary btn-sm ms-2';
                reset.dataset.newsletterReset = row.subscription_id;
                reset.textContent = t('Reset records');
                reset.setAttribute('aria-label', t('Reset records for {name}', {name: row.username || row.email || ''}));
                reset.disabled = resettingNewsletterRecords;
                reset.addEventListener('click', function () {
                    resetNewsletterRecords({subscription_id: row.subscription_id});
                });
                actionCell.appendChild(reset);
            }
            tr.append(latestCell, actionCell);
            body.appendChild(tr);
        });
    }

    function renderNewsletterRecordSchedule(settings) {
        const schedule = document.getElementById('newsletter-records-schedule');
        schedule.textContent = settings.monthly_reset_enabled
            ? t('Resets on the first day of each month at 00:00 (Hong Kong time).')
            : t('Automatic monthly reset is off.');
    }

    function hktDateString(date) {
        const parts = new Intl.DateTimeFormat('en-CA', {
            timeZone: 'Asia/Hong_Kong',
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
        }).formatToParts(date);
        const values = {};
        parts.forEach(function (part) {
            if (part.type !== 'literal') values[part.type] = part.value;
        });
        return values.year + '-' + values.month + '-' + values.day;
    }

    function moveIsoDate(value, days) {
        const date = new Date(value + 'T00:00:00Z');
        date.setUTCDate(date.getUTCDate() + days);
        return date.toISOString().slice(0, 10);
    }

    function setNewsletterDeliveryRange(days) {
        const from = document.getElementById('delivery-from');
        const to = document.getElementById('delivery-to');
        if (days == null) {
            from.value = '';
            to.value = '';
        } else {
            const today = hktDateString(new Date());
            to.value = today;
            from.value = moveIsoDate(today, -(days - 1));
        }
        document.querySelectorAll('[data-delivery-range]').forEach(function (button) {
            button.classList.toggle('active', button.dataset.deliveryRange === (days == null ? 'all' : String(days)));
        });
        newsletterDeliveryState.page = 1;
        loadNewsletterDeliveries();
    }

    function newsletterDeliveryUrl() {
        const params = new URLSearchParams();
        const search = document.getElementById('delivery-search').value.trim();
        const from = document.getElementById('delivery-from').value;
        const to = document.getElementById('delivery-to').value;
        const source = document.getElementById('delivery-source').value;
        const change = document.getElementById('delivery-change').value;
        if (search) params.set('q', search);
        if (from) params.set('from', from);
        if (to) params.set('to', to);
        if (source) params.set('source', source);
        if (change) params.set('change', change);
        params.set('page', String(newsletterDeliveryState.page));
        params.set('page_size', String(newsletterDeliveryState.pageSize));
        return pageConfig.deliveriesUrl + '?' + params.toString();
    }

    function renderNewsletterDeliverySources(sources) {
        const select = document.getElementById('delivery-source');
        const selected = select.value;
        while (select.options.length > 1) select.remove(1);
        (sources || []).forEach(function (source) {
            const option = document.createElement('option');
            option.value = source.id || '';
            option.textContent = source.label || source.id || '';
            select.appendChild(option);
        });
        select.value = selected;
        if (select.value !== selected) select.value = '';
    }

    function renderNewsletterDeliveryHistory(body) {
        const rows = Array.isArray(body.data) ? body.data : [];
        const pagination = body.pagination || {};
        const summary = body.summary || {};
        const total = Number(pagination.total || summary.total || 0);
        document.getElementById('delivery-total').textContent = String(total);
        document.getElementById('delivery-recipients').textContent = String(
            new Set(rows.map(function (row) { return row.recipient || ''; }).filter(Boolean)).size
        );
        document.getElementById('delivery-latest').innerHTML = summary.latest_sent_at
            ? formatTime(summary.latest_sent_at, 'Asia/Hong_Kong') + ' HKT'
            : '—';

        const table = document.getElementById('delivery-rows');
        const empty = document.getElementById('delivery-empty');
        table.innerHTML = '';
        empty.classList.toggle('d-none', rows.length !== 0);
        rows.forEach(function (row) {
            const tr = document.createElement('tr');
            const account = row.account || row.recipient || row.subscription_id || '—';
            const subject = row.subject || row.title || t('Newsletter');
            const title = row.title || '';
            const source = row.source_label || row.source || '—';
            const type = row.is_update ? t('Updated email') : t('New email');
            tr.innerHTML =
                '<td class=\"small text-nowrap\">' + formatTime(row.sent_at, 'Asia/Hong_Kong') + '</td>' +
                '<td><div class=\"fw-semibold\">' + escapeHtml(account) + '</div>' +
                (row.organization && row.organization !== account
                    ? '<div class=\"small text-muted\">' + escapeHtml(row.organization) + '</div>'
                    : '') + '</td>' +
                '<td class=\"small\">' + escapeHtml(row.recipient || '—') + '</td>' +
                '<td><div class=\"fw-semibold\">' + escapeHtml(subject) + '</div>' +
                (title && title !== subject
                    ? '<div class=\"small text-muted\">' + escapeHtml(title) + '</div>'
                    : '') + '</td>' +
                '<td>' + escapeHtml(source) + '</td>' +
                '<td><span class=\"badge ' + (row.is_update ? 'text-bg-info' : 'text-bg-success') + '\">' +
                    escapeHtml(type) + '</span></td>';
            const action = document.createElement('td');
            action.className = 'text-end';
            if (row.preview_url) {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'btn btn-outline-primary btn-sm text-nowrap';
                button.innerHTML = '<i class=\"bi bi-eye me-1\" aria-hidden=\"true\"></i>' + escapeHtml(t('View'));
                button.addEventListener('click', function () {
                    openNewsletterPreview({
                        title: subject,
                        email: row.recipient || '',
                        preview_url: row.preview_url,
                    }, {username: account, email: row.recipient || ''});
                });
                action.appendChild(button);
            } else {
                action.textContent = '—';
                action.classList.add('text-muted');
            }
            tr.appendChild(action);
            table.appendChild(tr);
        });

        const currentPage = Number(pagination.page || newsletterDeliveryState.page);
        const pageSize = Number(pagination.page_size || newsletterDeliveryState.pageSize);
        const start = total === 0 ? 0 : ((currentPage - 1) * pageSize + 1);
        const end = Math.min(currentPage * pageSize, total);
        document.getElementById('delivery-page-summary').textContent = t(
            'Showing {start}–{end} of {total}',
            {start: start, end: end, total: total}
        );
        document.getElementById('delivery-prev').disabled = !pagination.has_previous;
        document.getElementById('delivery-next').disabled = !pagination.has_next;
        newsletterDeliveryState.page = currentPage;
        renderNewsletterDeliverySources(body.sources || []);
    }

    function loadNewsletterDeliveries() {
        const requestId = ++newsletterDeliveryRequest;
        const loading = document.getElementById('delivery-history-loading');
        const error = document.getElementById('delivery-history-error');
        loading.classList.remove('d-none');
        error.classList.add('d-none');
        return requestJson(newsletterDeliveryUrl())
            .then(function (body) {
                if (requestId !== newsletterDeliveryRequest) return;
                renderNewsletterDeliveryHistory(body);
                newsletterDeliveriesLoaded = true;
            })
            .catch(function (requestError) {
                if (requestId !== newsletterDeliveryRequest) return;
                error.textContent = requestError.message || t('Unable to load newsletter deliveries.');
                error.classList.remove('d-none');
                newsletterDeliveriesLoaded = false;
            })
            .finally(function () {
                if (requestId === newsletterDeliveryRequest) loading.classList.add('d-none');
            });
    }

    function renderSelectedScrapeCount(sources, dateHkt) {
        const selected = sources.find(function (source) {
            return source.id === selectedScrapeSource;
        });
        document.getElementById('source-scrape-count').textContent = selected
            ? Number(selected.count || 0).toLocaleString()
            : '—';
        document.getElementById('source-scrape-selected-label').textContent = selected
            ? selected.label || selected.id
            : t('Choose a source to see its count.');
        document.getElementById('source-scrape-date').textContent = dateHkt
            ? t('HKT date: {date}', {date: dateHkt})
            : '';
    }

    function renderSourceScrapeCounts(body) {
        const list = document.getElementById('source-scrape-list');
        const sources = Array.isArray(body.sources) ? body.sources : [];
        list.replaceChildren();
        if (!sources.some(function (source) { return source.id === selectedScrapeSource; })) {
            selectedScrapeSource = '';
        }
        if (!sources.length) {
            const empty = document.createElement('div');
            empty.className = 'small text-muted p-2';
            empty.textContent = t('No sources are available.');
            list.appendChild(empty);
        } else {
            sources.forEach(function (source, index) {
                const label = document.createElement('label');
                label.className = 'operations-scrape-source-option';
                const radio = document.createElement('input');
                radio.type = 'radio';
                radio.name = 'source-scrape-provider';
                radio.id = 'source-scrape-provider-' + index;
                radio.value = source.id;
                radio.checked = source.id === selectedScrapeSource;
                label.classList.toggle('is-selected', radio.checked);
                radio.addEventListener('change', function () {
                    if (!radio.checked) return;
                    selectedScrapeSource = source.id;
                    list.querySelectorAll('.operations-scrape-source-option').forEach(function (option) {
                        option.classList.toggle('is-selected', option.querySelector('input').checked);
                    });
                    renderSelectedScrapeCount(sources, body.date_hkt);
                });
                const name = document.createElement('span');
                name.textContent = source.label || source.id;
                label.append(radio, name);
                list.appendChild(label);
            });
        }
        renderSelectedScrapeCount(sources, body.date_hkt);
        document.getElementById('source-scrape-updated').textContent = body.refreshed_at
            ? t('Last refreshed (HKT): {time}', {time: formatTime(body.refreshed_at, 'Asia/Hong_Kong')})
            : '';
    }

    function loadSourceScrapeCounts() {
        const requestId = ++sourceScrapeCountRequest;
        const loading = document.getElementById('source-scrape-loading');
        const error = document.getElementById('source-scrape-error');
        loading.classList.remove('d-none');
        error.classList.add('d-none');
        return requestJson(pageConfig.sourceScrapeCountsUrl)
            .then(function (body) {
                if (requestId !== sourceScrapeCountRequest) return;
                renderSourceScrapeCounts(body);
                sourceScrapeCountsLoaded = true;
            })
            .catch(function (requestError) {
                if (requestId !== sourceScrapeCountRequest) return;
                error.textContent = requestError.message || t('Unable to load today’s source counts.');
                error.classList.remove('d-none');
                sourceScrapeCountsLoaded = false;
            })
            .finally(function () {
                if (requestId === sourceScrapeCountRequest) loading.classList.add('d-none');
            });
    }

    function clearNewsletterDeliveryFilters() {
        document.getElementById('delivery-search').value = '';
        document.getElementById('delivery-from').value = '';
        document.getElementById('delivery-to').value = '';
        document.getElementById('delivery-source').value = '';
        document.getElementById('delivery-change').value = '';
        setNewsletterDeliveryRange(null);
    }

    function setNewsletterRecordResetBusy(busy) {
        resettingNewsletterRecords = busy;
        document.getElementById('reset-all-newsletter-records').disabled = busy || !newsletterRowCount;
        document.querySelectorAll('[data-newsletter-reset]').forEach(function (button) {
            button.disabled = busy;
        });
    }

    function resetNewsletterRecords(scope) {
        if (resettingNewsletterRecords) return;
        clearMessage();
        setNewsletterRecordResetBusy(true);
        requestJson(pageConfig.resetNewsletterRecordsUrl, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(scope)
        }).then(function () {
            return loadHealth(true).then(function () {
                showMessage(t('Newsletter records reset. Email delivery is unchanged.'), 'success');
            });
        }).catch(function (error) {
            showMessage(error.message || t('Unable to reset newsletter records.'), 'danger');
        }).finally(function () {
            setNewsletterRecordResetBusy(false);
        });
    }

    function openNewsletterPreview(delivery, row) {
        const modalElement = document.getElementById('newsletter-email-modal');
        const frame = document.getElementById('newsletter-email-frame');
        const loading = document.getElementById('newsletter-email-preview-loading');
        const error = document.getElementById('newsletter-email-preview-error');
        document.getElementById('newsletter-email-modal-title').textContent =
            delivery.title || t('Latest newsletter');
        document.getElementById('newsletter-email-modal-recipient').textContent =
            row.username || delivery.email || row.email || '';
        loadReviewEmailPreview({frame: frame, loading: loading, error: error, url: delivery.preview_url});
        bootstrap.Modal.getOrCreateInstance(modalElement).show();
    }

    function setupNewsletterPreview() {
        const modalElement = document.getElementById('newsletter-email-modal');
        const frame = document.getElementById('newsletter-email-frame');
        const loading = document.getElementById('newsletter-email-preview-loading');
        const error = document.getElementById('newsletter-email-preview-error');
        modalElement.addEventListener('hidden.bs.modal', function () {
            clearReviewEmailPreview(frame, loading, error);
            document.getElementById('newsletter-email-modal-recipient').textContent = '';
        });
    }

    function renderSourceUrls(rows) {
        const body = document.getElementById('source-list-rows');
        const empty = document.getElementById('source-list-empty');
        body.replaceChildren();
        let rendered = 0;
        (rows || []).forEach(function (row) {
            const url = typeof row.url === 'string' ? row.url.trim() : '';
            if (!url) return;
            let parsed;
            try {
                parsed = new URL(url);
            } catch (error) {
                return;
            }
            if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname) return;
            const tr = document.createElement('tr');
            const collection = document.createElement('td');
            collection.textContent = row.collection || '—';
            const linkCell = document.createElement('td');
            const link = document.createElement('a');
            link.href = parsed.href;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            link.textContent = parsed.href;
            linkCell.appendChild(link);
            tr.append(collection, linkCell);
            body.appendChild(tr);
            rendered += 1;
        });
        empty.classList.toggle('d-none', rendered !== 0);
    }

    function currentRow() {
        return (editorState.data.sources || []).find(function (row) {
            return row.source_collection === editorState.currentSource;
        }) || null;
    }

    function setSaveState(text, className) {
        const state = document.getElementById('template-save-state');
        state.textContent = text || '';
        state.className = 'small ' + (className || 'text-muted');
    }

    function markEditorDirty() {
        editorState.dirty = true;
        setSaveState(t('Unsaved changes'), 'text-warning');
        updatePreview();
    }

    function renderSourceList() {
        const list = document.getElementById('template-source-list');
        list.replaceChildren();
        const groups = [['advisory', 'Security advisories'], ['news', 'Cybersecurity news']];
        for (const [category, title] of groups) {
            const rows = (editorState.data.sources || []).filter(row => (row.category || 'advisory') === category);
            if (!rows.length) continue;
            const heading = document.createElement('h3');
            heading.className = 'small fw-semibold text-muted mb-0 mt-2';
            heading.textContent = t(title);
            list.append(heading);
            for (const row of rows) {
                const button = document.createElement('button');
                button.type = 'button';
                button.className = 'template-source-item' + (row.source_collection === editorState.currentSource ? ' is-active' : '');
                button.innerHTML =
                    '<span class="template-source-dot"><i class="bi bi-collection"></i></span>' +
                    '<span class="flex-grow-1 text-start"><span class="d-block fw-semibold">' + escapeHtml(row.label || row.source_collection) + '</span>' +
                    '<span class="small text-muted">' + (row.selection_id ? t('{count} fields selected', {count: row.fields.length}) : t('No recent record')) + '</span></span>' +
                    '<i class="bi bi-chevron-right small text-muted"></i>';
                button.addEventListener('click', function () {
                    editorState.currentSource = row.source_collection;
                    renderSourceList();
                    renderFieldEditor();
                    updatePreview();
                });
                list.append(button);
            }
        }
    }

    function renderFieldEditor() {
        const row = currentRow();
        const available = document.getElementById('template-available-fields');
        const selected = document.getElementById('template-selected-fields');
        available.replaceChildren();
        selected.replaceChildren();
        if (!row) return;
        document.getElementById('template-source-title').textContent = row.label || row.source_collection;
        document.getElementById('template-source-meta').textContent = row.source_timestamp
            ? t('Previewing newest record from {time}', {time: formatTime(row.source_timestamp)})
            : t('There is no recent record for this source yet.');
        document.getElementById('template-field-count').textContent = t('{count} selected', {count: row.fields.length});
        const catalog = row.field_catalog || editorState.data.field_catalog || [];
        catalog.filter(function (field) { return row.fields.indexOf(field.id) === -1; }).forEach(function (field) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'template-field-option';
            button.innerHTML = '<span><span class="d-block fw-semibold">' + escapeHtml(field.label) + '</span>' +
                '<span class="small text-muted">' + escapeHtml(field.description) + '</span></span>' +
                '<i class="bi bi-plus-circle text-primary"></i>';
            button.addEventListener('click', function () {
                row.fields.push(field.id);
                renderFieldEditor();
                renderSourceList();
                markEditorDirty();
            });
            available.appendChild(button);
        });
        if (!available.children.length) {
            available.innerHTML = '<div class="template-list-empty"><i class="bi bi-check2-circle"></i><span>' + t('All available fields are in the email.') + '</span></div>';
        }
        row.fields.forEach(function (fieldId, index) {
            const field = catalog.find(function (item) { return item.id === fieldId; }) || {id: fieldId, label: fieldId, description: ''};
            const item = document.createElement('div');
            item.className = 'template-selected-item';
            item.innerHTML = '<span class="template-drag-handle"><i class="bi bi-grip-vertical"></i></span>' +
                '<span class="flex-grow-1"><span class="d-block fw-semibold">' + escapeHtml(field.label) + '</span>' +
                '<span class="small text-muted">' + escapeHtml(field.description) + '</span></span>' +
                '<span class="template-order-actions">' +
                '<button type="button" class="btn btn-sm btn-light" data-move="up" title="' + t('Move up') + '" ' + (index === 0 ? 'disabled' : '') + '><i class="bi bi-arrow-up"></i></button>' +
                '<button type="button" class="btn btn-sm btn-light" data-move="down" title="' + t('Move down') + '" ' + (index === row.fields.length - 1 ? 'disabled' : '') + '><i class="bi bi-arrow-down"></i></button>' +
                '<button type="button" class="btn btn-sm btn-light text-danger" data-move="remove" title="' + t('Remove') + '"><i class="bi bi-x-lg"></i></button>' +
                '</span>';
            item.querySelectorAll('[data-move]').forEach(function (button) {
                button.addEventListener('click', function () {
                    const action = button.dataset.move;
                    if (action === 'remove') row.fields.splice(index, 1);
                    if (action === 'up' && index > 0) [row.fields[index - 1], row.fields[index]] = [row.fields[index], row.fields[index - 1]];
                    if (action === 'down' && index < row.fields.length - 1) [row.fields[index + 1], row.fields[index]] = [row.fields[index], row.fields[index + 1]];
                    renderFieldEditor();
                    renderSourceList();
                    markEditorDirty();
                });
            });
            selected.appendChild(item);
        });
        if (!selected.children.length) {
            selected.innerHTML = '<div class="template-list-empty"><i class="bi bi-layout-text-sidebar-reverse"></i><span>' + t('Add fields from the left to build the email.') + '</span></div>';
        }
    }

    function syncCommonSettings() {
        editorState.data.common.subject = document.getElementById('template-subject').value.trim();
        editorState.data.common.extra = document.getElementById('template-extra').value;
        editorState.data.common.footer = document.getElementById('template-footer').value;
    }

    function editorConfig() {
        syncCommonSettings();
        return {
            common: editorState.data.common,
            sources: (editorState.data.sources || []).reduce(function (result, row) {
                result[row.source_collection] = {fields: row.fields};
                return result;
            }, {}),
        };
    }

    function updatePreview() {
        const token = ++editorState.previewToken;
        const row = currentRow();
        const frame = document.getElementById('template-editor-preview');
        const empty = document.getElementById('template-preview-empty');
        const subject = document.getElementById('template-preview-subject');
        if (!row || !row.selection_id) {
            frame.classList.add('d-none');
            frame.removeAttribute('srcdoc');
            empty.classList.remove('d-none');
            subject.textContent = '';
            return;
        }
        frame.classList.remove('d-none');
        empty.classList.add('d-none');
        requestJson(pageConfig.editorPreviewUrl, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                source_collection: row.source_collection,
                selection_id: row.selection_id,
                config: editorConfig(),
            }),
        }).then(function (body) {
            if (token !== editorState.previewToken) return;
            frame.srcdoc = body.html || '';
            subject.textContent = body.subject ? t('Subject: {subject}', {subject: body.subject}) : '';
        }).catch(function (error) {
            if (token !== editorState.previewToken) return;
            frame.removeAttribute('srcdoc');
            subject.textContent = '';
            showMessage(error.message || t('Unable to render generated newsletter.'), 'danger');
        });
    }

    function renderEditor(data) {
        editorState.data = data || {common: {}, sources: [], field_catalog: []};
        editorState.data.common = editorState.data.common || {};
        document.getElementById('template-subject').value = editorState.data.common.subject || '';
        document.getElementById('template-extra').value = editorState.data.common.extra || '';
        document.getElementById('template-footer').value = editorState.data.common.footer || '';
        editorState.currentSource = (editorState.data.sources[0] || {}).source_collection || '';
        document.getElementById('template-editor').classList.remove('d-none');
        renderSourceList();
        renderFieldEditor();
        updatePreview();
        setSaveState(t('All changes saved'), 'text-success');
        if (!editorState.commonBound) {
            ['template-subject', 'template-extra', 'template-footer'].forEach(function (id) {
                document.getElementById(id).addEventListener('input', markEditorDirty);
            });
            editorState.commonBound = true;
        }
    }

    function saveEditor() {
        const button = document.getElementById('save-template-btn');
        button.disabled = true;
        setSaveState(t('Saving...'), 'text-muted');
        requestJson(pageConfig.editorUrl, {
            method: 'PUT',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(editorConfig()),
        }).then(function (body) {
            editorState.data.common = body.data.common;
            editorState.dirty = false;
            setSaveState(t('All changes saved'), 'text-success');
            showMessage(t('Email template saved.'), 'success');
        }).catch(function (error) {
            editorState.dirty = true;
            setSaveState(t('Could not save'), 'text-danger');
            showMessage(error.message || t('Unable to save email templates.'), 'danger');
        }).finally(function () {
            button.disabled = false;
        });
    }

    function renderTemplates(data) {
        const empty = document.getElementById('templates-empty');
        empty.classList.toggle('d-none', (data.sources || []).length !== 0);
        if (data.sources && data.sources.length) renderEditor(data);
    }

    function loadHealth(propagateError) {
        return requestJson(pageConfig.healthUrl)
            .then(function (body) {
                clearMessage();
                renderScheduler(body.scheduler || {});
                renderReports(body.reports || []);
                renderNewsletters(body.newsletters || []);
                renderNewsletterRecordSchedule(body.newsletter_records || {});
            })
            .catch(function (error) {
                showMessage(error.message || t('Unable to load scheduler health.'), 'danger');
                if (propagateError === true) throw error;
            });
    }

    function loadTemplates() {
        const loading = document.getElementById('templates-loading');
        loading.classList.remove('d-none');
        return requestJson(pageConfig.editorUrl)
            .then(function (body) {
                clearMessage();
                renderTemplates(body.data || []);
                templatesLoaded = true;
            })
            .catch(function (error) {
                showMessage(error.message || t('Unable to load email templates.'), 'danger');
            })
            .finally(function () {
                loading.classList.add('d-none');
        });
    }

    function loadSourceList() {
        const loading = document.getElementById('source-list-loading');
        loading.classList.remove('d-none');
        return requestJson(pageConfig.sourceListUrl)
            .then(function (body) {
                clearMessage();
                renderSourceUrls(body.data || []);
                sourceListLoaded = true;
            })
            .catch(function (error) {
                showMessage(error.message || t('Unable to load source URLs.'), 'danger');
            })
            .finally(function () {
                loading.classList.add('d-none');
            });
    }

    function setFailoverMessage(message, style) {
        const container = document.getElementById('failover-message');
        container.className = 'small mt-3 mb-0 text-' + style;
        container.textContent = message;
    }

    function renderFailover(data, reloadPolicy) {
        document.getElementById('failover-host').textContent = data.active_host || '—';
        document.getElementById('failover-replication').textContent = data.replication || '—';
        document.getElementById('failover-check').textContent = formatTime(data.last_check, 'Asia/Hong_Kong');
        document.getElementById('failover-isolation').textContent = data.isolation || '—';

        const rows = document.getElementById('failover-alerts');
        rows.replaceChildren();
        (data.alerts || []).forEach(function (alert) {
            const row = document.createElement('li');
            row.className = 'list-group-item';
            const time = document.createElement('time');
            time.dateTime = alert.at;
            time.className = 'me-3 text-muted small';
            time.textContent = formatTime(alert.at, 'Asia/Hong_Kong');
            row.append(time, document.createTextNode(alert.message));
            rows.appendChild(row);
        });
        document.getElementById('failover-alert-empty').classList.toggle('d-none', rows.children.length > 0);

        if (reloadPolicy || !failoverState.dirty) {
            document.getElementById('failover-mode').value = data.settings.mode;
            document.getElementById('failover-threshold').value = data.settings.failure_threshold;
            failoverState.revision = data.settings.revision;
            failoverState.dirty = false;
        }
    }

    function setFailoverFields() {
        document.getElementById('failover-fields').disabled = failoverState.busy
            || failoverState.stale || failoverState.revision === null;
    }

    async function loadFailover(reloadPolicy) {
        if (failoverState.busy) return;
        failoverState.busy = true;
        try {
            const data = await requestJson(failoverForm.dataset.url, { cache: 'no-store' });
            const recovered = failoverState.stale;
            renderFailover(data, reloadPolicy);
            failoverState.stale = false;
            if (reloadPolicy || recovered) setFailoverMessage('', 'muted');
        } catch (error) {
            failoverState.stale = true;
            setFailoverMessage(error.message || t('Unable to load standby status.'), 'danger');
        } finally {
            failoverState.busy = false;
            setFailoverFields();
        }
    }

    async function saveFailover(event) {
        event.preventDefault();
        if (failoverState.busy || failoverState.stale || failoverState.revision === null) return;
        failoverState.busy = true;
        setFailoverFields();
        try {
            const data = await requestJson(failoverForm.dataset.url, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    mode: document.getElementById('failover-mode').value,
                    failure_threshold: document.getElementById('failover-threshold').valueAsNumber,
                    revision: failoverState.revision,
                }),
            });
            renderFailover(data, true);
            setFailoverMessage(t('Failover policy saved on the standby.'), 'success');
        } catch (error) {
            setFailoverMessage(error.message || t('Unable to save failover policy.'), 'danger');
        } finally {
            failoverState.busy = false;
            setFailoverFields();
        }
    }

    function showMaintenanceMessage(message, style) {
        const container = document.getElementById('maintenance-alerts-message');
        container.className = 'small mt-3 mb-0 text-' + style;
        container.textContent = message;
    }

    function renderMaintenanceSettings(settings) {
        maintenanceRevision = settings.revision;
        document.getElementById('maintenance-alerts-enabled').checked = settings.enabled;
        maintenanceRecipients.forEach(function (kind) {
            document.getElementById('maintenance-alerts-' + kind).value = settings[kind].join('\n');
        });
    }

    async function updateMaintenanceSettings(input) {
        if (maintenanceBusy) return;
        maintenanceBusy = true;
        const fields = document.getElementById('maintenance-alerts-fields');
        fields.disabled = true;
        showMaintenanceMessage('', 'muted');
        try {
            const options = input ? {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(input),
            } : { cache: 'no-store' };
            renderMaintenanceSettings(await requestJson(maintenanceForm.dataset.url, options));
            if (input) showMaintenanceMessage(t('Alert settings saved.'), 'success');
        } catch (error) {
            if (!input) maintenanceRevision = null;
            showMaintenanceMessage(error.message || t('Unable to access maintenance alert settings.'), 'danger');
        } finally {
            maintenanceBusy = false;
            fields.disabled = maintenanceRevision === null;
        }
    }

    document.getElementById('templates-tab').addEventListener('shown.bs.tab', function () {
        if (!templatesLoaded) loadTemplates();
    });
    document.getElementById('health-tab').addEventListener('shown.bs.tab', function () {
        if (!sourceListLoaded) loadSourceList();
    });
    document.getElementById('newsletter-records-tab').addEventListener('shown.bs.tab', function () {
        if (!newsletterDeliveriesLoaded) loadNewsletterDeliveries();
        if (!sourceScrapeCountsLoaded) loadSourceScrapeCounts();
    });
    document.getElementById('refresh-btn').addEventListener('click', function () {
        if (failoverTab && failoverTab.classList.contains('active')) {
            loadFailover(true);
        } else if (maintenanceTab && maintenanceTab.classList.contains('active')) {
            updateMaintenanceSettings();
        } else if (document.getElementById('templates-tab').classList.contains('active')) {
            loadTemplates();
        } else if (document.getElementById('newsletter-records-tab').classList.contains('active')) {
            loadNewsletterDeliveries();
            loadSourceScrapeCounts();
            loadHealth();
        } else if (document.getElementById('health-tab').classList.contains('active')) {
            loadHealth();
            loadSourceList();
        } else {
            loadHealth();
        }
    });
    document.getElementById('delivery-search').addEventListener('input', function () {
        clearTimeout(newsletterDeliverySearchTimer);
        newsletterDeliverySearchTimer = setTimeout(function () {
            newsletterDeliveryState.page = 1;
            loadNewsletterDeliveries();
        }, 250);
    });
    ['delivery-from', 'delivery-to', 'delivery-source', 'delivery-change'].forEach(function (id) {
        document.getElementById(id).addEventListener('change', function () {
            document.querySelectorAll('[data-delivery-range]').forEach(function (button) {
                button.classList.remove('active');
            });
            newsletterDeliveryState.page = 1;
            loadNewsletterDeliveries();
        });
    });
    document.querySelectorAll('[data-delivery-range]').forEach(function (button) {
        button.addEventListener('click', function () {
            const range = button.dataset.deliveryRange;
            setNewsletterDeliveryRange(range === 'all' ? null : Number(range));
        });
    });
    document.getElementById('delivery-clear-filters').addEventListener('click', clearNewsletterDeliveryFilters);
    document.getElementById('delivery-prev').addEventListener('click', function () {
        if (newsletterDeliveryState.page > 1) {
            newsletterDeliveryState.page -= 1;
            loadNewsletterDeliveries();
        }
    });
    document.getElementById('delivery-next').addEventListener('click', function () {
        newsletterDeliveryState.page += 1;
        loadNewsletterDeliveries();
    });
    document.getElementById('save-template-btn').addEventListener('click', saveEditor);
    document.getElementById('reset-all-newsletter-records').addEventListener('click', function () {
        resetNewsletterRecords({all: true});
    });
    setupNewsletterPreview();
    if (failoverTab) {
        failoverTab.addEventListener('shown.bs.tab', function () { loadFailover(false); });
        failoverForm.addEventListener('input', function () { failoverState.dirty = true; });
        failoverForm.addEventListener('submit', saveFailover);
        setInterval(function () {
            if (failoverTab.classList.contains('active')) loadFailover(false);
        }, refreshMs);
    }
    if (maintenanceTab) {
        maintenanceTab.addEventListener('shown.bs.tab', function () {
            if (maintenanceRevision === null) updateMaintenanceSettings();
        });
        maintenanceForm.addEventListener('submit', function (event) {
            event.preventDefault();
            if (maintenanceRevision === null) return;
            const input = {
                revision: maintenanceRevision,
                enabled: document.getElementById('maintenance-alerts-enabled').checked,
            };
            maintenanceRecipients.forEach(function (kind) {
                input[kind] = document.getElementById('maintenance-alerts-' + kind).value
                    .split(/[,\n]/).map(function (value) { return value.trim(); }).filter(Boolean);
            });
            updateMaintenanceSettings(input);
        });
    }
    loadHealth();
    loadSourceList();
    setInterval(loadHealth, refreshMs);
})();
