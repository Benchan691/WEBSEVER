(function () {
    const {
        jobsUrl,
        cancelUrlTemplate,
        deleteUrlTemplate,
        logsUrlTemplate,
        translationsUrlTemplate,
    } = JSON.parse(document.getElementById('page-config').textContent);
    const rows = document.getElementById('job-rows');
    const empty = document.getElementById('empty');
    const message = document.getElementById('message');
    const previewModal = new bootstrap.Modal(document.getElementById('preview-modal'));
    const logModalElement = document.getElementById('log-modal');
    const logModal = new bootstrap.Modal(logModalElement);
    const logProgress = document.getElementById('log-progress');
    const logDetail = document.getElementById('log-detail');
    const logContent = document.getElementById('log-content');
    const logTime = new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Hong_Kong',
        dateStyle: 'medium',
        timeStyle: 'medium',
    });
    let openLog = null;
    const translateModal = new bootstrap.Modal(document.getElementById('translate-modal'));
    const translateLanguage = document.getElementById('translate-language');
    const translateStatus = document.getElementById('translate-status');
    const translateConfirmButton = document.getElementById('translate-confirm-btn');
    let pollTimer = null;
    let selectedTranslateJob = null;

    function showMessage(text, kind) {
        message.textContent = text;
        message.className = 'alert alert-' + kind;
    }
    function languageName(code) {
        return { en: t('English'), zh: t('Traditional Chinese'), ch: t('Simplified Chinese') }[code] || code;
    }
    function requestJson(url, options) {
        return fetch(url, options).then(function (response) {
            return response.json().then(function (body) {
                if (!response.ok) throw new Error(body.error || t('Request failed.'));
                return body;
            });
        });
    }
    function parseJobDate(value) {
        let timestamp = value;
        if (value && typeof value === 'object') {
            timestamp = value.$date;
            const milliseconds = timestamp?.$numberLong;
            if (typeof milliseconds === 'string' && /^-?\d+$/.test(milliseconds)) {
                timestamp = Number(milliseconds);
            }
        }
        if (typeof timestamp === 'string') timestamp = timestamp.trim();
        if (typeof timestamp !== 'number' && (typeof timestamp !== 'string' || timestamp === '')) return null;
        const date = new Date(timestamp);
        return Number.isNaN(date.getTime()) ? null : date;
    }
    function jobProgressPercent(job) {
        if (typeof job.progress_percent === 'number') return Math.max(0, Math.min(100, job.progress_percent));
        if (!job.source_count) return 0;
        return Math.round(((job.processed_count || 0) / job.source_count) * 100);
    }
    function formatDuration(seconds) {
        if (seconds === null || seconds === undefined || seconds < 0) return null;
        if (seconds < 60) return t('<1 min');
        const hours = Math.floor(seconds / 3600);
        const minutes = Math.floor((seconds % 3600) / 60);
        if (hours > 0) return t('{hours}h {minutes}m', {hours: hours, minutes: minutes});
        return t('{minutes} min', {minutes: minutes});
    }
    function jobEtaText(job) {
        if (job.status !== 'running' || jobProgressPercent(job) >= 100) return null;
        const duration = formatDuration(job.estimated_seconds_remaining);
        if (duration) return t('~{duration} left', {duration: duration});
        const started = parseJobDate(job.started_at);
        if (!started) return null;
        const elapsed = formatDuration(Math.max(0, Math.floor((Date.now() - started.getTime()) / 1000)));
        return t('{duration} elapsed', {duration: elapsed});
    }
    function jobFinishTimeText(job) {
        if (job.status !== 'running' || !job.estimated_seconds_remaining) return null;
        const finish = new Date(Date.now() + (job.estimated_seconds_remaining * 1000));
        return t('Est. finish {time}', {time: finish.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })});
    }
    function truncateText(text, maxLength) {
        if (!text) return '';
        return text.length > maxLength ? text.slice(0, maxLength - 1) + '\u2026' : text;
    }
    function jobIsActive(job) {
        return job.status === 'queued' || job.status === 'running';
    }
    function logEntry(entry) {
        if (typeof entry === 'string') return entry;
        if (!entry || typeof entry.message !== 'string') return '';
        const timestamp = parseJobDate(entry.timestamp);
        return timestamp ? logTime.format(timestamp) + ' · ' + entry.message : entry.message;
    }
    function renderJobLog(job, logs) {
        const status = job.status ? t(job.status.charAt(0).toUpperCase() + job.status.slice(1)) : '';
        const progress = [status, job.progress_label ? t(job.progress_label) : ''];
        if (Number.isInteger(job.progress_current) && job.progress_total > 0) {
            progress.push(t('{current} of {total} sources', {
                current: job.progress_current, total: job.progress_total,
            }));
        }
        if (Number.isFinite(job.progress_percent)) progress.push(jobProgressPercent(job) + '%');
        const summary = [...new Set(progress.filter(Boolean))].join(' · ');
        if (logProgress.textContent !== summary) logProgress.textContent = summary;
        const detail = job.error || job.status_message || '';
        if (logDetail.textContent !== detail) logDetail.textContent = detail;
        const lines = logs.map(logEntry).filter(Boolean).join('\n') || (jobIsActive(job)
            ? t('Waiting for the next progress update.')
            : t('No log entries recorded.'));
        if (logContent.textContent !== lines) logContent.textContent = lines;
    }
    function closeJobLog() {
        if (!openLog) return;
        clearTimeout(openLog.timer);
        openLog.controller.abort();
        openLog = null;
    }
    async function refreshJobLog(session) {
        try {
            const body = await requestJson(logsUrlTemplate.replace('__JOB_ID__', session.job.id), {
                signal: session.controller.signal,
                cache: 'no-store',
            });
            if (openLog !== session) return;
            session.job = { ...session.job, ...body };
            renderJobLog(session.job, Array.isArray(body.logs) ? body.logs : []);
        } catch (error) {
            if (openLog !== session) return;
            logDetail.textContent = error.message;
        }
        if (jobIsActive(session.job)) {
            session.timer = setTimeout(function () { refreshJobLog(session); }, 2000);
        }
    }
    function openJobLog(job) {
        closeJobLog();
        renderJobLog(job, []);
        logContent.textContent = t('Loading log…');
        const session = { job, controller: new AbortController(), timer: null };
        openLog = session;
        logModal.show();
        refreshJobLog(session);
    }
    logModalElement.addEventListener('hide.bs.modal', closeJobLog);
    function appendViewLogButton(container, job) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-link btn-sm p-0 mt-1 view-log-btn';
        button.textContent = t('View log');
        button.addEventListener('click', function () { openJobLog(job); });
        container.append(button);
    }
    function buildStatusCell(job) {
        const cell = document.createElement('td');
        const primary = document.createElement('div');
        const statusLabel = t(job.status.charAt(0).toUpperCase() + job.status.slice(1));
        const percent = jobProgressPercent(job);
        const eta = jobEtaText(job);
        let primaryText = statusLabel;
        if (job.status === 'queued' || job.status === 'running') {
            primaryText = statusLabel + ' ' + percent + '%';
            if (eta) primaryText += ' \u00b7 ' + eta;
        }
        primary.textContent = primaryText;
        cell.append(primary);
        if (job.progress_label && (job.status === 'queued' || job.status === 'running')) {
            const label = document.createElement('div');
            label.className = 'text-muted small';
            label.textContent = job.progress_label;
            cell.append(label);
        }
        const finish = jobFinishTimeText(job);
        if (finish) {
            const finishLine = document.createElement('div');
            finishLine.className = 'text-muted small';
            finishLine.textContent = finish;
            cell.append(finishLine);
        }
        if (job.status_message) {
            const logLine = document.createElement('div');
            logLine.className = 'text-muted small text-truncate';
            logLine.style.maxWidth = '280px';
            logLine.title = job.status_message;
            logLine.textContent = truncateText(job.status_message, 80);
            cell.append(logLine);
        }
        if (job.status === 'failed' && job.error) {
            const error = document.createElement('div');
            error.className = 'text-danger small';
            error.style.whiteSpace = 'pre-wrap';
            error.title = job.error;
            error.textContent = job.error;
            cell.append(error);
        }
        appendViewLogButton(cell, job);
        return cell;
    }
    function appendDeleteButton(container, job) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-outline-danger btn-sm delete-btn ms-1';
        button.textContent = t('Delete');
        button.addEventListener('click', function () {
            if (!confirm(t('Delete this report job?'))) return;
            button.disabled = true;
            requestJson(deleteUrlTemplate.replace('__JOB_ID__', job.id), { method: 'DELETE' })
                .then(function () {
                    showMessage(t('Report job deleted.'), 'success');
                    loadJobs();
                })
                .catch(function (reason) {
                    showMessage(reason.message, 'danger');
                    button.disabled = false;
                });
        });
        container.append(button);
    }
    function isEnglishReportJob(job) {
        const language = job.effective_report_language || job.report_language || 'en';
        return language === 'en' && job.input_source !== 'translation';
    }
    function updateTranslateModalState() {
        if (!selectedTranslateJob) return;
        translateConfirmButton.disabled = false;
        translateStatus.textContent = t('A new report history row will be created for the translation.');
    }
    function openTranslateDialog(job) {
        selectedTranslateJob = job;
        translateLanguage.value = 'zh';
        updateTranslateModalState();
        translateModal.show();
    }
    function startTranslation(job, language) {
        translateConfirmButton.disabled = true;
        requestJson(translationsUrlTemplate.replace('__JOB_ID__', job.id), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ language: language })
        })
            .then(function (body) {
                const messageText = body.status === 'running'
                    ? t('Translation already in progress.')
                    : t('Translation job started for {language}.', {language: languageName(language)});
                translateModal.hide();
                showMessage(messageText, 'success');
                loadJobs();
            })
            .catch(function (reason) {
                showMessage(reason.message, 'danger');
                translateConfirmButton.disabled = false;
            });
    }
    function appendTranslateButton(container, job) {
        if (!isEnglishReportJob(job)) return;
        const translateButton = document.createElement('button');
        translateButton.type = 'button';
        translateButton.className = 'btn btn-outline-secondary btn-sm ms-1';
        translateButton.textContent = t('Translate');
        translateButton.addEventListener('click', function () { openTranslateDialog(job); });
        container.append(translateButton);
    }
    function renderJobs(jobs) {
        rows.replaceChildren();
        empty.classList.toggle('d-none', jobs.length !== 0);
        let active = false;
        jobs.forEach(function (job) {
            active = active || job.status === 'queued' || job.status === 'running';
            const row = document.createElement('tr');
            const created = parseJobDate(job.created_at);
            const legacyModes = { ai: 'enriched_weekly', company_ai: 'enriched_weekly' };
            const requested = legacyModes[job.generation_mode] || job.generation_mode || 'enriched_weekly';
            const effective = legacyModes[job.effective_generation_mode] || job.effective_generation_mode || requested;
            let generator = requested === 'template' ? t('Fixed Template') : t('Enriched Weekly');
            if (requested === 'enriched_weekly' && effective === 'template') generator = t('Enriched Weekly → Fixed Template');
            if (job.input_source === 'translation' || job.job_type === 'translation') {
                generator += ' ' + t('(Translation)');
            }
            const requestedLanguage = job.report_language || 'en';
            const effectiveLanguage = job.effective_report_language || requestedLanguage;
            let language = languageName(requestedLanguage);
            if (requestedLanguage !== effectiveLanguage) language += ' \u2192 ' + languageName(effectiveLanguage);
            [created?.toLocaleString() ?? '—', language, job.source_count].forEach(function (value) {
                const cell = document.createElement('td'); cell.textContent = value; row.append(cell);
            });
            const generatorCell = document.createElement('td');
            generatorCell.textContent = generator;
            if (job.fallback_reason) {
                const reason = document.createElement('div');
                reason.className = 'text-warning-emphasis small';
                reason.textContent = t('Fallback: {reason}', {reason: job.fallback_reason});
                generatorCell.append(reason);
            }
            if (job.translated_from_job_id) {
                const source = document.createElement('div');
                source.className = 'text-muted small';
                source.textContent = t('From report {id}', {id: job.translated_from_job_id.slice(-6)});
                generatorCell.append(source);
            }
            row.append(generatorCell);
            row.append(buildStatusCell(job));
            const action = document.createElement('td');
            if (job.status === 'completed') {
                if (job.report_available) {
                    action.innerHTML = '<button class="btn btn-outline-primary btn-sm me-1 preview-btn">' + t('Preview') + '</button>' +
                        '<a class="btn btn-outline-success btn-sm" href="/reports/' + job.id + '/download">' + t('Download') + '</a>';
                    action.querySelector('.preview-btn').addEventListener('click', function () {
                        document.getElementById('preview-frame').src = '/reports/' + job.id + '/preview';
                        previewModal.show();
                    });
                    appendTranslateButton(action, job);
                } else {
                    action.textContent = t('Report preview unavailable.');
                }
                appendDeleteButton(action, job);
            } else if (job.status === 'failed') {
                const error = document.createElement('span');
                error.className = 'text-danger small me-1';
                error.style.whiteSpace = 'pre-wrap';
                error.title = job.error || t('Generation failed.');
                error.textContent = job.error || t('Generation failed.');
                action.append(error);
                appendDeleteButton(action, job);
            } else if (job.status === 'cancelled') {
                if (job.report_available) {
                    action.innerHTML = '<button class="btn btn-outline-primary btn-sm preview-btn">' + t('Preview Partial') + '</button>';
                    action.querySelector('.preview-btn').addEventListener('click', function () {
                        document.getElementById('preview-frame').src = '/reports/' + job.id + '/preview';
                        previewModal.show();
                    });
                    appendDeleteButton(action, job);
                } else {
                    const cancelled = document.createElement('span');
                    cancelled.className = 'text-muted small me-1';
                    cancelled.textContent = t('Cancelled.');
                    action.append(cancelled);
                    appendDeleteButton(action, job);
                }
            } else if (job.status === 'skipped') {
                const skipped = document.createElement('span');
                skipped.className = 'text-muted small me-1';
                skipped.textContent = t('The report filters returned zero records.');
                action.append(skipped);
                appendDeleteButton(action, job);
            } else {
                action.innerHTML = '<button class="btn btn-outline-danger btn-sm cancel-btn me-1">' + t('Cancel') + '</button>';
                if (job.report_available) {
                    action.innerHTML += '<button class="btn btn-outline-primary btn-sm preview-btn">' + t('Preview Progress') + '</button>';
                    action.querySelector('.preview-btn').addEventListener('click', function () {
                        document.getElementById('preview-frame').src = '/reports/' + job.id + '/preview';
                        previewModal.show();
                    });
                } else {
                    const waiting = document.createElement('span');
                    waiting.className = 'text-muted small';
                    waiting.textContent = job.status === 'queued'
                        ? t('Waiting for worker...')
                        : t('Preview is available after the report finishes generating.');
                    action.append(waiting);
                }
                action.querySelector('.cancel-btn').addEventListener('click', function () {
                    const button = action.querySelector('.cancel-btn');
                    button.disabled = true;
                    requestJson(cancelUrlTemplate.replace('__JOB_ID__', job.id), { method: 'POST' })
                        .then(function () { showMessage(t('Report generation cancelled.'), 'success'); loadJobs(); })
                        .catch(function (reason) {
                            showMessage(reason.message, 'danger');
                            button.disabled = false;
                        });
                });
            }
            row.append(action); rows.append(row);
        });
        if (active && !pollTimer) pollTimer = setTimeout(function () { pollTimer = null; loadJobs(); }, 2000);
    }
    function loadJobs() {
        requestJson(jobsUrl).then(function (body) { renderJobs(body.data); })
            .catch(function (reason) { showMessage(reason.message, 'danger'); });
    }
    document.getElementById('generate-form').addEventListener('submit', function (event) {
        event.preventDefault();
        const file = document.getElementById('json-file').files[0];
        const button = document.getElementById('generate-btn');
        if (!file || button.disabled) return;
        button.disabled = true;
        const form = new FormData();
        form.append('generation_mode', 'template');
        form.append('json_file', file);
        requestJson(jobsUrl, {method: 'POST', body: form})
            .then(function () {
                showMessage(t('Fixed Template report generation started.'), 'success');
                loadJobs();
            })
            .catch(function (reason) { showMessage(reason.message, 'danger'); })
            .finally(function () { button.disabled = false; });
    });
    translateLanguage.addEventListener('change', updateTranslateModalState);
    translateConfirmButton.addEventListener('click', function () {
        if (!selectedTranslateJob) return;
        startTranslation(selectedTranslateJob, translateLanguage.value);
    });
    loadJobs();
})();
