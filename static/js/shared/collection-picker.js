(function () {
    class CollectionPicker {
        constructor(prefix, options) {
            this.prefix = prefix;
            options = options || {};
            this.emptySelectionMeansAll = options.emptySelectionMeansAll === true;
            this.allMode = false;
        }

        element(suffix) {
            return document.getElementById(this.prefix + '-collections-' + suffix);
        }

        checkboxes() {
            return Array.from(this.element('options').querySelectorAll('input[type="checkbox"]'));
        }

        selectedValues() {
            if (this.allMode) return [];
            return this.checkboxes()
                .filter(function (input) { return input.checked; })
                .map(function (input) { return input.value; });
        }

        filter() {
            const query = this.element('search').value.trim().toLowerCase();
            this.element('options').querySelectorAll('fieldset').forEach(function (group) {
                let hasMatch = false;
                group.querySelectorAll('.form-check').forEach(function (wrap) {
                    const input = wrap.querySelector('input');
                    const matches = input.value.toLowerCase().includes(query)
                        || wrap.querySelector('label').textContent.toLowerCase().includes(query);
                    wrap.classList.toggle('d-none', !matches);
                    hasMatch = hasMatch || matches;
                });
                group.classList.toggle('d-none', !hasMatch);
            });
        }

        clearSearch() {
            this.element('search').value = '';
            this.filter();
        }

        updateLabel() {
            const checked = this.checkboxes().filter(function (input) { return input.checked; });
            const toggle = this.element('toggle');
            const showsAll = this.allMode || (this.emptySelectionMeansAll && checked.length === 0);
            toggle.textContent = showsAll
                ? t('All sources')
                : checked.length === 0 ? t('No sources')
                    : checked.length === 1 ? checked[0].labels[0].textContent : t('{count} sources', {count: checked.length});
        }

        render(collections, selected) {
            selected = Array.isArray(selected) ? selected : [];
            this.allMode = this.emptySelectionMeansAll && selected.length === 0;
            const options = this.element('options');
            options.replaceChildren();
            const sources = collections.map(function (source) {
                return typeof source === 'string' ? {name: source, label: source, category: 'advisory'} : source;
            });
            const groups = [['advisory', 'Security advisories'], ['news', 'Cybersecurity news']];
            for (const [category, title] of groups) {
                const group = document.createElement('fieldset');
                group.className = 'mb-2';
                const legend = document.createElement('legend');
                legend.className = 'small fw-semibold text-muted mb-1';
                legend.textContent = t(title);
                group.append(legend);
                for (const {name, label: displayName} of sources.filter(source => source.category === category)) {
                    const wrap = document.createElement('div');
                    wrap.className = 'form-check mb-1';
                    const input = document.createElement('input');
                    input.type = 'checkbox';
                    input.className = 'form-check-input collection-picker-checkbox';
                    input.id = this.prefix + '-collection-' + name.replace(/[^a-zA-Z0-9_-]/g, '_');
                    input.value = name;
                    input.checked = !this.allMode && selected.includes(name);
                    const label = document.createElement('label');
                    label.className = 'form-check-label small';
                    label.htmlFor = input.id;
                    label.textContent = displayName || name;
                    wrap.append(input, label);
                    group.append(wrap);
                }
                if (group.childElementCount > 1) options.append(group);
            }
            this.clearSearch();
            this.updateLabel();
        }

        wire() {
            const search = this.element('search');
            const options = this.element('options');
            search.addEventListener('input', () => this.filter());
            search.addEventListener('click', function (event) { event.stopPropagation(); });
            search.addEventListener('keydown', function (event) { event.stopPropagation(); });
            options.addEventListener('change', () => {
                // Leaving the dynamic all mode makes the visible checkboxes an explicit list.
                this.allMode = false;
                this.updateLabel();
            });
            this.element('menu').addEventListener('click', (event) => {
                const action = event.target.closest('.collections-action');
                if (!action) return;
                event.preventDefault();
                if (action.dataset.action === 'clear') {
                    this.allMode = false;
                    this.checkboxes().forEach(function (input) { input.checked = false; });
                    this.updateLabel();
                    return;
                }
                if (this.emptySelectionMeansAll && action.dataset.action === 'reset') {
                    this.allMode = true;
                    this.checkboxes().forEach(function (input) { input.checked = false; });
                    this.updateLabel();
                    return;
                }
                const checkboxes = this.checkboxes();
                this.allMode = false;
                checkboxes.forEach(function (input) {
                    input.checked = action.dataset.action === 'all';
                });
                if (action.dataset.action === 'all') this.clearSearch();
                this.updateLabel();
            });
            this.element('toggle').addEventListener('shown.bs.dropdown', () => {
                this.clearSearch();
                search.focus();
            });
        }
    }

    window.CollectionPicker = CollectionPicker;
})();
