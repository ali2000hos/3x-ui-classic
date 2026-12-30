// Ant Design 1.x renders many fields without associating their form labels.
// Keep the association on the control itself, including dialogs mounted later.
(() => {
    const selector = 'input:not([type=hidden]),textarea,button,[role=switch],[role=combobox],.ant-table-row-expand-icon,th.ant-table-column-has-sorters';
    function describe(el) {
        if (el.classList.contains('ant-table-row-expand-icon')) {
            if (el.classList.contains('ant-table-row-spaced')) return;
            el.setAttribute('role','button');
            el.tabIndex = 0;
            el.setAttribute('aria-expanded', String(el.classList.contains('ant-table-row-expanded')));
        }
        // Ant puts this class on the body cells too, where Enter does nothing
        if (el.matches('th.ant-table-column-has-sorters')) el.tabIndex = 0;
        if (el.hasAttribute('aria-labelledby') || el.getAttribute('aria-label') || el.labels?.length) return;
        const field = el.closest('.ant-form-item');
        const label = field?.querySelector('.ant-form-item-label')?.textContent.trim();
        const name = el.title || label || el.placeholder || el.closest('[aria-label]')?.getAttribute('aria-label');
        if (name && !el.textContent.trim()) el.setAttribute('aria-label', name);
    }
    function visit(node) {
        if (node.nodeType !== 1) return;
        if (node.matches(selector)) describe(node);
        node.querySelectorAll(selector).forEach(describe);
    }
    window.addEventListener('DOMContentLoaded', () => {
        const main = document.querySelector('#content-layout .ant-layout-content, #login');
        if (main) {
            main.setAttribute('role','main');
            main.tabIndex = -1;
            if (!main.id) main.id = 'panel-main';
            const skip = document.querySelector('.skip-content');
            if (skip) skip.href = '#' + main.id;
        }
        document.getElementById('message')?.setAttribute('aria-live','polite');
        visit(document.body);
        const observer = new MutationObserver(records => {
            for (const record of records) {
                if (record.type === 'attributes') {
                    if (record.target.classList.contains('ant-table-row-expand-icon')) describe(record.target);
                } else record.addedNodes.forEach(visit);
            }
        });
        observer.observe(document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['class']});
    });
    document.addEventListener('keydown', event => {
        const el = event.target;
        if (event.defaultPrevented || event.repeat || !['Enter',' '].includes(event.key) ||
            el.matches('button,input,textarea,select,a[href]') || el.getAttribute('aria-disabled') === 'true') return;
        // Vue's icon buttons already handle Enter locally.
        if (el.matches('.ant-table-row-expand-icon,th.ant-table-column-has-sorters') ||
            event.key === ' ' && el.matches('[role=button][tabindex="0"]')) {
            event.preventDefault();
            el.click();
        }
    });
})();
