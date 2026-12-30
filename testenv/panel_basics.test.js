// Folding the security alert, and which table cells the keyboard stops at.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const read = f => fs.readFileSync(`${__dirname}/../web/${f}`, 'utf8');

const session = {};
let alert;
vm.runInNewContext(read('html/component/aSecurityAlert.html').split('<script data-cfasync="false">')[1].split('</script>')[0], {
    Vue: { component: (name, definition) => { alert = definition; } },
    sessionStorage: { getItem: key => session[key] ?? null, setItem: (key, value) => { session[key] = value; } },
});
const state = alert.data();
assert.strictEqual(state.open, true);
for (const open of [false, true]) {
    alert.methods.toggled.call(state, { target: { open } });
    assert.strictEqual(alert.data().open, open); // the next page
}

const cell = tag => ({
    nodeType: 1, tabIndex: -1, title: '', textContent: 'Port', labels: [],
    classList: { contains: name => name === 'ant-table-column-has-sorters' },
    matches: selector => selector.split(',').some(one => one === tag + '.ant-table-column-has-sorters' || one === '.ant-table-column-has-sorters'),
    hasAttribute: () => false, getAttribute: () => null, closest: () => null, querySelectorAll: () => [], setAttribute() {},
});
let ready, added;
vm.runInNewContext(read('assets/js/util/accessibility.js'), {
    window: { addEventListener: (name, run) => { ready = run; } },
    document: { body: cell('body'), querySelector: () => null, getElementById: () => null, addEventListener() {} },
    MutationObserver: class { constructor(run) { added = run; } observe() {} },
});
ready();
const cells = [cell('th'), cell('td')];
added([{ type: 'childList', addedNodes: cells }]);
assert.deepStrictEqual(cells.map(one => one.tabIndex), [0, -1]);
console.log('Security alert folding and table keyboard stops passed');
