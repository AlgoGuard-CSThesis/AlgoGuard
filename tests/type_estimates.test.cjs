const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Release 0.8.4: run the Live Monitor's own code (templates/monitor.html) that lists every
// attack type with the model's estimate under an attack in the feed, against a small stand-in
// for the page's elements.
const template = fs.readFileSync(path.join(__dirname, '../templates/monitor.html'), 'utf8');
const start = template.indexOf('function typePercent(');
const end = template.indexOf('// End of the type estimates.');
const source = template.slice(start, end);

function element(tag) {
    return {
        tag,
        className: '',
        textContent: '',
        children: [],
        appendChild(child) { this.children.push(child); return child; },
    };
}

function load() {
    assert.ok(start > 0 && end > start, 'monitor.html defines typePercent and typeEstimates');
    const context = vm.createContext({document: {createElement: element}});
    vm.runInContext(source, context);
    return context;
}

const SCORES = [
    ['Exploits', 0.51], ['DoS', 0.2], ['Analysis', 0.0408], ['Backdoor', 0.0408],
    ['Fuzzers', 0.0408], ['Generic', 0.0408], ['Reconnaissance', 0.0408], ['Shellcode', 0.0368],
    ['Worms', 0.004],
];

test('every type is listed with its estimate, most likely first, closed until opened', () => {
    const {typeEstimates} = load();
    const details = typeEstimates(SCORES);
    assert.equal(details.tag, 'details');
    assert.match(details.className, /type-estimates/);
    const [summary, list] = details.children;
    assert.equal(summary.tag, 'summary');
    assert.equal(summary.textContent, 'All 9 types');
    assert.equal(list.tag, 'ol');
    assert.deepEqual(list.children.map(item => item.textContent), [
        'Exploits 51%', 'DoS 20%', 'Analysis 4%', 'Backdoor 4%', 'Fuzzers 4%', 'Generic 4%',
        'Reconnaissance 4%', 'Shellcode 4%', 'Worms <1%',
    ]);
});

test('percentages are whole numbers; under half a percent reads <1%; a missing one is blank', () => {
    const {typePercent} = load();
    assert.equal(typePercent(0.41), '41%');
    assert.equal(typePercent(0.004), '<1%');
    assert.equal(typePercent(0), '0%');
    assert.equal(typePercent(undefined), '');
    assert.equal(typePercent('not a number'), '');
});
