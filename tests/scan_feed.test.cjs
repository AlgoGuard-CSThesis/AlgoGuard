const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Release 0.9: run the Live Monitor's own code (templates/monitor.html) that writes the type
// line under a flow's score, for a port scan found by AlgoGuard's check and for the type model.
const template = fs.readFileSync(path.join(__dirname, '../templates/monitor.html'), 'utf8');
const start = template.indexOf('function typePercent(');
const end = template.indexOf('// End of the type estimates.');
const source = template.slice(start, end);

function load() {
    assert.ok(start > 0 && end > start, 'monitor.html defines typePercent and typeLabel');
    const context = vm.createContext({document: {createElement: () => ({})}});
    vm.runInContext(source, context);
    return context;
}

test('a port scan reads Reconnaissance (port scan), with no estimate', () => {
    const {typeLabel} = load();
    const label = typeLabel({found_by: 'port_scan', scan_ports: 25, attack_type: 'Reconnaissance',
        attack_type_p1: null});
    assert.equal(label.text, 'Reconnaissance (port scan)');
    assert.equal(label.title,
        "Found by AlgoGuard's port-scan check: 25 ports of one device tried within 60 s");
    // The check's own verdict, even where the type model had named the flow.
    const flagged = typeLabel({found_by: 'port_scan', scan_ports: 21,
        attack_type: 'Reconnaissance', attack_type_guess_1: 'Exploits', attack_type_p1: 0.64});
    assert.equal(flagged.text, 'Reconnaissance (port scan)');
});

test('the type model\'s names keep their estimate, and an unclear one its closest guesses', () => {
    const {typeLabel} = load();
    assert.deepEqual({...typeLabel({attack_type: 'Exploits', attack_type_p1: 0.64})},
        {text: 'Exploits · 64%', title: ''});
    assert.deepEqual({...typeLabel({attack_type: 'Unclear', attack_type_guess_1: 'DoS',
        attack_type_guess_2: 'Exploits'})}, {text: 'Type unclear', title: 'Closest: DoS or Exploits'});
    assert.equal(typeLabel({attack_type: 'Unclear'}).title, '');
    assert.equal(typeLabel({attack_type: 'DoS', attack_type_p1: null}).text, 'DoS');
});
