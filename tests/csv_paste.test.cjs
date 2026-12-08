const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Release 0.11: run Manual Prediction's own code (templates/simulation.html) that fills the
// form's fields from one pasted CSV row.
const root = path.join(__dirname, '..');
const template = fs.readFileSync(path.join(root, 'templates/simulation.html'), 'utf8');
const start = template.indexOf('function splitCsvLine(');
const end = template.indexOf('// End of the CSV paste.');
const FIELDS = ['dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
    'sload', 'dload', 'sinpkt', 'dinpkt', 'ct_dst_src_ltm', 'ct_dst_ltm', 'ct_srv_dst'];

function load() {
    assert.ok(start > 0 && end > start, 'simulation.html defines the CSV paste');
    const context = vm.createContext({});
    vm.runInContext(template.slice(start, end), context);
    return context;
}

function lines(file) {
    return fs.readFileSync(path.join(root, file), 'utf8').split(/\r?\n/);
}

test('a header line and a row of algoguard_biggest.csv fill every field by name', () => {
    const {csvPasteFill} = load();
    const [header, row] = lines('datasets/algoguard_biggest.csv');
    const result = csvPasteFill(`${header}\n${row}`, FIELDS);
    assert.equal(result.ok, true);
    assert.equal(result.values.dur, '1.1e-05');
    assert.equal(result.values.proto, 'udp');
    assert.equal(result.values.ct_srv_dst, '1');
    assert.equal(result.message, 'Filled 16 fields. The file labels this row Attack. '
        + 'Press Run Prediction.');
});

test('a row of algoguard_biggest.csv alone goes in form order, its label set aside', () => {
    const {csvPasteFill} = load();
    const result = csvPasteFill(lines('datasets/algoguard_biggest.csv')[1], FIELDS);
    assert.equal(result.ok, true);
    assert.equal(result.values.sbytes, '320');
    assert.match(result.message, /labels this row Attack\./);
});

test('a row of the UNSW-NB15 file alone is read by its 45 columns', () => {
    const {csvPasteFill} = load();
    const result = csvPasteFill(lines('research/dataset/raw/UNSW_NB15_training-set.csv')[1],
        FIELDS);
    assert.equal(result.ok, true);
    assert.equal(result.values.dur, '0.000011');
    assert.equal(result.values.sload, '180363632');
    assert.equal(result.values.ct_srv_dst, '2');
    assert.match(result.message, /labels this row Normal\./);
});

test('the UNSW-NB15 header and an attack row name its category', () => {
    const {csvPasteFill} = load();
    const [header] = lines('research/dataset/raw/UNSW_NB15_training-set.csv');
    const values = header.split(',').map((name) => ({id: '9', attack_cat: 'Exploits', label: '1',
        proto: 'tcp', service: 'http', state: 'FIN'}[name] ?? '1'));
    const result = csvPasteFill(`${header}\n${values.join(',')}`, FIELDS);
    assert.equal(result.ok, true);
    assert.equal(result.values.service, 'http');
    assert.match(result.message, /labels this row Attack \(Exploits\)\./);
});

test('exactly the form\'s number of values goes in form order with no label', () => {
    const {csvPasteFill} = load();
    const result = csvPasteFill(FIELDS.map((_, at) => String(at)).join(','), FIELDS);
    assert.equal(result.ok, true);
    assert.equal(result.values.dur, '0');
    assert.equal(result.values.ct_srv_dst, '15');
    assert.equal(result.message, 'Filled 16 fields. Press Run Prediction.');
});

test('rows copied from Excel (tabs) and quoted values are read', () => {
    const {csvPasteFill, splitCsvLine} = load();
    assert.deepEqual(Array.from(splitCsvLine('a,"b,c","d ""e""", f ', ',')),
        ['a', 'b,c', 'd "e"', 'f']);
    const result = csvPasteFill(`${FIELDS.join('\t')}\r\n${FIELDS.map(() => '2').join('\t')}`,
        FIELDS);
    assert.equal(result.ok, true);
    assert.equal(result.values.rate, '2');
});

test('a row of another length asks for the header line', () => {
    const {csvPasteFill} = load();
    const result = csvPasteFill('1,2,3', FIELDS);
    assert.equal(result.ok, false);
    assert.equal(result.message, 'This row has 3 values and the form has 16 fields. '
        + 'Paste the header line with it.');
});

test('a header without a field the model needs fills nothing and names it', () => {
    const {csvPasteFill} = load();
    const header = FIELDS.filter((name) => name !== 'rate' && name !== 'dur');
    const result = csvPasteFill(`${header.join(',')}\n${header.map(() => '1').join(',')}`, FIELDS);
    assert.equal(result.ok, false);
    assert.equal(result.values, undefined);
    assert.equal(result.message, 'Nothing was filled: the pasted header has no column for dur, '
        + 'rate.');
});

test('only the first of several rows is used, and empty pastes are explained', () => {
    const {csvPasteFill} = load();
    const row = FIELDS.map(() => '1').join(',');
    assert.match(csvPasteFill(`${FIELDS.join(',')}\n${row}\n${row}\n`, FIELDS).message,
        /Only the first row was used\./);
    assert.equal(csvPasteFill('  \n ', FIELDS).message, 'Paste a CSV row first.');
    assert.equal(csvPasteFill(FIELDS.join(','), FIELDS).message,
        'Paste a data row under the header line.');
});

test('the page wires the box to the fields without sending it with the form', () => {
    assert.match(template, /<textarea class="form-control csv-paste-box" id="csvPaste"/);
    assert.doesNotMatch(template.match(/<textarea[^>]*id="csvPaste"[^>]*>/)[0], /name=/);
    assert.match(template, /<button[^>]*id="csvPasteFill"[^>]*type="button"/);
    assert.match(template, /id="csvPasteNote"[^>]*aria-live="polite"/);
    const glue = template.slice(end);
    assert.match(glue, /csvPasteFill\(box\.value, inputs\.map\(\(input\) => input\.name\)\)/);
});
