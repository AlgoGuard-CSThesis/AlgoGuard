const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Release 0.10: run the Live Monitor's own code (templates/monitor.html) that writes the
// "Home network chatter" line under a flow's score.
const template = fs.readFileSync(path.join(__dirname, '../templates/monitor.html'), 'utf8');
const start = template.indexOf('function chatterLine(');
const end = template.indexOf('// End of the chatter line.');
const source = template.slice(start, end);

function load() {
    assert.ok(start > 0 && end > start, 'monitor.html defines chatterLine');
    const context = vm.createContext({});
    vm.runInContext(source, context);
    return context;
}

test('a flagged flow the chatter rule marked reads Home network chatter, the reason on hover', () => {
    const {chatterLine} = load();
    const line = chatterLine({prediction: 'Attack', chatter: 'a group address'});
    assert.equal(line.text, 'Home network chatter');
    assert.equal(line.title, "AlgoGuard's chatter rule: a group address. Its alert is stored at "
        + "Low; the model's verdict and score are kept.");
    assert.match(chatterLine({prediction: 'Attack', chatter: 'DNS to a device on your network'})
        .title, /DNS to a device on your network\./);
});

test('no line without the rule\'s reason, or on a Normal verdict', () => {
    const {chatterLine} = load();
    assert.equal(chatterLine({prediction: 'Attack'}), null);
    assert.equal(chatterLine({prediction: 'Attack', chatter: null}), null);
    assert.equal(chatterLine({prediction: 'Attack', chatter: ''}), null);
    assert.equal(chatterLine({prediction: 'Normal', chatter: 'a broadcast address'}), null);
});

test('the feed puts the line under the score', () => {
    const feed = template.slice(template.indexOf('function addFeedRows('),
        template.indexOf('function drawChart('));
    assert.ok(feed.indexOf('chatterLine(event)') > feed.indexOf('const scoreCell'));
    assert.ok(feed.indexOf('chatterLine(event)') < feed.indexOf('row.appendChild(scoreCell)'));
    assert.match(feed, /chatterNote\.className = "feed-chatter"/);
});
