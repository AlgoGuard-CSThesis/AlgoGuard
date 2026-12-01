const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Release 0.8.2: run the page's own fading script (templates/base.html) against small stand-ins
// for its messages and a clock the test moves. Which messages fade is the page's markup
// (data-autohide), checked in tests/test_release_0_8_2.py.
const template = fs.readFileSync(path.join(__dirname, '../templates/base.html'), 'utf8');
const start = template.indexOf('function fadeSuccessMessages(');
const end = template.indexOf('fadeSuccessMessages(document);');
const source = template.slice(start, end);

function message(id) {
    const listeners = {};
    return {
        id,
        removed: false,
        addEventListener(type, listener) { (listeners[type] ||= []).push(listener); },
        remove() { this.removed = true; },
        fire(type) { for (const listener of listeners[type] || []) listener({type}); },
    };
}

function harness({bootstrap = true} = {}) {
    assert.ok(start > 0 && end > start, 'base.html defines fadeSuccessMessages and calls it');
    const timers = new Map();
    const closed = [];
    let now = 0;
    let nextTimer = 1;
    const window = {
        setTimeout(callback, delay) {
            const id = nextTimer++;
            timers.set(id, {callback, at: now + delay});
            return id;
        },
        clearTimeout(id) { timers.delete(id); },
        bootstrap: bootstrap ? {
            Alert: {getOrCreateInstance: element => ({close: () => closed.push(element.id)})},
        } : undefined,
    };
    const context = vm.createContext({window});
    vm.runInContext(source, context);
    return {
        closed,
        fade: messages => context.fadeSuccessMessages({
            querySelectorAll(selector) {
                assert.equal(selector, '.flash-stack .alert[data-autohide]');
                return messages;
            },
        }),
        advance(milliseconds) {
            const until = now + milliseconds;
            for (;;) {
                const due = [...timers].filter(([, timer]) => timer.at <= until)
                    .sort((a, b) => a[1].at - b[1].at)[0];
                if (!due) break;
                timers.delete(due[0]);
                now = due[1].at;
                due[1].callback();
            }
            now = until;
        },
    };
}

test('a success message closes eight seconds after the page opens, faded out by Bootstrap', () => {
    const {advance, closed, fade} = harness();
    fade([message('saved')]);
    advance(7999);
    assert.deepEqual(closed, []);
    advance(1);
    assert.deepEqual(closed, ['saved']);
});

test('pointing at a message holds it; it closes eight seconds after the pointer leaves', () => {
    const {advance, closed, fade} = harness();
    const saved = message('saved');
    fade([saved]);
    advance(5000);
    saved.fire('mouseenter');
    advance(60000);
    assert.deepEqual(closed, []);
    saved.fire('mouseleave');
    advance(7999);
    assert.deepEqual(closed, []);
    advance(1);
    assert.deepEqual(closed, ['saved']);
});

test('keyboard focus in a message holds it, even when the pointer passes over it', () => {
    const {advance, closed, fade} = harness();
    const saved = message('saved');
    fade([saved]);
    saved.fire('focusin');
    saved.fire('mouseenter');
    saved.fire('mouseleave');
    advance(60000);
    assert.deepEqual(closed, []);
    saved.fire('focusout');
    advance(8000);
    assert.deepEqual(closed, ['saved']);
});

test('each message keeps its own time', () => {
    const {advance, closed, fade} = harness();
    const pointed = message('pointed');
    fade([pointed, message('other')]);
    pointed.fire('mouseenter');
    advance(8000);
    assert.deepEqual(closed, ['other']);
});

test('without Bootstrap a message is taken off the page instead', () => {
    const {advance, closed, fade} = harness({bootstrap: false});
    const saved = message('saved');
    fade([saved]);
    advance(8000);
    assert.equal(saved.removed, true);
    assert.deepEqual(closed, []);
});
