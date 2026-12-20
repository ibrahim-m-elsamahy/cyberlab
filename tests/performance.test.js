const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');
const app = fs.readFileSync(path.join(root, 'js/app.js'), 'utf8');
const css = fs.readFileSync(path.join(root, 'css/styles.css'), 'utf8');

test('v2.16 long lists skip off-screen rendering', () => {
  assert.match(css, /\.step,\.task,\.cmd-card,\.leaderboard-row/);
  assert.match(css, /content-visibility:auto/);
  assert.match(css, /contain-intrinsic-size:auto 120px/);
  assert.match(app, /m\.steps\.length > 90/);
  assert.match(app, /cmdLimit: 60/);
  assert.match(app, /data-action="cmd-more"/);
});

test('v2.16 navigation clears inactive views and translates active only', () => {
  assert.match(app, /oldView\.innerHTML = ''/);
  assert.match(app, /function translateActive\(\)/);
  assert.doesNotMatch(app, /MutationObserver/);
  assert.doesNotMatch(app, /translateDom\(document\.body\)/);
});

test('v2.16 search/save are debounced and toggle updates in place', () => {
  assert.match(app, /saveTimer = setTimeout\(flushSave, 220\)/);
  assert.match(app, /runStepSearch = debounce/);
  assert.match(app, /runCmdSearch = debounce/);
  assert.match(app, /data-machine-progress-bar/);
  assert.match(app, /btn\.closest\('\[data-step-row\]'\)/);
});

test('v2.16 scroll pauses decorative animation passively', () => {
  assert.match(app, /addEventListener\('scroll'[\s\S]*\{ passive: true \}\)/);
  assert.match(css, /body\.is-scrolling \.particle/);
  assert.match(app, /low: 6, balanced: 14, high: 30/);
});
