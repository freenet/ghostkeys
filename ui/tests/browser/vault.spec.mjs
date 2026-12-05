// Drives the built vault WASM bundle in a real browser. The Rust tests cannot
// see this: rendering a component tree in a native test does not exercise the
// compiled bundle, its event handlers, or its assets.
import { chromium } from 'playwright';
import fs from 'node:fs';

// The bundle's asset paths are absolute under the gateway's contract path,
// so the harness serves it there rather than at `/`.
// NOT named `URL`: that shadows the global URL constructor, and the deep-link
// checks below need it to resolve hrefs the way a browser would.
const VAULT_URL = process.env.VAULT_URL;
if (!VAULT_URL) {
  console.error('VAULT_URL not set -- run via scripts/browser-test.sh');
  process.exit(2);
}
const results = [];
async function readDownload(d) {
  const p = await d.path();
  return p ? fs.readFileSync(p, 'utf8') : '';
}
function check(name, ok, detail = '') {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` -- ${detail}` : ''}`);
}

const browser = await chromium.launch();
const page = await browser.newPage();

const consoleErrors = [];
page.on('console', (m) => {
  // `_dioxus` is the debug build's hot-reload socket; it does not exist in a
  // release bundle and is not something the vault ships.
  if (m.type() === 'error' && !m.text().includes('_dioxus')) consoleErrors.push(m.text());
});
page.on('pageerror', (e) => consoleErrors.push(`pageerror: ${e.message}`));

await page.goto(VAULT_URL, { waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });

// Downloads are only meaningful here if the page really is sandboxed the way
// the gateway sandboxes it: an opaque origin.
check('page runs as an opaque (sandboxed) origin', (await page.evaluate(() => window.origin)) === 'null');

// --- The three example identities render ---------------------------------
const cards = await page.locator('.identity-card').count();
check('three example identities render', cards === 3, `got ${cards}`);

// --- The way back to the app the user left ------------------------------
const returnBanner = page.locator('.return-banner');
check('return-to-app banner renders', (await returnBanner.count()) === 1);
check('return-to-app banner exposes region landmark and label',
  (await returnBanner.getAttribute('role')) === 'region'
  && (await returnBanner.getAttribute('aria-label')) === 'Return to calling application');
const returnLink = returnBanner.locator('a.return-link');
const href = await returnLink.getAttribute('href');
check('return link is a relative, same-origin contract path',
  href === '/v1/contract/web/DLog47hEsrtuGT4N5XCeMBG45m4n1aWM89tBZXue2E1N/rooms/abc#/thread/12', href);
// The deep link must resolve back inside the contract it names, not out of it.
// This is the property the validator exists to protect, checked against the
// browser's own URL resolution rather than by reading the string.
const resolved = await returnLink.evaluate((a) => a.href);
check('deep link resolves inside the contract prefix',
  new URL(resolved).pathname.startsWith('/v1/contract/web/DLog47hEsrtuGT4N5XCeMBG45m4n1aWM89tBZXue2E1N/'),
  new URL(resolved).pathname);
check('deep link stays same-origin',
  new URL(resolved).origin === new URL(page.url()).origin, new URL(resolved).origin);
check('the route survives into the fragment',
  new URL(resolved).hash === '#/thread/12', new URL(resolved).hash);
const returnLabel = await returnLink.innerText();
check('link is labelled by contract id only, never app-supplied text',
  /^Return to DLog47hEsr/.test(returnLabel), returnLabel);
check('label is truncated rather than showing the whole id',
  !returnLabel.includes('2E1N'), returnLabel);
const bannerBox = await returnBanner.boundingBox();
const firstCard = await page.locator('.identity-card').first().boundingBox();
check('banner sits above the identities', !!bannerBox && !!firstCard && bannerBox.y < firstCard.y);
// Dismissable: a user who wants to stay must not be nagged to leave.
await returnBanner.locator('button', { hasText: 'Stay here' }).click();
await page.waitForTimeout(300);
check('"Stay here" dismisses the banner', (await page.locator('.return-banner').count()) === 0);

// --- The backup nag appears on exactly the un-backed-up ones -------------
// Example data: 3xKm9Rvp is backed_up:true; the other two are false.
const nags = await page.locator('.backup-nag').count();
check('backup nag shows on the two un-backed-up keys only', nags === 2, `got ${nags}`);

const backedUpCard = page.locator('.identity-card', { has: page.locator('code', { hasText: '3xKm9Rvp' }) });
const nagOnBackedUp = await backedUpCard.locator('.backup-nag').count();
check('no nag on the backed-up key', nagOnBackedUp === 0, `got ${nagOnBackedUp}`);

const unbackedCard = page.locator('.identity-card', { has: page.locator('code', { hasText: '7bNq2Wft' }) });
const nagOnUnbacked = await unbackedCard.locator('.backup-nag').count();
check('nag present on an un-backed-up key', nagOnUnbacked === 1, `got ${nagOnUnbacked}`);

// --- The nag is actionable, not just decorative --------------------------
const backupBtn = unbackedCard.locator('button.action-backup');
check('nag carries a Back up button', (await backupBtn.count()) === 1);
check('Back up button is visible', await backupBtn.isVisible());
const btnBox = await backupBtn.boundingBox();
check('Back up button has a real hit area', !!btnBox && btnBox.width > 20 && btnBox.height > 14,
  btnBox ? `${Math.round(btnBox.width)}x${Math.round(btnBox.height)}` : 'no box');

// --- Nag styling reads as a nudge, not an error --------------------------
const nagColor = await unbackedCard.locator('.backup-nag-text').evaluate((el) => getComputedStyle(el).color);
check('nag text uses the warm accent, not the danger red', nagColor === 'rgb(232, 160, 96)', nagColor);

// --- The nag must not push the real actions off the card -----------------
const actionsVisible = await unbackedCard.locator('.card-actions-row button', { hasText: 'Sign' }).isVisible();
check('Sign action still visible under the nag', actionsVisible);

// --- Backing up is two steps: the marker must not be set by a download ---
// A browser gives no signal that a file reached the disk, so clicking "Back up"
// alone must never clear the reminder -- that is the failure that costs the key.
// The download itself is asserted, not just the UI that follows it. The page
// is served under the gateway's sandbox CSP (an opaque origin, checked at the
// top), though as a top-level page rather than inside the shell's iframe.
const SINGLE_NAME = /^ghostkey-7bNq2Wft-(\d{4}-\d{2}-\d{2})-\d{6}(-\d+)?\.json$/;
const ALL_NAME = /^ghostkeys-backup-(\d{4}-\d{2}-\d{2})-\d{6}(-\d+)?\.json$/;
// The stamp is the page's local date (checked either side of the download so
// a midnight rollover cannot fail it).
const localDate = () => page.evaluate(() => {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
});
async function readJson(d) {
  try { return JSON.parse(await readDownload(d)); } catch { return null; }
}
// The confirmation must say the browser was asked, and must never report
// that the file was downloaded or saved: the page cannot observe either.
const HONEST = (t) => /^Your browser was asked to save /.test(t)
  && !/\bdownloaded\b/i.test(t) && !/\bsaved\b/i.test(t);
const dateBefore = await localDate();
const [oneDl] = await Promise.all([page.waitForEvent('download', { timeout: 10000 }), backupBtn.click()]);
const dateAfter = await localDate();
const oneMatch = SINGLE_NAME.exec(oneDl.suggestedFilename());
check('Back up hands the browser a dated single-key file', !!oneMatch, oneDl.suggestedFilename());
check('the file is dated today, local time',
  !!oneMatch && [dateBefore, dateAfter].includes(oneMatch[1]), oneDl.suggestedFilename());
const oneJson = await readJson(oneDl);
check('the single-key file holds that key',
  !!oneJson && oneJson.fingerprint === '7bNq2Wft' && !!oneJson.signing_key_pem, JSON.stringify(oneJson)?.slice(0, 60));
const confirmBtn = unbackedCard.locator('button', { hasText: 'I found the file' });
await confirmBtn.waitFor({ timeout: 5000 }).catch(() => {});
check('download swaps the nag to an explicit confirmation', (await confirmBtn.count()) === 1);
check('the nag is still showing before confirmation',
  (await unbackedCard.locator('.backup-nag').count()) === 1);
const confirmText = await unbackedCard.locator('.backup-nag-text').innerText();
// ghostkeys#69: a user told only "Downloaded. Confirm you still have the
// file" had no name to search for and no idea where to look.
check('confirmation names exactly the file the browser was given',
  confirmText.includes(oneDl.suggestedFilename()), confirmText.slice(0, 90));
check('confirmation says where browsers put it',
  /Downloads folder/.test(confirmText) && /Ctrl\+J/.test(confirmText), confirmText);
check('confirmation does not claim the file reached the disk', HONEST(confirmText), confirmText.slice(0, 60));
check('no success toast claims a backup',
  (await page.locator('.toast-success').count()) === 0);

// A user who cannot find the file must be able to get it again from here.
const againBtn = unbackedCard.locator('button', { hasText: 'Download again' });
check('confirmation offers to download again', (await againBtn.count()) === 1);
const [againDl] = await Promise.all([page.waitForEvent('download', { timeout: 10000 }), againBtn.click()]);
check('Download again hands over the same key again',
  SINGLE_NAME.test(againDl.suggestedFilename()), againDl.suggestedFilename());
// Without distinct names the browser saves "name (1).json" and the
// confirmation would point at the older file. The mock answers at once, so
// the two usually land in the same second -- the case that matters -- but not
// always; `stamps_never_repeat` pins the de-duplication itself.
check('the second download gets a different name',
  againDl.suggestedFilename() !== oneDl.suggestedFilename(), againDl.suggestedFilename());
await page.waitForFunction((name) => [...document.querySelectorAll('.backup-nag-text')]
  .some((e) => e.innerText.includes(name)), againDl.suggestedFilename(), { timeout: 5000 }).catch(() => {});
check('after downloading again, the confirmation names the newest file',
  (await unbackedCard.locator('.backup-nag-text').innerText()).includes(againDl.suggestedFilename()));
check('downloading again does not clear the reminder',
  (await unbackedCard.locator('.backup-nag').count()) === 1
  && (await confirmBtn.count()) === 1);

// The confirm prompt must belong to the key that was downloaded, and to no
// other. Dioxus reuses component state across re-renders, so a flag that was
// not bound to a fingerprint could offer to mark a different key backed up.
const otherCard = page.locator('.identity-card', { has: page.locator('code', { hasText: 'Hv5sRe8x' }) });
check('the other card is not offering to confirm a file it never downloaded',
  (await otherCard.locator('button', { hasText: 'I found the file' }).count()) === 0);
check('the other card still offers its own Back up',
  (await otherCard.locator('button.action-backup', { hasText: 'Back up' }).count()) === 1);

// Confirming is what clears it -- and only for the key confirmed.
await confirmBtn.click();
await page.waitForTimeout(600);
check('confirming clears that key\'s reminder',
  (await unbackedCard.locator('.backup-nag').count()) === 0);
check('the other un-backed-up key still nags',
  (await page.locator('.backup-nag').count()) === 1);

// --- The half-lost-identity warning renders and reads as serious ---------
const warn = page.locator('.vault-warning');
check('half-lost-identity warning renders', (await warn.count()) === 1);
check('warning names the count', (await warn.innerText()).includes('One identity'));
const warnColor = await warn.locator('strong').evaluate((el) => getComputedStyle(el).color);
check('warning uses danger red, unlike the nag', warnColor === 'rgb(232, 96, 96)', warnColor);
const warnBox = await warn.boundingBox();
const firstCardBox = await page.locator('.identity-card').first().boundingBox();
check('warning sits above the cards, not buried under them',
  !!warnBox && !!firstCardBox && warnBox.y < firstCardBox.y);

// --- Nothing horizontally overflows at a narrow viewport -----------------
await page.setViewportSize({ width: 380, height: 800 });
await page.waitForTimeout(200);
const overflow = await page.evaluate(() =>
  document.documentElement.scrollWidth - document.documentElement.clientWidth);
check('no horizontal overflow at 380px', overflow <= 1, `overflow ${overflow}px`);
// The card used above has been confirmed and no longer nags, so check the
// other un-backed-up one.
const stillNagging = page.locator('.identity-card', { has: page.locator('code', { hasText: 'Hv5sRe8x' }) });
const narrowBtnVisible = await stillNagging.locator('button.action-backup').isVisible();
check('Back up button still reachable at 380px', narrowBtnVisible);
await page.setViewportSize({ width: 1280, height: 900 });

// --- Export All: same honesty, for the whole vault -----------------------
// Fresh page, so two identities still need backing up and confirming has to
// clear both. The example stub exports every listed identity (3), like the
// delegate.
await page.reload({ waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });
check('after reload, two identities nag again', (await page.locator('.backup-nag').count()) === 2);
const allBar = page.locator('.vault-section > .backup-nag');
async function exportAll(trigger) {
  const [d] = await Promise.all([page.waitForEvent('download', { timeout: 10000 }), trigger.click()]);
  await allBar.waitFor({ timeout: 5000 }).catch(() => {});
  return d;
}
const exportAllBtn = page.locator('button', { hasText: 'Export All' });
const allDl = await exportAll(exportAllBtn);
check('Export All hands the browser a dated full backup',
  ALL_NAME.test(allDl.suggestedFilename()), allDl.suggestedFilename());
const allJson = await readJson(allDl);
check('the full backup holds every identity',
  Array.isArray(allJson) && ['3xKm9Rvp', '7bNq2Wft', 'Hv5sRe8x'].every((fp) => allJson.some((k) => k.fingerprint === fp)),
  JSON.stringify(allJson)?.slice(0, 60));
check('Export All shows one confirmation bar', (await allBar.count()) === 1);
const allText = await allBar.locator('.backup-nag-text').innerText();
check('Export All bar names exactly that file and counts correctly',
  allText.includes(allDl.suggestedFilename()) && allText.includes('3 identities'), allText.slice(0, 90));
check('Export All bar says where browsers put it',
  /Downloads folder/.test(allText) && /Ctrl\+J/.test(allText), allText);
check('Export All bar does not claim the file reached the disk', HONEST(allText), allText.slice(0, 60));
check('no "identity(s)"', !allText.includes('identity(s)'));
check('Export All raises no success toast', (await page.locator('.toast-success').count()) === 0);

// Dismissing is not confirming.
await allBar.locator('button', { hasText: 'Dismiss' }).click();
await allBar.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
check('Dismiss hides the bar', (await allBar.count()) === 0);
check('Dismiss leaves both reminders in place', (await page.locator('.backup-nag').count()) === 2);

const allSecond = await exportAll(exportAllBtn);
const allAgain = await exportAll(allBar.locator('button', { hasText: 'Download again' }));
check('Export All bar can download again', ALL_NAME.test(allAgain.suggestedFilename()), allAgain.suggestedFilename());
check('each full export gets a different name',
  new Set([allDl, allSecond, allAgain].map((d) => d.suggestedFilename())).size === 3);
await page.waitForFunction((name) => {
  const e = document.querySelector('.vault-section > .backup-nag .backup-nag-text');
  return e && e.innerText.includes(name);
}, allAgain.suggestedFilename(), { timeout: 5000 }).catch(() => {});
check('after downloading again, the bar names the newest file',
  (await allBar.locator('.backup-nag-text').innerText()).includes(allAgain.suggestedFilename()));
check('card reminders survive the full export until confirmed',
  (await page.locator('.identity-card .backup-nag').count()) === 2);
await allBar.locator('button', { hasText: 'I found the file' }).click();
await page.waitForFunction(() => document.querySelectorAll('.backup-nag').length === 0, null, { timeout: 5000 }).catch(() => {});
check('confirming the full export clears both reminders',
  (await page.locator('.backup-nag').count()) === 0);

// --- Accessibility: lang, live regions, labels, dialogs, focus trap, Escape, focus rings (ghostkeys#74) ---
check('document has lang="en"', (await page.locator('html').getAttribute('lang')) === 'en');
const toastContainer = page.locator('.toast-container');
const politeRegion = toastContainer.locator(':scope > .toast-region[role="status"][aria-live="polite"]');
const assertiveRegion = toastContainer.locator(':scope > .toast-region[role="alert"][aria-live="assertive"]');
check('toast polite and assertive sibling live regions stay mounted when empty without nested aria-live',
  (await toastContainer.count()) === 1
  && (await toastContainer.getAttribute('aria-live')) === null
  && (await politeRegion.count()) === 1
  && (await assertiveRegion.count()) === 1
  && (await toastContainer.locator('.toast').count()) === 0);
const connBadge = page.locator('.status-badge');
check('connection badge exposes polite status role',
  (await connBadge.getAttribute('role')) === 'status'
  && (await connBadge.getAttribute('aria-live')) === 'polite'
  && (await connBadge.getAttribute('aria-atomic')) === 'true');
check('half-lost-identity warning exposes alert role',
  (await page.locator('.vault-warning').getAttribute('role')) === 'alert');

const card3x = page.locator('.identity-card', { has: page.locator('code', { hasText: '3xKm9Rvp' }) });
const firstLabelInput = card3x.locator('input.label-input');
check('identity name input has per-identity aria-label',
  (await firstLabelInput.getAttribute('aria-label')) === 'Identity name for 3xKm9Rvp');
check('Sign button has identity-scoped aria-label preserving visible text',
  (await card3x.locator('button.action-sign').getAttribute('aria-label')) === 'Sign with identity 3xKm9Rvp');
check('Set Default button has identity-scoped aria-label preserving visible text',
  (await card3x.locator('button', { hasText: /^Set Default$/ }).getAttribute('aria-label')) === 'Set Default for identity 3xKm9Rvp');
check('Remove button has identity-scoped aria-label preserving visible text',
  (await card3x.locator('button.action-delete').getAttribute('aria-label')) === 'Remove identity 3xKm9Rvp');

// Delete confirmation prompt exposes alert role and contextual Yes/No labels.
await card3x.locator('button.action-delete').click();
const confirmPrompt = card3x.locator('.confirm-prompt');
await confirmPrompt.waitFor({ timeout: 5000 }).catch(() => {});
check('delete confirmation prompt exposes alert role',
  (await confirmPrompt.getAttribute('role')) === 'alert');
check('delete confirmation Yes/No buttons have identity-scoped labels',
  (await card3x.locator('button.action-confirm-yes').getAttribute('aria-label')) === 'Yes, delete identity 3xKm9Rvp'
  && (await card3x.locator('button', { hasText: /^No$/ }).getAttribute('aria-label')) === 'No, keep identity 3xKm9Rvp');
await card3x.locator('button', { hasText: /^No$/ }).click();
await confirmPrompt.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});

// Non-vacuous :focus-visible ring check on .label-input (formerly `outline: none`).
// Shift+Tab from Sign (immediately after .label-input on the backed-up card) lands
// keyboard focus directly on .label-input so :focus-visible activates.
await card3x.locator('button.action-sign').focus();
await page.keyboard.press('Shift+Tab');
await page.waitForFunction(
  () => document.activeElement?.classList?.contains('label-input'),
  null,
  { timeout: 5000 },
).catch(() => {});
const inputFocusRing = await page.evaluate(() => {
  const el = document.activeElement;
  if (!el || !el.classList.contains('label-input')) return null;
  const cs = getComputedStyle(el);
  return {
    matches: el.matches(':focus-visible'),
    style: cs.outlineStyle,
    width: cs.outlineWidth,
    offset: cs.outlineOffset,
    color: cs.outlineColor,
  };
});
check('keyboard Tab onto .label-input renders custom 2px solid --glow :focus-visible ring',
  !!inputFocusRing
  && inputFocusRing.matches
  && inputFocusRing.style === 'solid'
  && inputFocusRing.width === '2px'
  && inputFocusRing.offset === '2px'
  && inputFocusRing.color === 'rgb(126, 180, 255)',
  JSON.stringify(inputFocusRing));

// ImportDialog: dialog ARIA, labeled textarea, clean initial state, focus trap, Escape + focus restore.
const importTrigger = page.locator('.header-actions button.btn-glow');
await importTrigger.focus();
await importTrigger.click();
const importDialog = page.locator('#import-dialog[role="dialog"][aria-labelledby="import-dialog-title"]');
await importDialog.waitFor({ timeout: 5000 });
const importTitleText = (await importDialog.locator('#import-dialog-title').innerText()).trim();
check('ImportDialog exposes role="dialog", aria-modal="true", and valid aria-labelledby heading',
  (await importDialog.count()) === 1
  && (await importDialog.getAttribute('aria-modal')) === 'true'
  && importTitleText.length > 0,
  importTitleText);
check('ImportDialog close button has accessible name and hidden glyph',
  (await importDialog.locator('button.close-btn').getAttribute('aria-label')) === 'Close import dialog'
  && (await importDialog.locator('button.close-btn span[aria-hidden="true"]').count()) === 1);
const importTextarea = importDialog.locator('textarea#import-pem-input');
await page.waitForFunction(
  () => document.activeElement?.id === 'import-pem-input',
  null,
  { timeout: 5000 },
).catch(() => {});
check('ImportDialog textarea is paired with <label for>, focused on open, and clean initially',
  (await importDialog.locator('label[for="import-pem-input"]').count()) === 1
  && (await importTextarea.evaluate((el) => document.activeElement === el))
  && (await importTextarea.getAttribute('aria-invalid')) === 'false'
  && (await importTextarea.getAttribute('aria-describedby')) === null);
await importTextarea.fill('not a valid pem');
const importErr = importDialog.locator('#import-pem-error[role="alert"]');
await importErr.waitFor({ timeout: 5000 });
check('ImportDialog invalid PEM exposes alert banner and aria-invalid/describedby',
  (await importErr.count()) === 1
  && (await importTextarea.getAttribute('aria-invalid')) === 'true'
  && (await importTextarea.getAttribute('aria-describedby')) === 'import-pem-error');

// Tab cycling wraps around and stays contained inside ImportDialog (never escapes or freezes).
let importTabEscaped = false;
let importVisitedCloseBtn = false;
for (let i = 0; i < 6; i++) {
  await page.keyboard.press('Tab');
  const state = await page.evaluate(() => {
    const dlg = document.getElementById('import-dialog');
    const active = document.activeElement;
    return {
      inside: !!dlg && dlg.contains(active),
      isClose: !!active && active.classList.contains('close-btn'),
    };
  });
  if (!state.inside) { importTabEscaped = true; break; }
  if (state.isClose) importVisitedCloseBtn = true;
}
check('Tab wraps around and stays trapped inside ImportDialog', !importTabEscaped && importVisitedCloseBtn);
await page.keyboard.press('Escape');
await importDialog.waitFor({ state: 'detached', timeout: 5000 });
check('Escape closes ImportDialog and restores focus to Import button',
  (await importDialog.count()) === 0
  && (await importTrigger.evaluate((el) => document.activeElement === el)));

// SignDialog: dialog ARIA, focus trap, error banner alert + window Escape after button disable, focus restore.
const signTrigger = card3x.locator('button.action-sign');
await signTrigger.focus();
await signTrigger.click();
const signDialog = page.locator('#sign-dialog[role="dialog"][aria-labelledby="sign-dialog-title"]');
await signDialog.waitFor({ timeout: 5000 });
const signTitleText = (await signDialog.locator('#sign-dialog-title').innerText()).trim();
check('SignDialog exposes role="dialog", aria-modal="true", and valid aria-labelledby heading',
  (await signDialog.count()) === 1
  && (await signDialog.getAttribute('aria-modal')) === 'true'
  && signTitleText.length > 0,
  signTitleText);
check('SignDialog close button has accessible name and hidden glyph',
  (await signDialog.locator('button.close-btn').getAttribute('aria-label')) === 'Close sign dialog'
  && (await signDialog.locator('button.close-btn span[aria-hidden="true"]').count()) === 1);
const signTextarea = signDialog.locator('textarea#sign-message-input');
await page.waitForFunction(
  () => document.activeElement?.id === 'sign-message-input',
  null,
  { timeout: 5000 },
).catch(() => {});
check('SignDialog message textarea is paired with <label for> and focused on open',
  (await signDialog.locator('label[for="sign-message-input"]').count()) === 1
  && (await signTextarea.evaluate((el) => document.activeElement === el)));
// Trigger mock-mode Sign error (disables Sign button during request, dropping focus to body),
// verify role="alert" error banner renders and window-level Escape still closes the dialog.
await signTextarea.fill('hello');
await signDialog.locator('.dialog-footer button.btn-glow').click();
const signErr = signDialog.locator('.error-banner[role="alert"]');
await signErr.waitFor({ timeout: 5000 });
check('SignDialog error banner exposes role="alert"', (await signErr.count()) === 1);
// Verify reverse Shift+Tab wraparound (first focusable -> last focusable) inside SignDialog.
await signDialog.locator('button.close-btn').focus();
await page.keyboard.press('Shift+Tab');
const signWrappedToLast = await page.evaluate(() => {
  const dlg = document.getElementById('sign-dialog');
  const lastBtn = dlg?.querySelector('.dialog-footer button.btn-glow');
  return !!lastBtn && document.activeElement === lastBtn;
});
check('Shift+Tab wraps from first to last focusable inside SignDialog', signWrappedToLast);
// Blur explicitly to document.body to prove window-level Escape works even outside .overlay.
await page.evaluate(() => {
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
});
const escapedFromBody = await page.evaluate(() => document.activeElement === document.body);
await page.keyboard.press('Escape');
await signDialog.waitFor({ state: 'detached', timeout: 5000 });
check('window-level Escape from document.body closes SignDialog and restores focus to Sign button',
  escapedFromBody
  && (await signDialog.count()) === 0
  && (await signTrigger.evaluate((el) => document.activeElement === el)));

// Trigger a real polite toast via mock ImportResult to verify ToastItem and 24x24 close button.
await importTrigger.click();
await importDialog.waitFor({ timeout: 5000 });
await importDialog.locator('textarea#import-pem-input').fill(
  '-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----\n'
  + '-----BEGIN ED25519_SIGNING_KEY_V1-----\nBBBB\n-----END ED25519_SIGNING_KEY_V1-----',
);
await importDialog.locator('.dialog-footer button.btn-glow').click();
const liveToast = politeRegion.locator('.toast.toast-success');
await liveToast.waitFor({ timeout: 5000 });
const toastCloseBtn = liveToast.locator('button.toast-close');
const toastCloseBox = await toastCloseBtn.boundingBox();
check('live toast renders in polite region with named 24x24px close button and hidden glyph',
  (await liveToast.getAttribute('role')) === null
  && (await toastCloseBtn.getAttribute('aria-label')) === 'Dismiss notification'
  && (await toastCloseBtn.locator('span[aria-hidden="true"]').count()) === 1
  && !!toastCloseBox && toastCloseBox.width >= 24 && toastCloseBox.height >= 24,
  toastCloseBox ? `${Math.round(toastCloseBox.width)}x${Math.round(toastCloseBox.height)}` : 'no box');
await toastCloseBtn.click();
await liveToast.waitFor({ state: 'detached', timeout: 1500 });
check('clicking toast close immediately dismisses the toast', (await liveToast.count()) === 0);

// Reduced motion clears both animation-duration and staggered animation-delay on card 1 (80ms default).
const delayBeforeReduced = await page.evaluate(() => {
  const card = document.querySelectorAll('.identity-card')[1];
  return card ? getComputedStyle(card).animationDelay : null;
});
await page.emulateMedia({ reducedMotion: 'reduce' });
const reducedMotion = await page.evaluate(() => {
  const card = document.querySelectorAll('.identity-card')[1];
  if (!card) return null;
  const cs = getComputedStyle(card);
  return { duration: cs.animationDuration, delay: cs.animationDelay };
});
check('prefers-reduced-motion zeroes staggered animation-delay and minimizes animation-duration',
  delayBeforeReduced !== null
  && delayBeforeReduced !== '0s'
  && !!reducedMotion
  && reducedMotion.delay === '0s'
  && parseFloat(reducedMotion.duration) <= 0.001,
  JSON.stringify({ before: delayBeforeReduced, after: reducedMotion }));
await page.emulateMedia({ reducedMotion: 'no-preference' });

// --- The console must be clean -------------------------------------------
check('browser console has no errors', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));

if (process.env.VAULT_SCREENSHOT) {
  await page.screenshot({ path: process.env.VAULT_SCREENSHOT, fullPage: true });
}
await browser.close();

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
