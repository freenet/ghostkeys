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

async function measureContrast(targetPage, selector, pseudo = null) {
  return targetPage.evaluate(async ({ sel, ps }) => {
    function parseRgb(str) {
      const m = /rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/.exec(str);
      if (!m) return null;
      return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
    }
    function blend(fg, bg) {
      const a = fg.a;
      return {
        r: fg.r * a + bg.r * (1 - a),
        g: fg.g * a + bg.g * (1 - a),
        b: fg.b * a + bg.b * (1 - a),
        a: 1,
      };
    }
    function lum(c) {
      const [r, g, b] = [c.r, c.g, c.b].map((v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }
    function ratio(c1, c2) {
      const l1 = lum(c1), l2 = lum(c2);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }
    function effectiveBg(el) {
      const layers = [];
      let cur = el;
      while (cur && cur.nodeType === 1) {
        const bg = parseRgb(getComputedStyle(cur).backgroundColor);
        if (bg && bg.a > 0) layers.push(bg);
        cur = cur.parentElement;
      }
      const rootBg = parseRgb(getComputedStyle(document.body).backgroundColor) || { r: 6, g: 8, b: 13, a: 1 };
      let acc = { ...rootBg, a: 1 };
      for (let i = layers.length - 1; i >= 0; i--) {
        acc = blend(layers[i], acc);
      }
      return acc;
    }
    function effectiveOpacity(el) {
      let op = 1;
      let cur = el;
      while (cur && cur.nodeType === 1) {
        op *= parseFloat(getComputedStyle(cur).opacity || '1');
        cur = cur.parentElement;
      }
      return op;
    }
    const el = document.querySelector(sel);
    if (!el) return null;
    // Wait for any finite fade-in entry animations on `el` or its ancestors to settle.
    const pendingAnims = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      for (const anim of cur.getAnimations()) {
        const timing = anim.effect?.getComputedTiming?.();
        if (timing && timing.iterations !== Infinity) {
          pendingAnims.push(anim.finished.catch(() => {}));
        }
      }
      cur = cur.parentElement;
    }
    if (pendingAnims.length > 0) await Promise.all(pendingAnims);
    const cs = ps ? getComputedStyle(el, ps) : getComputedStyle(el);
    const fgRaw = parseRgb(cs.color);
    if (!fgRaw) return null;
    const bg = effectiveBg(el);
    const op = ps ? parseFloat(cs.opacity || '1') * effectiveOpacity(el) : effectiveOpacity(el);
    const fg = blend({ ...fgRaw, a: fgRaw.a * op }, bg);
    return { ratio: Number(ratio(fg, bg).toFixed(2)), opacity: cs.opacity };
  }, { sel: selector, ps: pseudo });
}

const browser = await chromium.launch();
const page = await browser.newPage();

const consoleErrors = [];
const consoleLines = [];
page.on('console', (m) => {
  consoleLines.push(m.text());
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
const identityList = page.locator('ul.identity-stack');
check('identity stack uses semantic <ul> with role="list" and accessible name',
  (await identityList.count()) === 1
  && (await identityList.getAttribute('role')) === 'list'
  && (await identityList.getAttribute('aria-label')) === 'Identities');
const cards = await page.locator('li.identity-card').count();
check('three example identities render as semantic <li> cards with <article>',
  cards === 3
  && (await page.locator('li.identity-card > article.card-inner[aria-label^="Identity "]').count()) === 3,
  `got ${cards}`);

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
await returnBanner.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
check('"Stay here" dismisses the banner and moves focus to Export All',
  (await page.locator('.return-banner').count()) === 0
  && (await page.locator('#export-all-btn').evaluate((el) => document.activeElement === el)));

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
check('nag carries a Back up button with identity-scoped accessible name',
  (await backupBtn.count()) === 1
  && (await backupBtn.getAttribute('aria-label')) === 'Back up identity 7bNq2Wft');
check('Back up button is visible', await backupBtn.isVisible());
const btnBox = await backupBtn.boundingBox();
check('Back up button has a real hit area', !!btnBox && btnBox.width > 20 && btnBox.height > 14,
  btnBox ? `${Math.round(btnBox.width)}x${Math.round(btnBox.height)}` : 'no box');
const cardBackupLive = unbackedCard.locator('.card-backup-live-region[role="status"][aria-live="polite"][aria-atomic="true"]');
check('card backup polite live region is permanently mounted and initially empty',
  (await cardBackupLive.count()) === 1
  && (await cardBackupLive.innerText()).trim() === '');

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
check('download swaps the nag to an explicit confirmation with identity-scoped label and aria-describedby',
  (await confirmBtn.count()) === 1
  && (await confirmBtn.getAttribute('aria-label')) === 'I found the file for identity 7bNq2Wft'
  && (await confirmBtn.getAttribute('aria-describedby')) === 'card-backup-instructions-7bNq2Wft');
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'I found the file for identity 7bNq2Wft',
  null,
  { timeout: 5000 },
).catch(() => {});
check('swapping Back up to confirmation moves focus to I found the file',
  await confirmBtn.evaluate((el) => document.activeElement === el));
check('card backup live region announces instructions naming the downloaded file',
  (await cardBackupLive.count()) === 1
  && (await cardBackupLive.innerText()).includes(oneDl.suggestedFilename()));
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
check('confirmation offers to download again with identity-scoped label',
  (await againBtn.count()) === 1
  && (await againBtn.getAttribute('aria-label')) === 'Download again for identity 7bNq2Wft');
await againBtn.focus();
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
check('after downloading again, live region updates with newest file and focus stays on Download again',
  (await cardBackupLive.count()) === 1
  && (await cardBackupLive.innerText()).includes(againDl.suggestedFilename())
  && (await againBtn.evaluate((el) => document.activeElement === el)));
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
await unbackedCard.locator('.backup-nag').waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
check('confirming clears that key\'s reminder',
  (await unbackedCard.locator('.backup-nag').count()) === 0);
check('confirming card backup restores focus to Sign button and announces confirmation',
  (await unbackedCard.locator('button.action-sign').evaluate((el) => document.activeElement === el))
  && (await cardBackupLive.count()) === 1
  && /Backup confirmed/i.test(await cardBackupLive.innerText()));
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
const exportAllLive = page.locator('.vault-section > .backup-live-region[role="status"][aria-live="polite"][aria-atomic="true"]');
const vaultStatusLive = page.locator('.vault-section > .vault-status-live-region[role="status"][aria-live="polite"][aria-atomic="true"]');
check('Export All and vault status polite live regions are permanently mounted and initially empty',
  (await exportAllLive.count()) === 1
  && (await exportAllLive.innerText()).trim() === ''
  && (await vaultStatusLive.count()) === 1
  && (await vaultStatusLive.innerText()).trim() === '');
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
check('Export All shows one confirmation bar with region semantics',
  (await allBar.count()) === 1
  && (await allBar.getAttribute('role')) === 'region'
  && (await allBar.getAttribute('aria-label')) === 'Export all backup confirmation');
await page.waitForFunction(
  () => document.activeElement?.textContent?.trim() === 'I found the file',
  null,
  { timeout: 5000 },
).catch(() => {});
check('Export All bar moves focus to I found the file with aria-describedby and announces in live region',
  (await allBar.locator('button', { hasText: 'I found the file' }).evaluate((el) => document.activeElement === el))
  && (await allBar.locator('button', { hasText: 'I found the file' }).getAttribute('aria-describedby')) === 'export-all-backup-instructions'
  && (await exportAllLive.count()) === 1
  && (await exportAllLive.innerText()).includes(allDl.suggestedFilename()));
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
check('Dismiss hides the bar, clears export live region, and restores focus to Export All',
  (await allBar.count()) === 0
  && (await exportAllLive.innerText()).trim() === ''
  && (await exportAllBtn.evaluate((el) => document.activeElement === el)));
check('Dismiss leaves both reminders in place', (await page.locator('.backup-nag').count()) === 2);

const allSecond = await exportAll(exportAllBtn);
await page.waitForFunction(
  () => document.activeElement?.id === 'export-all-confirm-btn',
  null,
  { timeout: 5000 },
).catch(() => {});
const allAgainBtn = allBar.locator('button', { hasText: 'Download again' });
await allAgainBtn.focus();
const allAgain = await exportAll(allAgainBtn);
check('Export All bar can download again', ALL_NAME.test(allAgain.suggestedFilename()), allAgain.suggestedFilename());
check('each full export gets a different name',
  new Set([allDl, allSecond, allAgain].map((d) => d.suggestedFilename())).size === 3);
await page.waitForFunction((name) => {
  const e = document.querySelector('.vault-section > .backup-nag .backup-nag-text');
  return e && e.innerText.includes(name);
}, allAgain.suggestedFilename(), { timeout: 5000 }).catch(() => {});
check('after downloading again, the bar names the newest file',
  (await allBar.locator('.backup-nag-text').innerText()).includes(allAgain.suggestedFilename()));
check('after Export All Download again, live region updates and focus stays on Download again',
  (await exportAllLive.count()) === 1
  && (await exportAllLive.innerText()).includes(allAgain.suggestedFilename())
  && (await allAgainBtn.evaluate((el) => document.activeElement === el)));
check('card reminders survive the full export until confirmed',
  (await page.locator('.identity-card .backup-nag').count()) === 2);
await allBar.locator('button', { hasText: 'I found the file' }).click();
await page.waitForFunction(() => document.querySelectorAll('.backup-nag').length === 0, null, { timeout: 5000 }).catch(() => {});
await page.waitForFunction(
  () => /Backup confirmed/i.test(document.querySelector('.vault-status-live-region')?.innerText || ''),
  null,
  { timeout: 5000 },
).catch(() => {});
check('confirming the full export clears both reminders, restores focus to Export All, and announces confirmation',
  (await page.locator('.backup-nag').count()) === 0
  && (await exportAllBtn.evaluate((el) => document.activeElement === el))
  && (await vaultStatusLive.count()) === 1
  && /Backup confirmed/i.test(await vaultStatusLive.innerText()));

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
// 3xKm9Rvp is the highest tier, so it starts as the default and has no such button.
const setDefaultBtn7b = page.locator('.identity-card', { has: page.locator('code', { hasText: '7bNq2Wft' }) })
  .locator('button', { hasText: /^Set Default$/ });
check('Set Default button has identity-scoped aria-label preserving visible text',
  (await setDefaultBtn7b.getAttribute('aria-label')) === 'Set Default for identity 7bNq2Wft');
check('Remove button has identity-scoped aria-label preserving visible text',
  (await card3x.locator('button.action-delete').getAttribute('aria-label')) === 'Remove identity 3xKm9Rvp');

// Set Default moves focus to Sign button and announces default change instead of dropping focus to body.
await setDefaultBtn7b.focus();
await setDefaultBtn7b.click();
await page.waitForFunction(
  () => document.activeElement?.id === 'sign-btn-7bNq2Wft',
  null,
  { timeout: 5000 },
).catch(() => {});
check('Set Default moves focus to Sign button and announces default change',
  (await page.evaluate(() => document.activeElement?.id)) === 'sign-btn-7bNq2Wft'
  && /set as default/i.test(await vaultStatusLive.innerText()));
check('Set Default moves the badge to that identity and no other',
  (await page.locator('.identity-card', { has: page.locator('.default-badge') }).locator('code').allInnerTexts()).join() === '7bNq2Wft');

// Delete confirmation prompt exposes alert role, aria-describedby, contextual Yes/No labels, and moves/restores focus on No click and Escape.
await card3x.locator('button.action-delete').click();
const confirmPrompt = card3x.locator('.confirm-prompt');
await confirmPrompt.waitFor({ timeout: 5000 }).catch(() => {});
check('delete confirmation prompt exposes alert role',
  (await confirmPrompt.getAttribute('role')) === 'alert');
const confirmYesBtn = card3x.locator('button.action-confirm-yes');
const confirmNoBtn = card3x.locator('button', { hasText: /^No$/ });
check('delete confirmation Yes/No buttons have identity-scoped labels and aria-describedby',
  (await confirmYesBtn.getAttribute('aria-label')) === 'Yes, delete identity 3xKm9Rvp'
  && (await confirmNoBtn.getAttribute('aria-label')) === 'No, keep identity 3xKm9Rvp'
  && (await confirmYesBtn.getAttribute('aria-describedby')) === 'delete-confirm-prompt-3xKm9Rvp'
  && (await confirmNoBtn.getAttribute('aria-describedby')) === 'delete-confirm-prompt-3xKm9Rvp');
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'No, keep identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
check('clicking Remove moves focus to safe No confirmation button',
  await confirmNoBtn.evaluate((el) => document.activeElement === el));
// Cancel via clicking No button.
await confirmNoBtn.click();
await confirmPrompt.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'Remove identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
check('clicking No cancels inline delete confirmation and restores focus to Remove button',
  (await confirmPrompt.count()) === 0
  && (await card3x.locator('button.action-delete').evaluate((el) => document.activeElement === el)));
// Cancel via Escape from No, and Escape from Yes (waiting for No's async onmounted focus to settle first).
await card3x.locator('button.action-delete').click();
await confirmPrompt.waitFor({ timeout: 5000 }).catch(() => {});
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'No, keep identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
await page.keyboard.press('Escape');
await confirmPrompt.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'Remove identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
check('Escape on No cancels inline delete confirmation and restores focus to Remove button',
  (await confirmPrompt.count()) === 0
  && (await card3x.locator('button.action-delete').evaluate((el) => document.activeElement === el)));
await card3x.locator('button.action-delete').click();
await confirmPrompt.waitFor({ timeout: 5000 }).catch(() => {});
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'No, keep identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
await confirmYesBtn.focus();
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'Yes, delete identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
await page.keyboard.press('Escape');
await confirmPrompt.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
await page.waitForFunction(
  () => document.activeElement?.getAttribute?.('aria-label') === 'Remove identity 3xKm9Rvp',
  null,
  { timeout: 5000 },
).catch(() => {});
check('Escape on Yes cancels inline delete confirmation and restores focus to Remove button',
  (await confirmPrompt.count()) === 0
  && (await card3x.locator('button.action-delete').evaluate((el) => document.activeElement === el)));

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
check('background app-shell is marked inert while ImportDialog is open and ToastContainer stays outside #app-shell',
  await page.evaluate(() => {
    const shell = document.getElementById('app-shell');
    const dlg = document.getElementById('import-dialog');
    const toasts = document.querySelector('.toast-container');
    return !!shell && shell.inert === true && !!dlg && !shell.contains(dlg) && !!toasts && !shell.contains(toasts);
  }));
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
check('Escape closes ImportDialog, clears background inert, and restores focus to Import button',
  (await importDialog.count()) === 0
  && (await page.evaluate(() => {
    const shell = document.getElementById('app-shell');
    return !!shell && shell.inert === false && !shell.hasAttribute('inert');
  }))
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
check('background app-shell is marked inert while SignDialog is open',
  await page.evaluate(() => {
    const shell = document.getElementById('app-shell');
    const dlg = document.getElementById('sign-dialog');
    return !!shell && shell.inert === true && !!dlg && !shell.contains(dlg);
  }));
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
// Blur explicitly to document.body to prove Tab recovers focus into SignDialog and window-level Escape still closes it.
await page.evaluate(() => {
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
});
const blurredToBody = await page.evaluate(() => document.activeElement === document.body);
await page.keyboard.press('Tab');
const tabRecoveredIntoDialog = await page.evaluate(() => {
  const dlg = document.getElementById('sign-dialog');
  return !!dlg && dlg.contains(document.activeElement);
});
check('Tab from document.body recovers focus back inside SignDialog', blurredToBody && tabRecoveredIntoDialog);
await page.evaluate(() => {
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
});
const escapedFromBody = await page.evaluate(() => document.activeElement === document.body);
await page.keyboard.press('Escape');
await signDialog.waitFor({ state: 'detached', timeout: 5000 });
check('window-level Escape from document.body closes SignDialog, clears inert, and restores focus to Sign button',
  escapedFromBody
  && (await signDialog.count()) === 0
  && (await page.evaluate(() => {
    const shell = document.getElementById('app-shell');
    return !!shell && shell.inert === false && !shell.hasAttribute('inert');
  }))
  && (await signTrigger.evaluate((el) => document.activeElement === el)));

// Verify Cancel button close path also clears inert and restores focus.
await importTrigger.click();
await importDialog.waitFor({ timeout: 5000 });
await importDialog.locator('.dialog-footer button', { hasText: 'Cancel' }).click();
await importDialog.waitFor({ state: 'detached', timeout: 5000 });
check('Cancel button closes ImportDialog, clears inert, and restores focus to Import button',
  (await importDialog.count()) === 0
  && (await page.evaluate(() => {
    const shell = document.getElementById('app-shell');
    return !!shell && shell.inert === false && !shell.hasAttribute('inert');
  }))
  && (await importTrigger.evaluate((el) => document.activeElement === el)));

// --- Dark-theme WCAG 1.4.3 AA contrast check (ghostkeys#75) ---
const contrastReport = {
  appSubtitle: (await measureContrast(page, '.app-subtitle'))?.ratio,
  keyCount: (await measureContrast(page, '.key-count'))?.ratio,
  fpLabel: (await measureContrast(page, '.fp-label'))?.ratio,
  headerActionBtn: (await measureContrast(page, '#export-all-btn'))?.ratio,
  cardActionBtn: (await measureContrast(page, '.card-inner .action-btn'))?.ratio,
  appFooter: (await measureContrast(page, '.app-footer'))?.ratio,
  labelPlaceholder: await measureContrast(page, '.label-input', '::placeholder'),
};
check('dark-theme text elements and card placeholders meet WCAG AA >= 4.5:1 contrast with opacity 1',
  ['appSubtitle', 'keyCount', 'fpLabel', 'headerActionBtn', 'cardActionBtn', 'appFooter']
    .every((k) => typeof contrastReport[k] === 'number' && contrastReport[k] >= 4.5)
  && contrastReport.labelPlaceholder?.ratio >= 4.5
  && contrastReport.labelPlaceholder?.opacity === '1',
  JSON.stringify(contrastReport));

// Trigger a real polite toast via mock ImportResult to verify ToastItem, 24x24 close button, and focus-pause + hover-pause (WCAG 2.2.1).
await importTrigger.click();
await importDialog.waitFor({ timeout: 5000 });
const dialogContrast = {
  fieldLabel: (await measureContrast(page, '#import-dialog .field-label'))?.ratio,
  closeBtn: (await measureContrast(page, '#import-dialog .close-btn'))?.ratio,
  pemPlaceholder: await measureContrast(page, '#import-pem-input', '::placeholder'),
};
check('dialog .field-label, .close-btn, and ::placeholder meet WCAG AA >= 4.5:1 contrast',
  dialogContrast.fieldLabel >= 4.5
  && dialogContrast.closeBtn >= 4.5
  && dialogContrast.pemPlaceholder?.ratio >= 4.5
  && dialogContrast.pemPlaceholder?.opacity === '1',
  JSON.stringify(dialogContrast));
await importDialog.locator('textarea#import-pem-input').fill(
  '-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----\n'
  + '-----BEGIN ED25519_SIGNING_KEY_V1-----\nBBBB\n-----END ED25519_SIGNING_KEY_V1-----',
);
await importDialog.locator('.dialog-footer button.btn-glow').click();
const liveToast = politeRegion.locator('.toast.toast-success');
await liveToast.waitFor({ timeout: 5000 });
const toastCloseBtn = liveToast.locator('button.toast-close');
const toastCloseBox = await toastCloseBtn.boundingBox();
const successToastCloseContrast = (await measureContrast(page, '.toast-success .toast-close'))?.ratio;
check('live toast renders in polite region with named 24x24px close button, hidden glyph, and AA contrast',
  (await liveToast.getAttribute('role')) === null
  && (await toastCloseBtn.getAttribute('aria-label')) === 'Dismiss notification'
  && (await toastCloseBtn.locator('span[aria-hidden="true"]').count()) === 1
  && !!toastCloseBox && toastCloseBox.width >= 24 && toastCloseBox.height >= 24
  && typeof successToastCloseContrast === 'number' && successToastCloseContrast >= 4.5,
  toastCloseBox ? `${Math.round(toastCloseBox.width)}x${Math.round(toastCloseBox.height)}, contrast ${successToastCloseContrast}` : 'no box');
// Focus the toast close button and wait past the 5s auto-dismiss window to verify WCAG 2.2.1 pause-on-focus.
await toastCloseBtn.focus();
await page.waitForTimeout(5400);
check('polite toast pauses auto-dismiss while focused', (await liveToast.count()) === 1);
// Blur so the timer resumes, and confirm it actually auto-dismisses (proving the focus pause wasn't vacuous).
await page.evaluate(() => {
  if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
});
await liveToast.waitFor({ state: 'detached', timeout: 8500 }).catch(() => {});
check('polite toast auto-dismisses after focus leaves', (await liveToast.count()) === 0);

// Trigger a second polite toast (verifying timer restarts after drain) and verify BOTH hover-pause and resume-after-mouseleave.
await importTrigger.click();
await importDialog.waitFor({ timeout: 5000 });
await importDialog.locator('textarea#import-pem-input').fill(
  '-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----\n'
  + '-----BEGIN ED25519_SIGNING_KEY_V1-----\nBBBB\n-----END ED25519_SIGNING_KEY_V1-----',
);
await importDialog.locator('.dialog-footer button.btn-glow').click();
await liveToast.waitFor({ timeout: 5000 });
await liveToast.hover();
await page.waitForTimeout(5400);
check('polite toast pauses auto-dismiss while hovered', (await liveToast.count()) === 1);
await page.mouse.move(10, 10);
await liveToast.waitFor({ state: 'detached', timeout: 8500 }).catch(() => {});
check('polite toast restarts timer and auto-dismisses after mouse leaves', (await liveToast.count()) === 0);

// Trigger a third polite toast and verify immediate manual dismissal restores focus off document.body.
await importTrigger.click();
await importDialog.waitFor({ timeout: 5000 });
await importDialog.locator('textarea#import-pem-input').fill(
  '-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----\n'
  + '-----BEGIN ED25519_SIGNING_KEY_V1-----\nBBBB\n-----END ED25519_SIGNING_KEY_V1-----',
);
await importDialog.locator('.dialog-footer button.btn-glow').click();
await liveToast.waitFor({ timeout: 5000 });
const thirdToastClose = liveToast.locator('button.toast-close');
await thirdToastClose.focus();
await thirdToastClose.click();
await liveToast.waitFor({ state: 'detached', timeout: 1500 });
check('clicking toast close immediately dismisses the toast and keeps focus off document.body',
  (await liveToast.count()) === 0
  && (await importTrigger.evaluate((el) => document.activeElement === el)));

// --- Deleting identities tests previous-neighbor, next-neighbor, and empty-vault focus + external link cue ---
async function deleteCardAndWait(cardLoc) {
  const beforeCount = await page.locator('.identity-card').count();
  await cardLoc.locator('button.action-delete').click();
  await cardLoc.locator('button.action-confirm-yes').click();
  await page.waitForFunction(
    (expected) => document.querySelectorAll('.identity-card').length === expected,
    beforeCount - 1,
    { timeout: 5000 },
  );
}
// Currently 4 cards exist (3 example + mock1234). Delete last card -> previous neighbor (Hv5sRe8x).
await deleteCardAndWait(page.locator('.identity-card').last());
check('deleting the last identity moves focus to the previous card Sign button',
  (await page.evaluate(() => document.activeElement?.id)) === 'sign-btn-Hv5sRe8x');
// Delete first card (3xKm9Rvp) -> next neighbor (7bNq2Wft).
await deleteCardAndWait(page.locator('.identity-card').first());
check('deleting the first identity moves focus to the next card Sign button',
  (await page.evaluate(() => document.activeElement?.id)) === 'sign-btn-7bNq2Wft');
// Delete remaining two cards -> empty vault moves focus to Import button.
await deleteCardAndWait(page.locator('.identity-card').first());
await deleteCardAndWait(page.locator('.identity-card').first());
check('deleting all identities moves focus to Import button and announces removal',
  (await page.locator('.empty-vault').count()) === 1
  && (await importTrigger.evaluate((el) => document.activeElement === el))
  && (await vaultStatusLive.count()) === 1
  && /removed/i.test(await vaultStatusLive.innerText()));
const externalLink = page.locator('.empty-vault a.link-text[target="_blank"]');
check('empty-state external link indicates new-tab behavior for screen readers',
  (await externalLink.count()) === 1
  && (await externalLink.getAttribute('rel'))?.includes('noopener')
  && /opens in a new tab/i.test(await externalLink.innerText()));
const emptyHintContrast = (await measureContrast(page, '.empty-hint'))?.ratio;
check('empty-state .empty-hint meets WCAG AA >= 4.5:1 contrast',
  typeof emptyHintContrast === 'number' && emptyHintContrast >= 4.5, String(emptyHintContrast));

// --- Error toast persists while a coexisting polite toast auto-dismisses, and clears contrast (WCAG 2.2.1 & 1.4.3) ---
const errPage = await browser.newPage();
const errPageErrors = [];
errPage.on('pageerror', (e) => errPageErrors.push(`errPage pageerror: ${e.message}`));
await errPage.goto(`${VAULT_URL}#import=bad`, { waitUntil: 'networkidle' });
const errToast = errPage.locator('.toast-container > .toast-region[role="alert"][aria-live="assertive"] .toast.toast-error');
await errToast.waitFor({ timeout: 10000 });
const errToastCloseContrast = (await measureContrast(errPage, '.toast-error .toast-close'))?.ratio;
check('error toast close button meets WCAG AA >= 4.5:1 contrast on opaque toast background',
  typeof errToastCloseContrast === 'number' && errToastCloseContrast >= 4.5, String(errToastCloseContrast));
// Trigger a polite toast alongside the error toast so the timer loop actively runs and filters out the error toast.
// Also verify Tab/Shift+Tab stays trapped inside #import-dialog even while a non-inert .toast-close button exists outside #app-shell.
await errPage.locator('#import-vault-btn').click();
const errImportDlg = errPage.locator('#import-dialog');
await errImportDlg.waitFor({ timeout: 5000 });
let escapedToExternalToast = false;
for (let i = 0; i < 6; i++) {
  await errPage.keyboard.press('Tab');
  const inside = await errPage.evaluate(() => {
    const dlg = document.getElementById('import-dialog');
    return !!dlg && dlg.contains(document.activeElement);
  });
  if (!inside) { escapedToExternalToast = true; break; }
}
await errImportDlg.locator('button.close-btn').focus();
await errPage.keyboard.press('Shift+Tab');
const shiftTabStayedInside = await errPage.evaluate(() => {
  const dlg = document.getElementById('import-dialog');
  return !!dlg && dlg.contains(document.activeElement);
});
check('JS Tab/Shift+Tab trap contains focus inside ImportDialog even when external non-inert toast-close exists',
  !escapedToExternalToast && shiftTabStayedInside);
await errImportDlg.locator('textarea#import-pem-input').fill(
  '-----BEGIN GHOSTKEY_CERTIFICATE_V1-----\nAAAA\n-----END GHOSTKEY_CERTIFICATE_V1-----\n'
  + '-----BEGIN ED25519_SIGNING_KEY_V1-----\nBBBB\n-----END ED25519_SIGNING_KEY_V1-----',
);
await errImportDlg.locator('.dialog-footer button.btn-glow').click();
const errPagePoliteToast = errPage.locator('.toast-container > .toast-region[role="status"][aria-live="polite"] .toast.toast-success');
await errPagePoliteToast.waitFor({ timeout: 5000 });
await errPagePoliteToast.waitFor({ state: 'detached', timeout: 8500 }).catch(() => {});
check('coexisting polite toast auto-dismisses while error toast persists past 5 seconds',
  (await errPagePoliteToast.count()) === 0
  && (await errToast.count()) === 1
  && errPageErrors.length === 0,
  errPageErrors.join(' | '));
await errToast.locator('button.toast-close').click();
await errToast.waitFor({ state: 'detached', timeout: 1500 });
check('error toast dismisses when user clicks close button', (await errToast.count()) === 0);
await errPage.close();

// Reload cleanly for reduced-motion check on identity cards.
await page.reload({ waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });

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

// --- Remove reaches the delegate, and only then drops the card (ghostkeys#72)
const cardFor = (fp) => page.locator('.identity-card', { has: page.locator('code', { hasText: fp }) });
const sawDelete = (fp) => consoleLines.some((l) => l.includes(`stub received DeleteGhostKey ${fp}`));
const removeCard = async (fp) => {
  await cardFor(fp).locator('button.action-delete').click();
  await cardFor(fp).locator('button.action-confirm-yes').click();
};
// `false` rather than a thrown timeout, so one failure still reports the rest.
const eventually = (promise) => promise.then(() => true, () => false);

await page.goto(`${VAULT_URL}#refuse-delete`, { waitUntil: 'networkidle' });
await page.reload({ waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });
consoleLines.length = 0;
const removalStatus = page.locator('.vault-section > .vault-status-live-region');
const focused = () => page.evaluate(() => document.activeElement?.id);
check('no delete is sent before the user asks', !sawDelete('7bNq2Wft'));
await removeCard('7bNq2Wft');
await page.waitForTimeout(300);
check('the delegate receives the delete', sawDelete('7bNq2Wft'));
check('the card stays until the delegate replies', (await cardFor('7bNq2Wft').count()) === 1);
check('the card says it is being removed',
  (await cardFor('7bNq2Wft').getByText('Removing').count()) === 1);
check('keyboard focus stays on the card while it is being removed',
  (await focused()) === 'removing-7bNq2Wft');
check('removal is not announced before the delegate confirms it',
  !/removed/i.test(await removalStatus.innerText()));
check('a second Remove cannot be started while the first is pending',
  (await cardFor('7bNq2Wft').locator('button.action-delete, button.action-confirm-yes').count()) === 0);
check('the card goes once the delegate replies Deleted',
  await eventually(cardFor('7bNq2Wft').waitFor({ state: 'detached', timeout: 10000 })));
check('removal is announced once confirmed', /removed/i.test(await removalStatus.innerText()));

await removeCard('Hv5sRe8x');
check('a refused delete shows the reason',
  await eventually(page.getByText('stub refuses to delete this one').waitFor({ timeout: 10000 })));
check('the delegate received the refused delete', sawDelete('Hv5sRe8x'));
check('a refused delete keeps the card', (await cardFor('Hv5sRe8x').count()) === 1);
check('a refused delete returns focus to Remove',
  (await focused()) === 'remove-btn-Hv5sRe8x');
check('a refused delete leaves Remove available to retry',
  (await cardFor('Hv5sRe8x').locator('button.action-delete').count()) === 1);

// --- The default badge follows the delegate --------------------------------
const defaultShown = () => page.locator('.identity-card', { has: page.locator('.default-badge') })
  .locator('code').allInnerTexts().then((fps) => fps.join());
const defaultBecomes = async (fp) => {
  await cardFor(fp).locator('.default-badge').waitFor({ timeout: 5000 }).catch(() => {});
  return (await defaultShown()) === fp;
};
// The delegate stores this choice but resolves the default to a key that can sign.
await page.goto(`${VAULT_URL}#lost-key`, { waitUntil: 'networkidle' });
await page.reload({ waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });
await defaultBecomes('3xKm9Rvp');
await cardFor('Hv5sRe8x').locator('button', { hasText: /^Set Default$/ }).click();
check('Set Default on an identity that cannot sign says it is not the default',
  await eventually(page.getByText('Hv5sRe8x is not the default').waitFor({ timeout: 5000 })));
check('Set Default on an identity that cannot sign leaves the badge on the one in use',
  (await defaultShown()) === '3xKm9Rvp', await defaultShown());
check('Set Default on an identity that cannot sign is not announced as done',
  !/set as default/i.test(await removalStatus.innerText()));

await page.goto(`${VAULT_URL}#refuse-default`, { waitUntil: 'networkidle' });
await page.reload({ waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });
check('the default the delegate reports is badged at startup', await defaultBecomes('3xKm9Rvp'), await defaultShown());
const refusedDefaultBtn = cardFor('7bNq2Wft').locator('button', { hasText: /^Set Default$/ });
await refusedDefaultBtn.focus();
await refusedDefaultBtn.click();
check('a refused Set Default shows the reason',
  await eventually(page.getByText('stub refuses to change the default').waitFor({ timeout: 5000 })));
check('a refused Set Default leaves the badge where it was', (await defaultShown()) === '3xKm9Rvp', await defaultShown());
check('a refused Set Default is not announced as done',
  !/set as default/i.test(await removalStatus.innerText()));
check('a refused Set Default stays focused and available to retry',
  (await focused()) === 'set-default-btn-7bNq2Wft');

await removeCard('3xKm9Rvp');
check('removing the default identity badges the one that takes over', await defaultBecomes('7bNq2Wft'), await defaultShown());

const topTierCert = '-----BEGIN GHOSTKEY CERTIFICATE-----\nstub-fp:TopTier1\n-----END GHOSTKEY CERTIFICATE-----';
const topTierKey = '-----BEGIN SIGNING KEY-----\nmock\n-----END SIGNING KEY-----';
await page.locator('#import-vault-btn').click();
await page.locator('.dialog textarea').fill(JSON.stringify({
  fingerprint: 'TopTier1', certificate_pem: topTierCert, signing_key_pem: topTierKey,
  label: null, delegate_info: 'donation_amount:1000',
}));
await page.locator('.dialog .dialog-footer button.btn-glow').click();
check('importing an identity that becomes the default badges it', await defaultBecomes('TopTier1'), await defaultShown());

const b64 = (text) => Buffer.from(text).toString('base64');
await page.goto(`${VAULT_URL}#import=${b64(topTierCert)}.${b64(topTierKey)}`, { waitUntil: 'networkidle' });
await page.reload({ waitUntil: 'networkidle' });
check('an identity imported from a link at startup is badged if it becomes the default',
  await defaultBecomes('TopTier1'), await defaultShown());
await page.goto(VAULT_URL, { waitUntil: 'networkidle' });

// --- No file? The backup text itself (ghostkeys#73) ------------------------
// Firefox and Safari block the download silently under the gateway's shell
// CSP (freenet-core#6629), so the user must always have a way to keep a copy
// that does not depend on a file arriving. It is the private key, so it is
// hidden until the user has read the warning and asked for it.
await page.reload({ waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });
const fbCard = page.locator('.identity-card', { has: page.locator('code', { hasText: '7bNq2Wft' }) });
const [fbDl] = await Promise.all([page.waitForEvent('download', { timeout: 10000 }),
  fbCard.locator('button', { hasText: 'Back up' }).click()]);
const fbFile = await readDownload(fbDl);
const fbNagText = await fbCard.locator('.backup-nag-text').innerText();
check('confirmation says a blocked download is possible and what to do',
  /block/i.test(fbNagText) && /copy the backup text/i.test(fbNagText), fbNagText);
check('backup text is not on screen before it is asked for',
  (await fbCard.locator('textarea').count()) === 0);
await fbCard.locator('button', { hasText: 'Copy the backup text instead' }).click();
const keyWarning = fbCard.locator('.backup-key-warning');
await keyWarning.waitFor({ timeout: 5000 }).catch(() => {});
check('asking for the text first shows a private-key warning',
  /private key/i.test(await keyWarning.innerText().catch(() => '')));
check('the warning alone does not reveal the text', (await fbCard.locator('textarea').count()) === 0);
await fbCard.locator('button', { hasText: 'Show the backup text' }).click();
const fbText = fbCard.locator('textarea.backup-text');
await fbText.waitFor({ timeout: 5000 }).catch(() => {});
const shown = await fbText.inputValue().catch(() => '');
check('the text shown is exactly the backup file', shown.length > 0 && shown === fbFile, shown.slice(0, 40));
check('the text box is read-only', await fbText.evaluate((t) => t.readOnly).catch(() => false));
check('revealing does not clear the reminder', (await fbCard.locator('.backup-nag').count()) === 1);
await fbCard.locator('button', { hasText: 'Copy' }).first().click();
await fbCard.locator('.copy-status').waitFor({ timeout: 5000 }).catch(() => {});
check('Copy reports whether it worked', (await fbCard.locator('.copy-status').count()) === 1);
await fbCard.locator('button', { hasText: 'Hide' }).click();
await page.waitForTimeout(300);
check('Hide puts the text away', (await fbCard.locator('textarea').count()) === 0);
await fbCard.locator('button', { hasText: 'Copy the backup text instead' }).click();
check('re-opening starts at the warning, not the text',
  (await fbCard.locator('textarea').count()) === 0 && (await fbCard.locator('.backup-key-warning').count()) === 1);
await fbCard.locator('button', { hasText: 'Show the backup text' }).click();
await fbCard.locator('button', { hasText: 'I saved it somewhere safe' }).click();
await page.waitForTimeout(600);
check('saying the text is saved clears that key\'s reminder',
  (await fbCard.locator('.backup-nag').count()) === 0);
check('the other key still nags', (await page.locator('.backup-nag').count()) === 1);

// The Export All bar has the same way out.
const [fbAll] = await Promise.all([page.waitForEvent('download', { timeout: 10000 }), exportAllBtn.click()]);
await allBar.waitFor({ timeout: 5000 }).catch(() => {});
const fbAllFile = await readDownload(fbAll);
await allBar.locator('button', { hasText: 'Copy the backup text instead' }).click();
await allBar.locator('button', { hasText: 'Show the backup text' }).click();
const allShown = await allBar.locator('textarea.backup-text').inputValue().catch(() => '');
check('Export All text is exactly the full backup file', allShown.length > 0 && allShown === fbAllFile);
await allBar.locator('button', { hasText: 'Dismiss' }).click();
await page.waitForTimeout(300);
check('dismissing the bar takes the text off screen',
  (await page.locator('textarea.backup-text').count()) === 0);

// --- Import takes back what the vault gives out (ghostkeys#71) -----------
// Pasted or picked as a file, single or full backup. The PEM inside the JSON
// has to reach the delegate as PEM, not as the `\n`-escaped JSON string.
const importBtn = page.locator('.header-actions button', { hasText: 'Import' });
const dialog = page.locator('.dialog');
const submit = dialog.locator('.dialog-footer button.btn-glow');
const deadKeyWarning = page.getByText(/private key is gone|can no longer sign/i);
check('the lost-key warning shows before the restore', (await deadKeyWarning.count()) > 0);
await importBtn.click();
await dialog.locator('textarea').fill(fbAllFile);
check('a pasted full backup is recognised as 3 identities',
  (await submit.innerText()) === 'Import 3 identities' && await submit.isEnabled(), await submit.innerText());
await dialog.locator('textarea').fill(fbFile.slice(0, Math.floor(fbFile.length / 2)));
const truncErr = await dialog.locator('.error-banner').innerText().catch(() => '');
check('a truncated backup is refused with a position, not the key',
  /line \d+, column \d+/.test(truncErr) && !/BEGIN/.test(truncErr) && await submit.isDisabled(), truncErr);
await dialog.locator('textarea').fill('');
await dialog.locator('input[type=file]').setInputFiles({
  name: fbDl.suggestedFilename(), mimeType: 'application/json', buffer: Buffer.from(fbFile),
});
await dialog.locator('.picked-file').waitFor({ timeout: 5000 }).catch(() => {});
check('a picked backup file is named, not dumped on screen',
  (await dialog.locator('.picked-file').innerText().catch(() => '')).includes(fbDl.suggestedFilename())
  && (await dialog.locator('textarea').count()) === 0);
check('a picked single-key backup is importable',
  (await submit.innerText()) === 'Import Identity' && await submit.isEnabled(), await submit.innerText());
await submit.click();
await dialog.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
check('importing a backup closes the dialog and says so',
  (await dialog.count()) === 0
  && /Imported 1 identity/.test(await page.locator('.toast').last().innerText().catch(() => '')));

await page.waitForTimeout(600);
check('a successful restore rechecks and clears the lost-key warning',
  (await deadKeyWarning.count()) === 0);

// --- Restore: names, interruption, stale copies ---------------------------
const logged = (text) => consoleLines.filter((l) => l.includes(text)).length;
const stubBackup = (fp, label) => JSON.stringify({
  fingerprint: fp,
  certificate_pem: `-----BEGIN GHOSTKEY CERTIFICATE-----\nstub-fp:${fp}\n-----END GHOSTKEY CERTIFICATE-----`,
  signing_key_pem: '-----BEGIN SIGNING KEY-----\nmock\n-----END SIGNING KEY-----',
  label, delegate_info: 'donation_amount:5',
});
const restore = async (text) => {
  await importBtn.click();
  await dialog.locator('textarea').fill(text);
  await submit.click();
};
const nameBox = page.locator('.identity-card', { has: page.locator('code', { hasText: 'Hv5sRe8x' }) })
  .locator('input[type=text]');
check('the identity to be renamed by a restore starts unnamed', (await nameBox.inputValue()) === '');

// A revealed, copied Export All must not carry over to a different export.
await exportAllBtn.click();
await allBar.locator('button', { hasText: 'Copy the backup text instead' }).click();
await allBar.locator('button', { hasText: 'Show the backup text' }).click();
await allBar.locator('button', { hasText: 'Copy' }).first().click();
await allBar.locator('.copy-status').waitFor({ timeout: 5000 }).catch(() => {});

await restore(stubBackup('Hv5sRe8x', 'Restored name'));
await dialog.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
await page.waitForTimeout(300);
check('a restored name shows on the card already listed',
  (await nameBox.inputValue()) === 'Restored name', await nameBox.inputValue());
await nameBox.focus();
await nameBox.blur();
await page.waitForTimeout(300);
check('leaving the name box does not erase the restored name',
  logged('stub received SetLabel Hv5sRe8x []') === 0 && (await nameBox.inputValue()) === 'Restored name');

await restore(stubBackup('NewKey01', null));
await dialog.waitFor({ state: 'detached', timeout: 5000 }).catch(() => {});
await exportAllBtn.click();
await page.waitForTimeout(600);
check('a new export starts with no revealed text and no "Copied" status',
  (await allBar.locator('textarea').count()) === 0 && (await allBar.locator('.copy-status').count()) === 0);
await allBar.locator('button', { hasText: 'Dismiss' }).click();

const before = logged('stub received ImportGhostKey');
await restore(fbAllFile);
await page.keyboard.press('Escape');
await page.mouse.click(5, 5);
await page.waitForTimeout(100);
const cancel = dialog.locator('.dialog-footer button', { hasText: 'Cancel' });
check('the dialog cannot be closed while identities are still being restored',
  (await dialog.count()) === 1 && await cancel.isDisabled({ timeout: 1000 }).catch(() => false));
await dialog.waitFor({ state: 'detached', timeout: 8000 }).catch(() => {});
await page.waitForTimeout(1500);
check('every identity in the backup is restored',
  logged('stub received ImportGhostKey') - before === 3, `${logged('stub received ImportGhostKey') - before}`);

// --- Purchase link: the address is the only other copy of the key -----------
// Not the address that the example data already offers a way back to.
const WAY_BACK = 'FGP2peU98JWhtHoLeUgnBD9gazVd2FS5mZGe14WZrZfM';
const openPurchaseLink = async (fp, extra = '') => {
  const b64 = (text) => Buffer.from(text).toString('base64url');
  const tab = await browser.newPage();
  tab.on('pageerror', (e) => consoleErrors.push(`pageerror: ${e.message}`));
  await tab.goto(`${VAULT_URL}#import=${b64(`stub-fp:${fp} ${extra}`)}.${b64('mock')}`
    + `&return_to=${WAY_BACK}`);
  await tab.locator('.toast').first().waitFor({ timeout: 20000 }).catch(() => {});
  const seen = {
    toast: await tab.locator('.toast').first().innerText().catch(() => ''),
    errors: await tab.locator('.toast.toast-error').count(),
    hash: new URL(tab.url()).hash,
    cards: await tab.locator('.identity-card', { has: tab.locator('code', { hasText: fp }) }).count(),
    wayBack: await tab.getByText(`Return to ${WAY_BACK.slice(0, 8)}`).count(),
  };
  await tab.close();
  return seen;
};
const kept = await openPurchaseLink('Bought01');
check('a purchase link whose key is stored is cleared from the address',
  kept.hash === '' && kept.errors === 0 && kept.cards === 1 && kept.wayBack > 0, JSON.stringify(kept));
const lost = await openPurchaseLink('Bought02', 'stub-lost');
check('a purchase link whose key is not stored stays in the address, with a warning',
  lost.hash.startsWith('#import=') && lost.errors === 1 && /reload/.test(lost.toast)
    && lost.cards === 0 && lost.wayBack === 0, JSON.stringify(lost));
const refused = await openPurchaseLink('Bought03', 'stub-refused');
check('a failed import says why, and that the key is still in the address',
  refused.hash.startsWith('#import=') && refused.errors === 1
    && /could not store the signing key/.test(refused.toast) && /still in this page's address/.test(refused.toast)
    && refused.cards === 0 && refused.wayBack === 0, JSON.stringify(refused));

// --- Downloads inside the gateway shell (ghostkeys#73) ----------------------
// On a real node the vault is framed by the shell, whose CSP is
// `frame-src 'self'`. Firefox and Safari silently drop an `<a download>` started
// in the frame, so the vault must hand the file to the shell's download proxy
// (freenet-core#4067). The stand-in shell below only records what it is sent.
const shellUrl = new URL('/shell-under-test.html', process.env.VAULT_URL).href;
await page.route(shellUrl, (route) => route.fulfill({
  contentType: 'text/html',
  headers: { 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; frame-src 'self'" },
  body: `<!doctype html><script>
    window.downloads = [];
    addEventListener('message', (e) => {
      if (e.data && e.data.__freenet_shell__ && e.data.type === 'download') window.downloads.push(e.data);
    });
  </script><iframe width="900" height="700"
    sandbox="allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads allow-modals"
    src="${process.env.VAULT_URL}"></iframe>`,
}));
await page.goto(shellUrl);
const framed = page.frameLocator('iframe');
const framedCard = framed.locator('.identity-card', { has: framed.locator('code', { hasText: '7bNq2Wft' }) });
await framedCard.locator('button', { hasText: 'Back up' }).click({ timeout: 20000 });
await page.waitForFunction(() => window.downloads.length === 1, null, { timeout: 5000 }).catch(() => {});
const sent = await page.evaluate(() => window.downloads[0]);
const sentJson = sent ? Buffer.from(sent.base64, 'base64').toString('utf8') : '';
check('framed by the shell, Back up goes through the shell download proxy',
  !!sent && /^ghostkey-7bNq2Wft-.*\.json$/.test(sent.filename) && sent.mimeType === 'application/json'
    && JSON.parse(sentJson).fingerprint === '7bNq2Wft',
  sent ? sent.filename : 'no message reached the shell');
// The shell silently drops a second download within 2s.
const firstAt = Date.now();
await framedCard.locator('button', { hasText: 'Download again' }).click();
await page.waitForFunction(() => window.downloads.length === 2, null, { timeout: 6000 }).catch(() => {});
const gap = Date.now() - firstAt;
check('a quick "Download again" is held until the shell will accept it',
  (await page.evaluate(() => window.downloads.length)) === 2 && gap >= 1500, `${gap} ms`);


// --- The vault's move to another address (docs/vault-address-move.md) -----
const address = (url) => new URL(url).pathname;
await page.goto(VAULT_URL, { waitUntil: 'networkidle' });
await page.waitForSelector('.identity-card', { timeout: 20000 });
check('before the move, the old address says nothing of it',
  (await page.locator('#vault-moved, #old-address-hint').count()) === 0);

const mover = await browser.newPage();
mover.on('pageerror', (e) => consoleErrors.push(`pageerror: ${e.message}`));
await mover.goto(`${VAULT_URL}#moved`, { waitUntil: 'networkidle' });
const toNew = mover.locator('#vault-moved a');
await toNew.waitFor({ timeout: 20000 });
check('after the move, the old address links to the new one and still lists identities',
  (await toNew.getAttribute('href')) === address(process.env.NEW_VAULT_URL)
    && (await mover.locator('.identity-card').count()) > 0,
  await toNew.getAttribute('href'));

await mover.goto(process.env.NEW_VAULT_URL, { waitUntil: 'networkidle' });
await mover.waitForSelector('.identity-card', { timeout: 20000 });
const toOld = mover.locator('#old-address-hint a');
check('the new address links back to the old one',
  (await toOld.count()) === 1
    && (await toOld.getAttribute('href')) === address(VAULT_URL)
    && (await mover.locator('#vault-moved').count()) === 0);
await mover.locator('.action-delete').first().click();
check('the new address says that an older copy stays when an identity is deleted',
  /can only be deleted at the vault's old address/.test(
    await mover.locator('.confirm-prompt').first().textContent()));
await mover.close();

// --- The console must be clean -------------------------------------------
check('browser console has no errors', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));

if (process.env.VAULT_SCREENSHOT) {
  await page.screenshot({ path: process.env.VAULT_SCREENSHOT, fullPage: true });
}
await browser.close();

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
