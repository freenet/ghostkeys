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

// --- The three example identities render ---------------------------------
const cards = await page.locator('.identity-card').count();
check('three example identities render', cards === 3, `got ${cards}`);

// --- The way back to the app the user left ------------------------------
const returnBanner = page.locator('.return-banner');
check('return-to-app banner renders', (await returnBanner.count()) === 1);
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
// The download itself is asserted, not just the UI that follows it: the page
// is served under the gateway's sandbox CSP, so this is the sandboxed download
// path real users get.
const [oneDl] = await Promise.all([page.waitForEvent('download', { timeout: 5000 }), backupBtn.click()]);
check('Back up hands the browser the single-key file',
  oneDl.suggestedFilename() === 'ghostkey-7bNq2Wft.json', oneDl.suggestedFilename());
check('the single-key file holds the key', (await readDownload(oneDl)).includes('signing_key_pem'));
await page.waitForTimeout(300);
const confirmBtn = unbackedCard.locator('button', { hasText: 'I found the file' });
check('download swaps the nag to an explicit confirmation', (await confirmBtn.count()) === 1);
check('the nag is still showing before confirmation',
  (await unbackedCard.locator('.backup-nag').count()) === 1);
const confirmText = await unbackedCard.locator('.backup-nag-text').innerText();
// ghostkeys#69: a user told only "Downloaded. Confirm you still have the
// file" had no name to search for and no idea where to look.
check('confirmation names the file it asks about',
  confirmText.includes('ghostkey-7bNq2Wft.json'), confirmText.slice(0, 80));
check('confirmation says where browsers put it',
  /Downloads folder/.test(confirmText) && /Ctrl\+J/.test(confirmText), confirmText);
check('confirmation does not claim the file reached the disk',
  !/^Downloaded/i.test(confirmText) && !/\bsaved\b/i.test(confirmText), confirmText.slice(0, 60));

// A user who cannot find the file must be able to get it again from here.
const againBtn = unbackedCard.locator('button', { hasText: 'Download again' });
check('confirmation offers to download again', (await againBtn.count()) === 1);
const [againDl] = await Promise.all([page.waitForEvent('download', { timeout: 5000 }), againBtn.click()]);
check('Download again hands over the same file again',
  againDl.suggestedFilename() === 'ghostkey-7bNq2Wft.json', againDl.suggestedFilename());
await page.waitForTimeout(300);
check('downloading again does not clear the reminder',
  (await unbackedCard.locator('.backup-nag').count()) === 1
  && (await confirmBtn.count()) === 1);

// The confirm prompt must belong to the key that was downloaded, and to no
// other. Dioxus reuses component state across re-renders, so a flag that was
// not bound to a fingerprint could offer to mark a different key backed up.
const otherCard = page.locator('.identity-card', { has: page.locator('code', { hasText: 'Hv5sRe8x' }) });
check('the other card is not offering to confirm a file it never downloaded',
  (await otherCard.locator('button', { hasText: 'I have the file' }).count()) === 0);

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
// The example stub exports the two un-backed-up identities.
const [allDl] = await Promise.all([
  page.waitForEvent('download', { timeout: 5000 }),
  page.locator('button', { hasText: 'Export All' }).click(),
]);
check('Export All hands the browser the full backup file',
  allDl.suggestedFilename() === 'ghostkeys-backup.json', allDl.suggestedFilename());
check('the full backup holds the keys', (await readDownload(allDl)).includes('signing_key_pem'));
await page.waitForTimeout(300);
const allBar = page.locator('.vault-section > .backup-nag');
check('Export All shows one confirmation bar', (await allBar.count()) === 1);
const allText = await allBar.locator('.backup-nag-text').innerText();
check('Export All bar names the file and counts correctly',
  allText.includes('ghostkeys-backup.json') && allText.includes('2 identities'), allText.slice(0, 80));
check('Export All bar says where browsers put it',
  /Downloads folder/.test(allText) && /Ctrl\+J/.test(allText), allText);
check('Export All bar does not claim the file reached the disk', !/^Downloaded/i.test(allText));
check('no "identity(s)"', !allText.includes('identity(s)'));
const [allAgain] = await Promise.all([
  page.waitForEvent('download', { timeout: 5000 }),
  allBar.locator('button', { hasText: 'Download again' }).click(),
]);
check('Export All bar can download again', allAgain.suggestedFilename() === 'ghostkeys-backup.json');
await page.waitForTimeout(300);
check('a card nag survives the full export until confirmed',
  (await stillNagging.locator('.backup-nag').count()) === 1);
await allBar.locator('button', { hasText: 'I found the file' }).click();
await page.waitForTimeout(600);
check('confirming the full export clears every reminder',
  (await page.locator('.backup-nag').count()) === 0);

// --- The console must be clean -------------------------------------------
check('browser console has no errors', consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));

if (process.env.VAULT_SCREENSHOT) {
  await page.screenshot({ path: process.env.VAULT_SCREENSHOT, fullPage: true });
}
await browser.close();

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
