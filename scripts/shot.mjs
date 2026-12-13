// The eye: render the console headlessly so the image can be read back. Uses Playwright from
// $PLAYWRIGHT_DIR, with the Chromium sandbox on, and only ever loads this console on loopback.
//   node shot.mjs <playwright-dir> <url> <out.png> <desktop|phone|WxH> <dark|light> [selectors to click, a||b]
import { createRequire } from "node:module";
import { join } from "node:path";
import { horizontalOverflow, layoutFindings, overlappingPairs, viewportSize, watchErrors } from "./page-checks.mjs";

const [dir, url, out, viewport, colorScheme, click] = process.argv.slice(2);
const { chromium } = createRequire(join(dir, "package.json"))("playwright");
const size = viewportSize(viewport, { desktop: { width: 1440, height: 900 }, phone: { width: 390, height: 844 } });
const browser = await chromium.launch({ chromiumSandbox: true });
const page = await (await browser.newContext({ viewport: size, colorScheme, deviceScaleFactor: 2 })).newPage();
const errors = watchErrors(page);
await page.goto(url, { waitUntil: "load" });
for (const sel of (click ?? "").split("||").filter(Boolean)) await page.click(sel);
// The page may not scroll sideways, and neither may the pane: it scrolls on its own, so a card clipped
// inside it never shows up on the document.
const overflow = await horizontalOverflow(page, [".pane"]);
const overlaps = await overlappingPairs(page, ".table tbody tr, .row, .sec-head");
await page.screenshot({ path: out });
await browser.close();
errors.push(...layoutFindings({ overflow, overlaps, what: "cards" }));
if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
