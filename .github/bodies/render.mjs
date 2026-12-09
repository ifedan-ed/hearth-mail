// Renders the ActiveSync bodies the activesync suite dumped
// (HEARTH_MAIL_BODY_DUMP) in WebKit at an iPhone's size, screenshots
// them, and reports text lines that overlap: two text boxes of different
// text nodes whose rectangles intersect by more than a third of the
// smaller one. Pictures named by cid: are given from the message's parts,
// as a phone shows its inline attachments. Branch eas-mime-repair-ci only.
import { webkit, devices } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';

const [dir, out] = process.argv.slice(2);
fs.mkdirSync(out, { recursive: true });
const browser = await webkit.launch();
const report = {};
for (const [label, options] of [['iphone', devices['iPhone 15 Pro']], ['narrow', { viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 }]]) {
const context = await browser.newContext(options);
for (const file of fs.readdirSync(dir).filter((f) => f.endsWith('.html')).sort()) {
  const page = await context.newPage();
  await page.setContent(fs.readFileSync(path.join(dir, file), 'utf8'), { waitUntil: 'load' });
  const result = await page.evaluate(() => {
    const boxes = [];
    const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
    let n = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.textContent.trim()) continue;
      n++;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const r of range.getClientRects()) {
        if (r.width > 1 && r.height > 1) boxes.push({ n, x: r.x, y: r.y + scrollY, w: r.width, h: r.height, t: node.textContent.trim().slice(0, 40) });
      }
    }
    const overlaps = [];
    for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
      const a = boxes[i], b = boxes[j];
      if (a.n === b.n) continue;
      const w = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x);
      const h = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y);
      if (w > 0 && h > 0 && w * h > Math.min(a.w * a.h, b.w * b.h) / 3) overlaps.push([a.t, b.t, Math.round(a.y), Math.round(b.y), Math.round(h)]);
    }
    return { textNodes: n, boxes: boxes.length, height: document.documentElement.scrollHeight, overlaps: overlaps.slice(0, 40), overlapCount: overlaps.length };
  });
  report[`${label}/${file}`] = { ...result, compat: await page.evaluate(() => document.compatMode) };
  // A page taller than WebKit can shoot (32767 device pixels) is shot one
  // window high; the window is never resized, which would change what
  // 100% heights mean.
  const shot = path.join(out, `${label}-` + file.replace(/\.html$/, '.png'));
  const fits = result.height * (options.deviceScaleFactor || 1) < 32000;
  await page.screenshot({ path: shot, fullPage: fits }).catch((err) => console.log(`${shot}: ${err.message}`));
  fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(report, null, 2));
  await page.close();
}
await context.close();
}
await browser.close();
fs.writeFileSync(path.join(out, 'report.json'), JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
