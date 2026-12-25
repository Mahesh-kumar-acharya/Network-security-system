export default async function run(page, ui) {
  await page.fill('#urlInput', 'https://www.google.com');
  await page.click('#scanBtn');
  await page.waitForFunction(() => document.querySelector('#vText').textContent.length > 0, { timeout: 60000 });
  const verdict = await page.textContent('#vText');
  const stats = (await page.textContent('.stats')).trim().replace(/\s+/g, ' ');
  const infoItems = await page.locator('.info-item').count();
  const infoSample = await page.evaluate(() =>
    Array.from(document.querySelectorAll('#infoGrid .info-item')).slice(0, 4).map(n => n.textContent.trim().replace(/\s+/g, ' '))
  );
  const feats = await page.locator('.feat').count();
  await page.screenshot({ path: 'd:\\Network security system\\prediction_output\\ui_result.png', fullPage: true });
  return { verdict, stats, infoItems, infoSample, feats };
}
