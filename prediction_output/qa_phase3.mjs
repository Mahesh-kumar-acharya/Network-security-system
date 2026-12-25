export default async function run(page, ui) {
  await page.fill("#urlInput", "https://www.google.com");
  await page.click("#scanBtn");
  await page.waitForFunction(
    () => document.querySelector("#vText").textContent.length > 0,
    { timeout: 60000 },
  );
  await page.waitForTimeout(600);
  const verdict = await page.textContent("#vText");
  const riskLabel = await page.textContent("#riskLabel");
  const barWidth = await page.evaluate(
    () => document.querySelector("#riskBar").style.width,
  );
  const reasonCount = await page.locator(".reason").count();
  const historyItems = await page.locator(".history-item").count();
  const badges = await page.evaluate(() =>
    Array.from(document.querySelectorAll("#historyList .badge")).map(
      (b) => b.textContent,
    ),
  );
  const infoItems = await page.locator(".info-item").count();
  const mobileOk = await page.evaluate(() => {
    window.resizeTo(390, 844);
    return document.documentElement.scrollWidth <= window.innerWidth + 40;
  });
  await page.screenshot({
    path: "d:\\Network security system\\prediction_output\\ui_p3.png",
    fullPage: true,
  });
  return {
    verdict,
    riskLabel,
    barWidth,
    reasonCount,
    historyItems,
    badges,
    infoItems,
  };
}
