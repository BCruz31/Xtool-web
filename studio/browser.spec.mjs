import {test,expect} from "@playwright/test";
test.use({viewport:{width:390,height:844},isMobile:true,hasTouch:true});
test("navigation and artifact handoff",async({page})=>{
 await page.route("https://xtool-import.earth2city.workers.dev/**",async route=>{
 const path=new URL(route.request().url()).pathname;
 await route.fulfill({json:path==="/health"?{authentication:"passed",storage:"passed"}:{key:"imports/12345678-1234-1234-1234-123456789abc.ipa"}});
 });
 await page.goto("http://localhost:8000/");
 await page.getByRole("button",{name:"Import IPA",exact:true}).first().click();
 await page.locator("#import-panel input[name=token]").fill("test");
 await page.locator("#import-check").click();
 await page.locator("#import-panel input[name=url]").fill("https://example.com/test.ipa");
 await page.locator("#import-import").click();
 await page.locator("#use-artifact").click();
 await expect(page.locator("#sign-panel")).toBeVisible();
 await expect(page.locator("#key")).toHaveValue("imports/12345678-1234-1234-1234-123456789abc.ipa");
 await expect(page.locator("#fields")).toHaveAttribute("disabled","");
 await expect(page.locator("#password")).toBeDisabled();
 await expect(page.locator("#appleID")).toBeDisabled();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBeTruthy();
});
test("Codemagic application selection",async({page})=>{
 await page.route("https://xtool-import.earth2city.workers.dev/studio/apps",route=>route.fulfill({json:{applications:[{id:"app1",name:"LEGACY"}]}}));
 await page.goto("http://localhost:8000/");
 await page.locator("#cm-connect").click();
 await expect(page.locator("#cm-app")).toHaveValue("app1");
});