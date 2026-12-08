import { readFile, writeFile, mkdir, copyFile } from "node:fs/promises";
import { build } from "esbuild";

await mkdir("www", { recursive: true });
await copyFile("index.html", "www/index.html");
await copyFile("brand-mark.svg", "www/brand-mark.svg");
await copyFile("sw.js", "www/sw.js");
await copyFile("brand-icon.svg", "www/brand-icon.svg");
await copyFile("ai-default-wallpaper.svg", "www/ai-default-wallpaper.svg");
await copyFile("ai-default-wallpaper-light.svg", "www/ai-default-wallpaper-light.svg");
await build({
  entryPoints: ["native-notifications.js"],
  bundle: true,
  format: "iife",
  outfile: "www/native-notifications.js"
});
const path = "www/index.html";
let html = await readFile(path, "utf8");
const bridgeTag = '<script src="native-notifications.js"></script>';
if (!html.includes(bridgeTag)) {
  const headClose = html.indexOf("</head>");
  if (headClose < 0) {
    throw new Error("Penutup </head> tidak ditemukan.");
  }
  html = html.slice(0, headClose) + bridgeTag + "\n" + html.slice(headClose);
}
await writeFile(path, html);
