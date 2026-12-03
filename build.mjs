import { readFile, writeFile, mkdir, copyFile } from "node:fs/promises";
import { build } from "esbuild";

await mkdir("www", { recursive: true });
await copyFile("index.html", "www/index.html");
await copyFile("brand-mark.svg", "www/brand-mark.svg");
await copyFile("brand-icon.svg", "www/brand-icon.svg");
await build({
  entryPoints: ["native-notifications.js"],
  bundle: true,
  format: "iife",
  outfile: "www/native-notifications.js"
});
const path = "www/index.html";
let html = await readFile(path, "utf8");
const marker = '<script>\n// Sembunyikan tombol unduh saat halaman berjalan di dalam aplikasi Android Capacitor.';
if (!html.includes(marker)) throw new Error("Titik sisip bridge MATAN tidak ditemukan.");
html = html.replace(marker, '<script src="native-notifications.js"></script>\n' + marker);
await writeFile(path, html);
