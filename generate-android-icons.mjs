import sharp from "sharp";
import { mkdir } from "node:fs/promises";
const source = "brand-icon.svg";
const root = "android/app/src/main/res";
const sizes = { mdpi:48, hdpi:72, xhdpi:96, xxhdpi:144, xxxhdpi:192 };
for (const [density,size] of Object.entries(sizes)) {
  const dir = `${root}/mipmap-${density}`;
  await mkdir(dir,{recursive:true});
  const png = await sharp(source).resize(size,size).png().toBuffer();
  await sharp(png).toFile(`${dir}/ic_launcher.png`);
  await sharp(png).toFile(`${dir}/ic_launcher_round.png`);
}
const drawable = `${root}/drawable-nodpi`;
await mkdir(drawable,{recursive:true});
const statDir = `${root}/drawable`;
await mkdir(statDir,{recursive:true});
const statSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024"><path d="M365 690 V400 L512 560 L659 400 V690" fill="none" stroke="#FFFFFF" stroke-width="78" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
await sharp(Buffer.from(statSvg)).resize(96,96).png().toFile(`${statDir}/ic_stat_matan.png`);

await sharp(source).resize(432,432).png().toFile(`${drawable}/matan_icon_foreground.png`);
const adaptive = `${root}/mipmap-anydpi-v26`;
await mkdir(adaptive,{recursive:true});
const xml = `<?xml version="1.0" encoding="utf-8"?>\n<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n    <background android:drawable="@color/matan_icon_background"/>\n    <foreground android:drawable="@drawable/matan_icon_foreground"/>\n</adaptive-icon>\n`;
await import("node:fs/promises").then(fs=>fs.writeFile(`${adaptive}/ic_launcher.xml`,xml));
await import("node:fs/promises").then(fs=>fs.writeFile(`${adaptive}/ic_launcher_round.xml`,xml));
const values = `${root}/values`;
await mkdir(values,{recursive:true});
await import("node:fs/promises").then(fs=>fs.writeFile(`${values}/matan_icon_colors.xml`,`<?xml version="1.0" encoding="utf-8"?>\n<resources><color name="matan_icon_background">#06291C</color></resources>\n`));
console.log("MATAN PUTRA launcher icons generated.");
