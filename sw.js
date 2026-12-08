const CACHE="matan-putra-shell-v4";
const FILES=["./","./index.html","./brand-icon.svg","./brand-mark.svg","./ai-default-wallpaper.svg","./ai-default-wallpaper-light.svg","./native-notifications.js"];
self.addEventListener("install",event=>event.waitUntil((async()=>{const c=await caches.open(CACHE);await c.addAll(FILES);await self.skipWaiting()})()));
self.addEventListener("activate",event=>event.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith("matan-putra-shell-")&&k!==CACHE)await caches.delete(k);await self.clients.claim()})()));
self.addEventListener("fetch",event=>{
 const req=event.request;if(req.method!=="GET")return;
 const url=new URL(req.url);if(url.origin!==self.location.origin||url.pathname.includes("/__matan_cache__/"))return;
 if(req.mode==="navigate"){event.respondWith((async()=>{try{const r=await fetch(req);const c=await caches.open(CACHE);c.put("./index.html",r.clone());return r}catch{return (await caches.match("./index.html"))||Response.error()}})());return}
 event.respondWith((async()=>{const hit=await caches.match(req);if(hit)return hit;try{const r=await fetch(req);if(r.ok){const c=await caches.open(CACHE);c.put(req,r.clone())}return r}catch{return hit||Response.error()}})())
});