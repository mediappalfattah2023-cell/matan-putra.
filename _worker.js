export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Server-side proxy for Tahlil & Doa, avoiding browser CORS issues.
    if ((url.pathname === "/quran-data/tahlil" || url.pathname === "/api/quran-data/tahlil") && request.method === "GET") {
      try {
        let upstream = await fetch("https://equran.id/api/doa?grup=tahlil", {
          headers: { "Accept": "application/json" }
        });
        let payload = await upstream.json();
        let rows = Array.isArray(payload?.data) ? payload.data :
          Array.isArray(payload?.data?.data) ? payload.data.data : [];

        // Some API records use different group labels; retrieve the full list
        // and filter the Tahlil collection by group/tag when needed.
        if (!upstream.ok || !rows.length) {
          upstream = await fetch("https://equran.id/api/doa", {
            headers: { "Accept": "application/json" }
          });
          payload = await upstream.json();
          const all = Array.isArray(payload?.data) ? payload.data :
            Array.isArray(payload?.data?.data) ? payload.data.data : [];
          rows = all.filter(item => {
            const group = String(item.grup || item.group || item.kategori || "").toLowerCase();
            const tags = Array.isArray(item.tag) ? item.tag.map(t =>
              typeof t === "string" ? t : String(t?.nama || t?.name || "")
            ).join(" ").toLowerCase() : String(item.tag || "").toLowerCase();
            return group.includes("tahlil") || tags.includes("tahlil");
          });
        }

        if (!upstream.ok && !rows.length) {
          return Response.json({ status: "error", message: "Sumber doa tidak merespons." }, { status: 502 });
        }
        return Response.json({ status: "success", data: rows }, {
          headers: { "Cache-Control": "public, max-age=900" }
        });
      } catch (error) {
        return Response.json({ status: "error", message: "Gagal mengambil data Tahlil & Doa." }, { status: 502 });
      }
    }

    // Route API requests through the Cloudflare service binding.
    if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
      url.pathname = url.pathname.slice(4) || "/";
      return env.API.fetch(new Request(url.toString(), request));
    }

    // Explicitly serve the app shell at the root path.
    if (url.pathname === "/") {
      url.pathname = "/index.html";
      return env.ASSETS.fetch(new Request(url.toString(), request));
    }

    return env.ASSETS.fetch(request);
  }
};