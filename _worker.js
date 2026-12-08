export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Deterministic date/time answers from the server, never model guesses.
    if (request.method === "POST" && ["/api/ai/chat", "/ai/chat"].includes(url.pathname)) {
      try {
        const body = await request.clone().json();
        const message = String(body?.message || "").toLocaleLowerCase("id-ID");
        const asksDate = message.includes("tanggal berapa") || message.includes("tanggal sekarang") || message.includes("sekarang tanggal") || message.includes("hari apa");
        const asksTime = message.includes("jam berapa") || message.includes("pukul berapa") || message.includes("sekarang jam") || message.includes("waktu sekarang");
        if (asksDate || asksTime) {
          const parts = Object.fromEntries(new Intl.DateTimeFormat("id-ID", {
            timeZone: "Asia/Jakarta", weekday: "long", day: "numeric", month: "long",
            year: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23"
          }).formatToParts(new Date()).map(x => [x.type, x.value]));
          const dateText = parts.weekday + ", " + parts.day + " " + parts.month + " " + parts.year;
          const timeText = parts.hour + ":" + parts.minute + " WIB";
          const reply = asksDate && asksTime ? "Sekarang " + dateText + ", pukul " + timeText + "." :
            asksDate ? "Hari ini " + dateText + "." : "Sekarang pukul " + timeText + ".";
          return Response.json({ status: "ok", reply, pending: null }, {
            headers: { "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" }
          });
        }
      } catch {}
    }

    // Tahlil & Doa proxy. Accept both public paths and normalize EQuran response.
    if (["/quran-data/tahlil", "/api/quran-data/tahlil"].includes(url.pathname) && request.method === "GET") {
      try {
        const parseRows = payload => Array.isArray(payload?.data) ? payload.data :
          Array.isArray(payload?.data?.data) ? payload.data.data : Array.isArray(payload) ? payload : [];
        let upstream = await fetch("https://equran.id/api/doa?grup=tahlil", { headers: { "Accept": "application/json" } });
        let payload = await upstream.json().catch(() => ({}));
        let rows = parseRows(payload);
        if (!upstream.ok || !rows.length) {
          upstream = await fetch("https://equran.id/api/doa", { headers: { "Accept": "application/json" } });
          payload = await upstream.json().catch(() => ({}));
          rows = parseRows(payload).filter(item => {
            const group = String(item.grup || item.group || item.kategori || "").toLocaleLowerCase("id-ID");
            const tags = Array.isArray(item.tag) ? item.tag.map(t => typeof t === "string" ? t : String(t?.nama || t?.name || "")).join(" ").toLocaleLowerCase("id-ID") : String(item.tag || "").toLocaleLowerCase("id-ID");
            const name = String(item.nama || item.name || item.judul || "").toLocaleLowerCase("id-ID");
            return group.includes("tahlil") || tags.includes("tahlil") || name.includes("tahlil");
          });
        }
        rows = rows.map(item => ({
          ...item, nama: item.nama || item.name || item.judul || "Bacaan Tahlil",
          ar: item.ar || item.arabic || item.teksArab || "",
          tr: item.tr || item.latin || item.teksLatin || "",
          idn: item.idn || item.arti || item.terjemah || item.translation || ""
        })).filter(item => item.ar || item.idn);
        if (!rows.length) return Response.json({ status: "error", message: "Data Tahlil belum tersedia dari EQuran.id." }, {
          status: 502, headers: { "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" }
        });
        return Response.json({ status: "success", data: rows }, {
          headers: { "Cache-Control": "public, max-age=900", "Access-Control-Allow-Origin": "*" }
        });
      } catch {
        return Response.json({ status: "error", message: "Sumber Tahlil sedang tidak dapat dihubungi." }, {
          status: 502, headers: { "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*" }
        });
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