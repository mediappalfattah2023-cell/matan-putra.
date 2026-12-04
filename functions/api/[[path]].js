export async function onRequest({ request, env }) {
  if (!env.API) {
    return new Response(JSON.stringify({
      status: "error",
      pesan: "Service API belum terhubung pada Pages."
    }), {
      status: 503,
      headers: { "Content-Type": "application/json; charset=utf-8" }
    });
  }

  const url = new URL(request.url);
  if (url.pathname === "/api") {
    url.pathname = "/";
  } else if (url.pathname.startsWith("/api/")) {
    url.pathname = url.pathname.slice(4);
  } else {
    return new Response("Not found", { status: 404 });
  }

  const upstream = new Request(url.toString(), request);
  return env.API.fetch(upstream);
}
