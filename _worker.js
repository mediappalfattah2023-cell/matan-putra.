export default {
  async fetch(request, env) {
    const url = new URL(request.url);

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