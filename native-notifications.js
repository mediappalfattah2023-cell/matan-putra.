import { LocalNotifications } from "@capacitor/local-notifications";
import { App } from "@capacitor/app";
window.MatanLocalNotifications = LocalNotifications;
window.MatanNativeApp = App;

// Gunakan handler back bawaan Capacitor agar tombol/gestur Android diteruskan ke aplikasi web.
App.addListener("backButton", () => {
  if (typeof window.handleMatanBack === "function") {
    window.handleMatanBack();
  }
});
