import { LocalNotifications } from "@capacitor/local-notifications";
import { App } from "@capacitor/app";

window.MatanLocalNotifications = LocalNotifications;
window.MatanNativeApp = App;

// Teruskan tombol Back Android ke navigasi aplikasi.
App.addListener("backButton", async ({ canGoBack } = {}) => {
  try {
    if (typeof window.handleMatanBack === "function") {
      await window.handleMatanBack();
      return;
    }
    if (canGoBack) {
      window.history.back();
      return;
    }
    await App.minimizeApp();
  } catch (err) {
    console.warn("MATAN Android back:", err);
  }
});
