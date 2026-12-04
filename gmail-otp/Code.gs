/**
 * MATAN PUTRA Gmail OTP sender
 * Deploy as Web App: Execute as Me; access Anyone.
 * Set Script Property MAILER_SECRET to a long random secret.
 * Never commit the real secret or paste it into chat.
 */
function doPost(e) {
  try {
    const body = JSON.parse((e && e.postData && e.postData.contents) || "{}");
    const expected = PropertiesService.getScriptProperties().getProperty("MAILER_SECRET");
    if (!expected || !body.secret || !constantTimeEquals_(String(body.secret), expected)) {
      return json_({ status: "error", pesan: "Unauthorized" });
    }
    if (body.action === "health") {
      return json_({ status: "ok", service: "MATAN PUTRA Gmail OTP" });
    }
    if (body.action !== "send_otp") {
      return json_({ status: "error", pesan: "Aksi tidak dikenal." });
    }
    const email = String(body.email || "").trim().toLowerCase();
    const code = String(body.code || "").trim();
    const minutes = Math.min(15, Math.max(5, Number(body.expires_minutes) || 10));
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code)) {
      return json_({ status: "error", pesan: "Email atau kode OTP tidak valid." });
    }
    MailApp.sendEmail({
      to: email,
      subject: "Kode verifikasi MATAN PUTRA",
      body: "Kode verifikasi MATAN PUTRA Anda: " + code +
        "\n\nKode berlaku " + minutes + " menit dan hanya dapat digunakan satu kali." +
        "\nJangan bagikan kode ini kepada siapa pun. Jika Anda tidak meminta kode ini, abaikan email ini.",
      name: "MATAN PUTRA"
    });
    return json_({ status: "ok", pesan: "OTP berhasil dikirim." });
  } catch (err) {
    return json_({ status: "error", pesan: "Pengiriman email gagal. Periksa otorisasi dan kuota Gmail." });
  }
}
function json_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
function constantTimeEquals_(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
