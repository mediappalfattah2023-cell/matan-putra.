/**
 * MATAN PUTRA - Cloudflare Worker API
 * Required bindings:
 *   D1 database binding: DB
 *   Secret: ADMIN_API_KEY
 *   Secret: PENGURUS_API_KEY
 *
 * Deploy only after reviewing the API contract and connecting a secure sign-in flow.
 */
const corsHeaders = {
  "Content-Type": "application/json; charset=utf-8",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders });
}

function getRole(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (token && token === env.ADMIN_API_KEY) return "admin";
  if (token && token === env.PENGURUS_API_KEY) return "pengurus";
  return null;
}

function validDate(value) {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value)
    && !Number.isNaN(Date.parse(value + "T00:00:00Z"));
}

async function audit(env, action, details) {
  await env.DB.prepare(
    "INSERT INTO audit_logs (user_id, action, details) VALUES (NULL, ?, ?)"
  ).bind(action, JSON.stringify(details)).run();
}

async function handle(request, env) {
  if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
  if (!env.DB) return json({ status: "error", pesan: "Binding database DB belum tersedia." }, 500);

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, "") || "/";
  if (path === "/health" && request.method === "GET") {
    const row = await env.DB.prepare("SELECT COUNT(*) AS total FROM students WHERE active = 1").first();
    return json({ status: "ok", aplikasi: "MATAN PUTRA", database: "terhubung", total_santri: row.total });
  }

  const role = getRole(request, env);
  if (!role) return json({ status: "error", pesan: "Akses ditolak. Kunci tidak valid." }, 401);

  if (request.method === "GET" && path === "/students") {
    const result = await env.DB.prepare(
      "SELECT id, name AS nama, active AS aktif FROM students ORDER BY name"
    ).all();
    return json({ status: "ok", santri: result.results });
  }

  if (request.method === "GET" && path === "/activities") {
    const result = await env.DB.prepare(`
      SELECT a.id, a.name AS kegiatan, a.start_time AS mulai, a.end_time AS selesai,
        s.weekday AS hari_nomor,
        CASE s.weekday WHEN 1 THEN 'Senin' WHEN 2 THEN 'Selasa'
          WHEN 3 THEN 'Rabu' WHEN 4 THEN 'Kamis' WHEN 5 THEN 'Jumat'
          WHEN 6 THEN 'Sabtu' WHEN 7 THEN 'Minggu' END AS hari,
        s.instructor AS pengajar
      FROM activities a
      LEFT JOIN activity_schedule s ON a.id = s.activity_id
      WHERE a.active = 1
      ORDER BY a.id, s.weekday
    `).all();
    return json({ status: "ok", total_kegiatan: new Set(result.results.map(x => x.id)).size, jadwal: result.results });
  }

  if (request.method === "GET" && path === "/attendance") {
    const date = url.searchParams.get("date");
    if (date && !validDate(date)) return json({ status: "error", pesan: "Format tanggal harus YYYY-MM-DD." }, 400);
    let query = `
      SELECT at.id, at.student_id, st.name AS santri, at.activity_id,
        ac.name AS kegiatan, at.attendance_date AS tanggal, at.status,
        at.note AS catatan
      FROM attendance at
      JOIN students st ON st.id = at.student_id
      JOIN activities ac ON ac.id = at.activity_id
    `;
    const result = date
      ? await env.DB.prepare(query + " WHERE at.attendance_date = ? ORDER BY st.name, ac.name").bind(date).all()
      : await env.DB.prepare(query + " ORDER BY at.attendance_date DESC, st.name LIMIT 500").all();
    return json({ status: "ok", absensi: result.results });
  }

  if (request.method === "POST" && path === "/attendance") {
    let body;
    try { body = await request.json(); } catch { return json({ status: "error", pesan: "JSON tidak valid." }, 400); }
    const { student_id, activity_id, attendance_date, status, note = null } = body || {};
    const allowed = ["present", "absent", "permission", "sick"];
    if (!Number.isInteger(student_id) || !Number.isInteger(activity_id) ||
        !validDate(attendance_date) || !allowed.includes(status)) {
      return json({ status: "error", pesan: "Data absensi tidak lengkap atau tidak valid." }, 400);
    }
    const student = await env.DB.prepare("SELECT id FROM students WHERE id = ? AND active = 1").bind(student_id).first();
    const activity = await env.DB.prepare("SELECT id FROM activities WHERE id = ? AND active = 1").bind(activity_id).first();
    if (!student || !activity) return json({ status: "error", pesan: "Santri atau kegiatan tidak ditemukan/aktif." }, 404);

    await env.DB.prepare(`
      INSERT INTO attendance (student_id, activity_id, attendance_date, status, recorded_by, note)
      VALUES (?, ?, ?, ?, NULL, ?)
      ON CONFLICT(student_id, activity_id, attendance_date)
      DO UPDATE SET status = excluded.status, note = excluded.note
    `).bind(student_id, activity_id, attendance_date, status, note).run();
    await audit(env, "attendance.upsert", { student_id, activity_id, attendance_date, status, role });
    return json({ status: "ok", pesan: "Absensi berhasil disimpan." });
  }

  if (request.method === "GET" && path === "/points") {
    const result = await env.DB.prepare(`
      SELECT st.id AS student_id, st.name AS santri,
        ac.id AS activity_id, ac.name AS kegiatan,
        SUM(CASE WHEN at.status = 'absent' THEN 1 ELSE 0 END) AS total_alpa,
        CAST(SUM(CASE WHEN at.status = 'absent' THEN 1 ELSE 0 END) / 3 AS INTEGER) AS poin,
        SUM(CASE WHEN at.status = 'absent' THEN 1 ELSE 0 END) % 3 AS sisa_alpa
      FROM students st
      CROSS JOIN activities ac
      LEFT JOIN attendance at ON at.student_id = st.id AND at.activity_id = ac.id
      WHERE st.active = 1 AND ac.active = 1
      GROUP BY st.id, st.name, ac.id, ac.name
      ORDER BY st.name, ac.name
    `).all();
    return json({ status: "ok", aturan: "3 kali alpa pada kegiatan yang sama = 1 poin; sisa dibawa ke periode berikutnya.", poin: result.results });
  }

  if (request.method === "GET" && path === "/reports") {
    const settings = await env.DB.prepare("SELECT setting_key, setting_value FROM system_settings").all();
    const config = Object.fromEntries(settings.results.map(x => [x.setting_key, x.setting_value]));
    const start = config.start_date || "2026-12-01";
    const periodDays = Number(config.report_period_days || 14);
    const requestedEnd = url.searchParams.get("end");
    if (requestedEnd && !validDate(requestedEnd)) return json({ status: "error", pesan: "Format end harus YYYY-MM-DD." }, 400);
    const endDate = requestedEnd || new Date().toISOString().slice(0, 10);
    const result = await env.DB.prepare(`
      SELECT st.id AS student_id, st.name AS santri, ac.id AS activity_id,
        ac.name AS kegiatan,
        SUM(CASE WHEN at.status = 'present' THEN 1 ELSE 0 END) AS hadir,
        SUM(CASE WHEN at.status = 'absent' THEN 1 ELSE 0 END) AS alpa,
        SUM(CASE WHEN at.status = 'permission' THEN 1 ELSE 0 END) AS izin,
        SUM(CASE WHEN at.status = 'sick' THEN 1 ELSE 0 END) AS sakit
      FROM students st CROSS JOIN activities ac
      LEFT JOIN attendance at ON at.student_id = st.id AND at.activity_id = ac.id
        AND at.attendance_date >= ? AND at.attendance_date <= ?
      WHERE st.active = 1 AND ac.active = 1
      GROUP BY st.id, st.name, ac.id, ac.name
      ORDER BY st.name, ac.name
    `).bind(start, endDate).all();
    return json({ status: "ok", mulai: start, sampai: endDate, durasi_hari: periodDays, laporan: result.results });
  }

  if (request.method === "GET" && path === "/settings") {
    const result = await env.DB.prepare("SELECT setting_key, setting_value FROM system_settings ORDER BY setting_key").all();
    return json({ status: "ok", pengaturan: Object.fromEntries(result.results.map(x => [x.setting_key, x.setting_value])) });
  }

  return json({ status: "error", pesan: "Endpoint tidak ditemukan." }, 404);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (error) {
      console.error("MATAN PUTRA API error:", error);
      return json({ status: "error", pesan: "Terjadi kesalahan pada server/database." }, 500);
    }
  },
};
