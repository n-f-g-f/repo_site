// PBA — Plan end reminders (Cloudflare Worker, daily cron).
// Emails each customer 14 and 3 days before access_rights.ends_at and sends the admin a summary.
// Runs on Cloudflare, so it works with the PC switched off. Reads the same D1 as the site (AUTH_DB).
// Each reminder is sent once per plan period: plan_reminders has UNIQUE(access_right_id, ends_at, kind),
// so extending a plan (new ends_at) starts a new cycle of reminders.

const FROM_EMAIL = "PBA <noreply@ptbballanalytics.com>";
const SITE = "https://ptbballanalytics.com";
const CONTACT_URL = `${SITE}/contact`;

// kind -> window of days left (inclusive). Windows, not exact days, so a missed run is caught the next day.
const REMINDERS = [
    { kind: "14d", minDays: 4, maxDays: 14 },
    { kind: "3d", minDays: 0, maxDays: 3 },
];

function log(event, data = {}) {
    try { console.log(JSON.stringify({ event, timestamp: new Date().toISOString(), ...data })); } catch (_) { /* silent */ }
}

function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function ptDate(iso) {
    const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(iso || ""));
    return m ? `${m[3]}-${m[2]}-${m[1]}` : String(iso || "");
}

const LEAGUE_NAMES = { betclic: "Liga Betclic", betclic_fem: "Liga Betclic Feminina", proliga: "Proliga" };
function leagueLabel(key) {
    const k = String(key || "").trim().toLowerCase();
    return LEAGUE_NAMES[k] || k.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

// Plans that need a reminder of this kind today and have not had it for this end date.
async function duePlans(db, r) {
    const res = await db.prepare(
        `SELECT a.id AS access_id, a.plan_code, a.billing_cycle, a.ends_at,
                CAST(julianday(a.ends_at) - julianday(date('now')) AS INTEGER) AS days_left,
                u.id AS user_id, u.email, u.full_name,
                (SELECT group_concat(l.league_key, ',') FROM access_leagues l WHERE l.access_right_id = a.id) AS leagues
         FROM access_rights a
         JOIN users u ON u.id = a.user_id
         WHERE a.is_active = 1 AND u.is_active = 1
           AND a.ends_at IS NOT NULL AND a.ends_at != ''
           AND (a.starts_at IS NULL OR a.starts_at = '' OR a.starts_at <= date('now'))
           AND julianday(a.ends_at) - julianday(date('now')) BETWEEN ? AND ?
           AND NOT EXISTS (SELECT 1 FROM plan_reminders p
                           WHERE p.access_right_id = a.id AND p.ends_at = a.ends_at AND p.kind = ?)
         ORDER BY a.ends_at, u.email`
    ).bind(r.minDays, r.maxDays, r.kind).all();
    return Array.isArray(res?.results) ? res.results : [];
}

function customerEmail(p) {
    const name = String(p.full_name || "").trim();
    const hello = name ? `Olá ${esc(name.split(/\s+/)[0])},` : "Olá,";
    const leagues = String(p.leagues || "").split(",").filter(Boolean).map(leagueLabel);
    const leaguesText = leagues.length ? leagues.join(", ") : "as ligas do seu plano";
    const days = Number(p.days_left);
    const when = days <= 0 ? "termina hoje" : days === 1 ? "termina amanhã" : `termina dentro de ${days} dias`;
    const subject = days <= 3
        ? `O seu acesso PBA ${when} (${ptDate(p.ends_at)})`
        : `O seu plano PBA termina a ${ptDate(p.ends_at)}`;
    const html = `
<div style="font-family:Arial,Helvetica,sans-serif;max-width:560px;color:#0f172a;line-height:1.5;">
  <p>${hello}</p>
  <p>O seu plano PBA (${esc(leaguesText)}) <strong>${when}</strong>, a <strong>${esc(ptDate(p.ends_at))}</strong>.
     Nessa data, o acesso às páginas das ligas termina automaticamente.</p>
  <p><strong>Como renovar:</strong></p>
  <ol>
    <li>Responda a este email a indicar que pretende renovar (e se quer manter as mesmas ligas e o mesmo período).</li>
    <li>Enviamos-lhe os dados para pagamento.</li>
    <li>Depois da confirmação, prolongamos o plano na mesma conta. Não precisa de criar conta nem de mudar a password, e o acesso continua sem interrupção.</li>
  </ol>
  <p>Também pode contactar-nos através de <a href="${CONTACT_URL}">${CONTACT_URL.replace("https://", "")}</a>.</p>
  <p>Se o plano terminar antes da renovação, a conta mantém-se e o acesso volta assim que o plano for prolongado.</p>
  <p>Obrigado,<br>PBA — Portuguese Basketball Analytics</p>
  <p style="color:#94a3b8;font-size:12px;margin-top:24px;">Recebe este email porque tem um plano ativo em ${SITE.replace("https://", "")}. É enviado apenas antes do fim do plano.</p>
</div>`.trim();
    return { subject, html };
}

async function sendEmail(env, { to, subject, html, replyTo }) {
    if (!env.RESEND_API_KEY) return { ok: false, error: "RESEND_API_KEY missing" };
    try {
        const body = { from: FROM_EMAIL, to: [to], subject, html };
        if (replyTo) body.reply_to = replyTo;
        const r = await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
            body: JSON.stringify(body),
        });
        return r.ok ? { ok: true } : { ok: false, error: `Resend ${r.status}` };
    } catch (e) {
        return { ok: false, error: String(e?.message || e) };
    }
}

export async function runReminders(env, { dryRun = false } = {}) {
    const db = env.AUTH_DB;
    const sent = [], failed = [], planned = [];
    for (const r of REMINDERS) {
        let plans = [];
        try { plans = await duePlans(db, r); } catch (e) {
            log("plan_reminders_query_failed", { kind: r.kind, error: String(e?.message || e) });
            failed.push({ kind: r.kind, email: "-", error: "query failed: " + String(e?.message || e) });
            continue;
        }
        for (const p of plans) {
            // A plan in the 3-day window never gets the 14-day email afterwards.
            if (r.kind === "14d" && Number(p.days_left) <= 3) continue;
            const item = { kind: r.kind, email: p.email, ends_at: p.ends_at, days_left: p.days_left, plan_code: p.plan_code, leagues: p.leagues || "" };
            if (dryRun) { planned.push(item); continue; }
            const msg = customerEmail(p);
            const res = await sendEmail(env, { to: p.email, subject: msg.subject, html: msg.html, replyTo: env.ADMIN_NOTIFICATION_EMAIL });
            if (!res.ok) { failed.push({ ...item, error: res.error }); log("plan_reminder_failed", { ...item, error: res.error }); continue; }
            try {
                await db.prepare("INSERT OR IGNORE INTO plan_reminders (access_right_id, user_id, email, ends_at, kind) VALUES (?, ?, ?, ?, ?)")
                    .bind(p.access_id, p.user_id, p.email, p.ends_at, r.kind).run();
            } catch (e) {
                log("plan_reminder_record_failed", { ...item, error: String(e?.message || e) });
            }
            sent.push(item);
            log("plan_reminder_sent", item);
        }
    }
    if (!dryRun && (sent.length || failed.length) && env.ADMIN_NOTIFICATION_EMAIL) {
        const row = (x) => `<tr><td>${esc(x.kind)}</td><td>${esc(x.email)}</td><td>${esc(ptDate(x.ends_at))}</td><td>${esc(x.days_left)}</td><td>${esc(x.plan_code)}</td><td>${esc(x.leagues)}</td>${x.error ? `<td>${esc(x.error)}</td>` : ""}</tr>`;
        const table = (rows, err) => `<table cellpadding="6" style="border-collapse:collapse;font-size:13px;" border="1"><tr><th>Aviso</th><th>Cliente</th><th>Fim</th><th>Dias</th><th>Plano</th><th>Ligas</th>${err ? "<th>Erro</th>" : ""}</tr>${rows.map(row).join("")}</table>`;
        const html = `<div style="font-family:Arial,Helvetica,sans-serif;">
<h3>Avisos de fim de plano enviados hoje: ${sent.length}</h3>${sent.length ? table(sent) : ""}
${failed.length ? `<h3 style="color:#b91c1c;">Falhas: ${failed.length}</h3>${table(failed, true)}<p>Os avisos que falharam são tentados outra vez amanhã.</p>` : ""}
<p>Para renovar: página Admin → cliente → Prolongar plano. Lista completa: filtro <em>Expiring (14 days)</em>.</p>
<p style="color:#94a3b8;font-size:12px;">PBA — plan_reminders (Worker diário)</p></div>`;
        await sendEmail(env, { to: env.ADMIN_NOTIFICATION_EMAIL, subject: `[PBA] Avisos de fim de plano: ${sent.length} enviado(s)${failed.length ? `, ${failed.length} falha(s)` : ""}`, html });
    }
    log("plan_reminders_run", { dryRun, sent: sent.length, failed: failed.length, planned: planned.length });
    return { dryRun, sent, failed, planned };
}

export default {
    async scheduled(event, env, ctx) {
        ctx.waitUntil(runReminders(env));
    },
    // Manual check: GET /?token=<RUN_TOKEN>  -> dry run (lists what would be sent, sends nothing).
    async fetch(request, env) {
        const url = new URL(request.url);
        if (!env.RUN_TOKEN || url.searchParams.get("token") !== env.RUN_TOKEN) {
            return new Response("Not found", { status: 404 });
        }
        const result = await runReminders(env, { dryRun: url.searchParams.get("send") !== "1" });
        return new Response(JSON.stringify(result, null, 2), { headers: { "content-type": "application/json; charset=utf-8" } });
    },
};
