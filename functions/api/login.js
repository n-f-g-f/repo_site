import {
    buildSessionCookie,
    clearSessionCookie,
    hashPasswordPbkdf2,
    json,
    randomToken,
    verifyPassword,
} from "./_auth.js";

// Brute-force protection (Dec 2026). Failed attempts are stored in D1 table login_attempts.
// Limits apply whether or not the email exists, so the response never reveals which emails are registered.
const LOGIN_WINDOW_MINUTES = 15;
const MAX_FAILS_PER_EMAIL = 5;   // per email, in the window
const MAX_FAILS_PER_IP = 20;     // per IP (many emails from one address), in the window
const LOCKED_MESSAGE = `Too many failed attempts. Please try again in ${LOGIN_WINDOW_MINUTES} minutes or use "Forgot password".`;

function logEvent(event, data = {}) {
    try {
        console.log(JSON.stringify({
            event,
            timestamp: new Date().toISOString(),
            ...data,
        }));
    } catch (_) {
        // silent fail
    }
}

function extractIP(request) {
    const cf = request.headers.get("CF-Connecting-IP");
    if (cf) return cf;
    const xff = request.headers.get("X-Forwarded-For");
    if (xff) return xff.split(",")[0].trim();
    return "";
}

// Returns "email", "ip" or "" (not locked). Fails open if the table is missing,
// so a D1 problem never blocks every client; the event is logged.
async function loginLockReason(db, email, ip) {
    try {
        const byEmail = await db
            .prepare(`SELECT COUNT(*) AS n FROM login_attempts WHERE email = ? AND attempted_at > datetime('now', '-${LOGIN_WINDOW_MINUTES} minutes')`)
            .bind(email)
            .first();
        if (Number(byEmail?.n || 0) >= MAX_FAILS_PER_EMAIL) return "email";
        if (ip) {
            const byIp = await db
                .prepare(`SELECT COUNT(*) AS n FROM login_attempts WHERE ip_address = ? AND attempted_at > datetime('now', '-${LOGIN_WINDOW_MINUTES} minutes')`)
                .bind(ip)
                .first();
            if (Number(byIp?.n || 0) >= MAX_FAILS_PER_IP) return "ip";
        }
        return "";
    } catch (e) {
        logEvent("login_rate_limit_unavailable", { error: String(e?.message || e) });
        return "";
    }
}

async function recordFailedAttempt(db, email, ip) {
    try {
        await db
            .prepare("INSERT INTO login_attempts (email, ip_address) VALUES (?, ?)")
            .bind(email, ip)
            .run();
        // Housekeeping: rows older than one day are no longer needed.
        await db
            .prepare("DELETE FROM login_attempts WHERE attempted_at < datetime('now', '-1 day')")
            .run();
    } catch (e) {
        logEvent("login_attempt_record_failed", { error: String(e?.message || e) });
    }
}

async function clearFailedAttempts(db, email) {
    try {
        await db
            .prepare("DELETE FROM login_attempts WHERE email = ?")
            .bind(email)
            .run();
    } catch (_) {
        // silent
    }
}

function normalizePath(pathname) {
    if (!pathname) return "/";
    return pathname.replace(/\/+/g, "/").replace(/\/index\.html$/, "").replace(/\/$/, "") || "/";
}

function normalizeNextPath(value) {
    const raw = String(value || "").trim();
    if (!raw) return "";

    try {
        if (raw.startsWith("http://") || raw.startsWith("https://")) {
            const url = new URL(raw);
            return normalizePath(url.pathname) + (url.search || "");
        }
    } catch (_) {
        return "";
    }

    if (!raw.startsWith("/")) {
        return "";
    }

    if (raw.startsWith("/api/")) {
        return "";
    }

    return raw;
}

function canAccessLeaguePath(pathname, access) {
    const path = normalizePath(pathname);
    const parts = path.split("/").filter(Boolean);

    if (!parts.length) return true;
    if (parts[0] !== "leagues") return true;
    if (!access) return false;
    if (access.can_access_all) return true;

    const leagueKey = String(parts[1] || "").trim().toLowerCase();
    if (!leagueKey) return false;

    const allowedLeagues = Array.isArray(access.allowed_leagues) ? access.allowed_leagues : [];
    return allowedLeagues.includes(leagueKey);
}

function defaultRedirectForAccess(access) {
    if (!access || !access.plan_code) {
        return "/access.html";
    }

    if (access.can_access_all) {
        return "/";
    }

    const allowedLeagues = Array.isArray(access.allowed_leagues) ? access.allowed_leagues : [];
    if (!allowedLeagues.length) {
        return "/access.html";
    }

    return `/leagues/${allowedLeagues[0]}/index.html`;
}

function resolveRedirect(access, nextPath) {
    const normalizedNext = normalizeNextPath(nextPath);
    if (!normalizedNext) {
        return defaultRedirectForAccess(access);
    }

    const nextOnlyPath = normalizedNext.split("?")[0] || "/";
    if (canAccessLeaguePath(nextOnlyPath, access)) {
        return normalizedNext;
    }

    return "/access.html";
}

export async function onRequestPost(context) {
    const ip = extractIP(context.request);

    try {
        const body = await context.request.json();
        const email = String(body?.email || "").trim().toLowerCase();
        const password = String(body?.password || "");
        const nextPath = String(body?.next || "");

        if (!email || !password) {
            return json({ ok: false, error: "Email and password are required." }, 400);
        }

        const db = context.env.AUTH_DB;

        // Checked before the password, so a locked account cannot be probed.
        const lock = await loginLockReason(db, email, ip);
        if (lock) {
            logEvent("login_locked", { email, ip, reason: lock });
            return json({ ok: false, error: LOCKED_MESSAGE }, 429, { "retry-after": String(LOGIN_WINDOW_MINUTES * 60) });
        }

        const user = await db
            .prepare(
                `SELECT
                    id,
                    email,
                    password_hash,
                    salt,
                    full_name,
                    is_active
                FROM users
                WHERE email = ?
                LIMIT 1`
            )
            .bind(email)
            .first();

        if (!user || !user.is_active) {
            await recordFailedAttempt(db, email, ip);
            logEvent("login_failed", { email, ip, reason: "email_not_found" });
            return json({ ok: false, error: "Invalid email or password." }, 401);
        }

        const check = await verifyPassword(password, user.salt || "", user.password_hash);
        if (!check.ok) {
            await recordFailedAttempt(db, email, ip);
            logEvent("login_failed", { email, ip, user_id: user.id, reason: "wrong_password" });
            return json({ ok: false, error: "Invalid email or password." }, 401);
        }

        await clearFailedAttempts(db, email);

        if (check.needsUpgrade) {
            // Transparent migration: legacy SHA-256 -> PBKDF2, same salt.
            try {
                const upgraded = await hashPasswordPbkdf2(password, user.salt || "");
                await db
                    .prepare("UPDATE users SET password_hash = ? WHERE id = ?")
                    .bind(upgraded, user.id)
                    .run();
                logEvent("password_hash_upgraded", { user_id: user.id });
            } catch (e) {
                logEvent("password_hash_upgrade_failed", { user_id: user.id, error: String(e?.message || e) });
            }
        }

        const token = randomToken();
        const expiresAt = new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString();

        await db
            .prepare(
                `INSERT INTO sessions (
                    session_token,
                    user_id,
                    expires_at
                ) VALUES (?, ?, ?)`
            )
            .bind(token, user.id, expiresAt)
            .run();

        const accessRow = await db
            .prepare(
                `SELECT
                    id,
                    plan_code,
                    billing_cycle,
                    is_active
                FROM access_rights
                WHERE user_id = ? AND is_active = 1
                ORDER BY id DESC
                LIMIT 1`
            )
            .bind(user.id)
            .first();

        let leagueRows = [];
        if (accessRow?.id) {
            const result = await db
                .prepare(
                    `SELECT
                        league_key
                    FROM access_leagues
                    WHERE access_right_id = ?
                    ORDER BY id ASC`
                )
                .bind(accessRow.id)
                .all();

            leagueRows = Array.isArray(result?.results) ? result.results : [];
        }

        const allowedLeagues = Array.from(
            new Set(
                leagueRows
                    .map((row) => String(row?.league_key || "").trim().toLowerCase())
                    .filter(Boolean)
            )
        );

        const access = {
            plan_code: accessRow?.plan_code || null,
            billing_cycle: accessRow?.billing_cycle || null,
            allowed_leagues: allowedLeagues,
            can_access_all:
                accessRow?.plan_code === "all_leagues" || accessRow?.plan_code === "full_access_yearly",
        };

        logEvent("login_success", {
            user_id: user.id,
            email: user.email,
            ip,
            plan_code: access.plan_code,
        });

        return json(
            {
                ok: true,
                user: {
                    id: user.id,
                    email: user.email,
                    full_name: user.full_name || "",
                },
                access,
                redirect_to: resolveRedirect(access, nextPath),
            },
            200,
            {
                "set-cookie": buildSessionCookie(token),
            }
        );
    } catch (error) {
        logEvent("login_error", { ip, error: String(error?.message || error || "unknown") });
        return json(
            { ok: false, error: "Login failed." },
            500,
            { "set-cookie": clearSessionCookie() }
        );
    }
}

export async function onRequestGet() {
    return json({ ok: false, error: "Method not allowed." }, 405);
}
