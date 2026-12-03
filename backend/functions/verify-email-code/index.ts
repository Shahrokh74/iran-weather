// Supabase Edge Function: verify-email-code
// Verifies the manager-issued one-time code, creates a confirmed account,
// and returns a short-lived bootstrap password for the browser to exchange for a session.
// The browser must immediately register a Passkey; do not persist the bootstrap password.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const ORIGIN = "https://shahrokh74.github.io";
const headers = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...headers, "Content-Type": "application/json" } });
async function hmac(value: string, secret: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
  return Array.from(sig, b => b.toString(16).padStart(2, "0")).join("");
}
function safeEqual(a: string, b: string) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function randomPassword() {
  const b = new Uint8Array(48);
  crypto.getRandomValues(b);
  return Array.from(b, x => x.toString(16).padStart(2, "0")).join("") + "aA9!";
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  if (req.headers.get("Origin") !== ORIGIN) return json({ error: "Origin not allowed" }, 403);
  let body: { request_id?: string; email?: string; code?: string };
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }
  const requestId = String(body.request_id || "");
  const email = String(body.email || "").trim().toLowerCase();
  const code = String(body.code || "").trim().toUpperCase();
  if (!/^[0-9A-HJ-NP-Z]{6}$/.test(code) || !requestId || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return json({ error: "کد یا اطلاعات واردشده معتبر نیست." }, 400);

  const url = Deno.env.get("SUPABASE_URL")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const secret = Deno.env.get("EMAIL_CODE_HMAC_SECRET");
  if (!secret || secret.length < 32) return json({ error: "Server secret is not configured." }, 500);
  const db = createClient(url, service);
  const { data: request, error: reqError } = await db.from("email_verification_requests")
    .select("id,email,display_name,region,status").eq("id", requestId).eq("email", email).maybeSingle();
  if (reqError || !request || request.status !== "code_issued")
    return json({ error: "درخواست یا کد معتبر نیست." }, 400);

  const { data: saved, error: codeError } = await db.from("email_verification_codes")
    .select("code_hmac,expires_at,attempts,consumed_at").eq("request_id", requestId).maybeSingle();
  if (codeError || !saved || saved.consumed_at) return json({ error: "کد قبلاً استفاده شده یا وجود ندارد." }, 400);
  if (new Date(saved.expires_at).getTime() < Date.now()) return json({ error: "زمان اعتبار کد تمام شده است." }, 410);
  if (saved.attempts >= 5) return json({ error: "تعداد تلاش‌ها تمام شده است." }, 429);

  const expected = await hmac(`${request.id}:${request.email}:${code}`, secret);
  if (!safeEqual(expected, saved.code_hmac)) {
    await db.from("email_verification_codes").update({ attempts: saved.attempts + 1 }).eq("request_id", requestId);
    return json({ error: `کد نادرست است. تلاش باقی‌مانده: ${Math.max(0, 4 - saved.attempts)}` }, 400);
  }

  const bootstrapPassword = randomPassword();
  const { data: created, error: createError } = await db.auth.admin.createUser({
    email: request.email,
    password: bootstrapPassword,
    email_confirm: true,
    user_metadata: { display_name: request.display_name, region: request.region },
  });
  if (createError || !created.user) {
    // Do not reveal whether an email is already registered.
    return json({ error: "ساخت حساب انجام نشد. اگر قبلاً حساب داری، از ورود با Passkey استفاده کن." }, 409);
  }

  await db.from("user_profiles").insert({
    user_id: created.user.id, display_name: request.display_name, region: request.region,
  });
  await db.from("email_verification_codes").update({ consumed_at: new Date().toISOString() }).eq("request_id", requestId);
  await db.from("email_verification_requests").update({ status: "verified", updated_at: new Date().toISOString() }).eq("id", requestId);

  return json({ success: true, email: request.email, bootstrap_password: bootstrapPassword,
    message: "ایمیل تأیید شد. اکنون نشست را بساز و Passkey را ثبت کن." });
});
