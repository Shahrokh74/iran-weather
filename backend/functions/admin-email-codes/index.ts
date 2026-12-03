// Supabase Edge Function: admin-email-codes
// Admin-only: list pending requests, issue a one-time code, or reject a request.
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
const alphabet = "123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
function makeCode() {
  const out: string[] = [];
  const bytes = new Uint8Array(1);
  while (out.length < 6) {
    crypto.getRandomValues(bytes);
    if (bytes[0] < 252) out.push(alphabet[bytes[0] % alphabet.length]);
  }
  return out.join("");
}
async function hmac(value: string, secret: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)));
  return Array.from(sig, b => b.toString(16).padStart(2, "0")).join("");
}
async function isAdmin(db: ReturnType<typeof createClient>, token: string) {
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const auth = createClient(Deno.env.get("SUPABASE_URL")!, anon, {
    global: { headers: { Authorization: `Bearer ${token}` } },
  });
  const { data, error } = await auth.auth.getUser(token);
  if (error || !data.user) return false;
  const { data: row } = await db.from("community_admins").select("user_id")
    .eq("user_id", data.user.id).maybeSingle();
  return !!row;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  if (req.headers.get("Origin") !== ORIGIN) return json({ error: "Origin not allowed" }, 403);

  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!token) return json({ error: "Admin authentication required" }, 401);
  const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  if (!await isAdmin(db, token)) return json({ error: "دسترسی مدیر تأیید نشد." }, 403);

  let body: { action?: string; request_id?: string };
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  if (body.action === "list") {
    const { data, error } = await db.from("email_verification_requests")
      .select("id,email,display_name,region,status,created_at")
      .in("status", ["pending", "code_issued"]).order("created_at", { ascending: true }).limit(50);
    if (error) return json({ error: "درخواست‌ها بارگذاری نشدند." }, 500);
    return json({ requests: data || [] });
  }

  if (!body.request_id) return json({ error: "شناسهٔ درخواست لازم است." }, 400);
  const { data: request, error: requestError } = await db.from("email_verification_requests")
    .select("id,email,status").eq("id", body.request_id).maybeSingle();
  if (requestError || !request) return json({ error: "درخواست پیدا نشد." }, 404);

  if (body.action === "issue_code") {
    if (request.status !== "pending" && request.status !== "code_issued")
      return json({ error: "این درخواست قابل کدگذاری نیست." }, 409);
    const secret = Deno.env.get("EMAIL_CODE_HMAC_SECRET");
    if (!secret || secret.length < 32) return json({ error: "Server secret is not configured." }, 500);
    const code = makeCode();
    const codeHash = await hmac(`${request.id}:${request.email}:${code}`, secret);
    const expires = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    const { error } = await db.from("email_verification_codes").upsert({
      request_id: request.id, code_hmac: codeHash, expires_at: expires, attempts: 0, consumed_at: null,
    });
    if (error) return json({ error: "ساخت کد انجام نشد." }, 500);
    await db.from("email_verification_requests").update({ status: "code_issued", updated_at: new Date().toISOString() }).eq("id", request.id);
    // Raw code is returned once to the authenticated admin; it is never stored in the database.
    return json({ code, email: request.email, expires_at: expires });
  }

  if (body.action === "reject") {
    await db.from("email_verification_requests").update({ status: "rejected", updated_at: new Date().toISOString() }).eq("id", request.id);
    await db.from("email_verification_codes").delete().eq("request_id", request.id);
    return json({ success: true });
  }
  return json({ error: "Unsupported action" }, 400);
});
