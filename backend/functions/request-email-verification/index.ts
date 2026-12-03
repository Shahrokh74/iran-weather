// Supabase Edge Function: request-email-verification
// Public endpoint: creates a pending manual-review request. No email is sent.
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

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  if (req.headers.get("Origin") !== ORIGIN) return json({ error: "Origin not allowed" }, 403);

  let body: { email?: string; display_name?: string; region?: string };
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  const email = String(body.email || "").trim().toLowerCase();
  const displayName = String(body.display_name || "").trim();
  const region = String(body.region || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254)
    return json({ error: "ایمیل معتبر نیست." }, 400);
  if (displayName.length < 1 || displayName.length > 40 || region.length < 2 || region.length > 70)
    return json({ error: "نام یا منطقه معتبر نیست." }, 400);

  const url = Deno.env.get("SUPABASE_URL")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const db = createClient(url, service);

  const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const { count, error: countError } = await db.from("email_verification_requests")
    .select("id", { count: "exact", head: true }).eq("email", email).gte("created_at", since);
  if (countError) return json({ error: "خطا در بررسی درخواست‌ها." }, 500);
  if ((count || 0) >= 3) return json({ error: "برای این ایمیل امروز درخواست کافی ثبت شده است؛ بعداً دوباره تلاش کن." }, 429);

  const { data: existing } = await db.from("email_verification_requests")
    .select("id,status").eq("email", email).in("status", ["pending", "code_issued"]).maybeSingle();
  if (existing) return json({ error: "برای این ایمیل یک درخواست در حال بررسی وجود دارد." }, 409);

  const { data, error } = await db.from("email_verification_requests")
    .insert({ email, display_name: displayName, region })
    .select("id").single();
  if (error) return json({ error: "ثبت درخواست انجام نشد. کمی بعد دوباره امتحان کن." }, 500);
  return json({ success: true, request_id: data.id, message: "درخواست ثبت شد؛ پس از ساخت کد توسط مدیر، ایمیل را بررسی کن." }, 201);
});
