// Supabase Edge Function: request-email-verification
// Public endpoint: creates a pending manual-review request. No email is sent.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const ORIGIN = "https://shahrokh74.github.io";
const corsHeaders = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" },
  });
}

function getServerKey(): string | null {
  // Current Supabase Edge Functions expose named secret keys as a JSON object.
  const plural = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (plural) {
    try {
      const keys = JSON.parse(plural);
      if (typeof keys.default === "string" && keys.default.length > 20) return keys.default;
    } catch {
      console.error("SUPABASE_SECRET_KEYS is not valid JSON");
    }
  }

  // Compatibility fallbacks for projects still using the legacy environment variables.
  const singular = Deno.env.get("SUPABASE_SECRET_KEY");
  if (singular) return singular;
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return legacy;
  return null;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  if (req.headers.get("Origin") !== ORIGIN) {
    return json({ error: "Origin not allowed" }, 403);
  }

  let body: { email?: string; display_name?: string; region?: string };
  try {
    body = await req.json();
  } catch {
    return json({ error: "Invalid request body." }, 400);
  }

  const email = String(body.email ?? "").trim().toLowerCase();
  const displayName = String(body.display_name ?? "").trim();
  const region = String(body.region ?? "").trim();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return json({ error: "ایمیل معتبر نیست." }, 400);
  }
  if (displayName.length < 1 || displayName.length > 40 || region.length < 2 || region.length > 70) {
    return json({ error: "نام یا منطقه معتبر نیست." }, 400);
  }

  const url = Deno.env.get("SUPABASE_URL");
  const serverKey = getServerKey();
  if (!url || !serverKey) {
    console.error("Required Supabase server environment is missing.");
    return json({ error: "تنظیمات امن سرور کامل نیست." }, 500);
  }

  try {
    const db = createClient(url, serverKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const since = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const { count, error: countError } = await db
      .from("email_verification_requests")
      .select("id", { count: "exact", head: true })
      .eq("email", email)
      .gte("created_at", since);

    if (countError) {
      console.error("Request rate-check failed:", countError.message);
      return json({ error: "بررسی درخواست‌ها انجام نشد. کمی بعد دوباره تلاش کن." }, 500);
    }
    if ((count ?? 0) >= 3) {
      return json({ error: "برای این ایمیل امروز سه درخواست ثبت شده؛ بعداً دوباره تلاش کن." }, 429);
    }

    const { data: existing, error: existingError } = await db
      .from("email_verification_requests")
      .select("id")
      .eq("email", email)
      .in("status", ["pending", "code_issued"])
      .maybeSingle();

    if (existingError) {
      console.error("Existing-request check failed:", existingError.message);
      return json({ error: "بررسی درخواست قبلی انجام نشد." }, 500);
    }
    if (existing) {
      return json({ error: "برای این ایمیل یک درخواست در حال بررسی وجود دارد." }, 409);
    }

    const { data, error } = await db
      .from("email_verification_requests")
      .insert({ email, display_name: displayName, region })
      .select("id")
      .single();

    if (error) {
      console.error("Request insert failed:", error.message);
      if (error.code === "23505") {
        return json({ error: "برای این ایمیل یک درخواست در حال بررسی وجود دارد." }, 409);
      }
      return json({ error: "ثبت درخواست انجام نشد. کمی بعد دوباره امتحان کن." }, 500);
    }

    return json({
      success: true,
      request_id: data.id,
      message: "درخواست ثبت شد؛ پس از ساخت کد توسط مدیر، ایمیل را بررسی کن.",
    }, 201);
  } catch (error) {
    console.error("Unexpected request function error:", error);
    return json({ error: "خطای داخلی سرور هنگام ثبت درخواست." }, 500);
  }
});
