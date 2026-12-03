// Supabase Edge Function: community-admin
// Deploy as function name "community-admin".
// Set SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY as function secrets.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "");
  if (!token) return json({ error: "Authentication required" }, 401);
  const authClient = createClient(url, anon, { global: { headers: { Authorization: `Bearer ${token}` } } });
  const { data: userData, error: userError } = await authClient.auth.getUser(token);
  if (userError || !userData.user) return json({ error: "Invalid session" }, 401);
  const adminClient = createClient(url, service);
  const { data: adminRow, error: adminError } = await adminClient
    .from("community_admins").select("user_id").eq("user_id", userData.user.id).maybeSingle();
  if (adminError || !adminRow) return json({ error: "Admin access denied" }, 403);
  let body: { action?: string; post_id?: string };
  try { body = await req.json(); } catch { return json({ error: "Invalid JSON" }, 400); }
  if (body.action === "list") {
    const { data, error } = await adminClient.from("community_posts")
      .select("id,user_id,display_name,region,phone_private,condition,message,created_at")
      .order("created_at", { ascending: false }).limit(200);
    if (error) return json({ error: error.message }, 500);
    const posts = data || [];
    const ids = posts.map((p) => p.id);
    const { data: flags } = ids.length
      ? await adminClient.from("community_flags").select("post_id").in("post_id", ids)
      : { data: [] };
    const flagCounts = new Map<string, number>();
    for (const f of flags || []) flagCounts.set(f.post_id, (flagCounts.get(f.post_id) || 0) + 1);
    return json({ posts: posts.map((p) => ({ ...p, reports_count: flagCounts.get(p.id) || 0 })) });
  }
  if (body.action === "delete" && body.post_id) {
    const { error } = await adminClient.from("community_posts").delete().eq("id", body.post_id);
    if (error) return json({ error: error.message }, 500);
    return json({ success: true });
  }
  return json({ error: "Unsupported action" }, 400);
});
