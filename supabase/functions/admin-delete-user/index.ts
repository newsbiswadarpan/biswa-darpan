import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  const respond = (body: object, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  try {
    if (req.method !== "POST") return respond({ success: false, error: "Method not allowed" }, 405);
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!supabaseUrl || !anonKey || !serviceKey) {
      return respond({ success: false, error: "Supabase function environment is not configured" }, 500);
    }

    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return respond({ success: false, error: "Unauthorized" }, 401);

    const authClient = createClient(supabaseUrl, anonKey);
    const { data: authData, error: authError } = await authClient.auth.getUser(authHeader.slice(7));
    if (authError || !authData.user) return respond({ success: false, error: "Invalid login session" }, 401);

    const adminClient = createClient(supabaseUrl, serviceKey);
    const { data: adminProfile, error: adminProfileError } = await adminClient
      .from("profiles").select("role").eq("id", authData.user.id).single();
    if (adminProfileError || adminProfile?.role !== "admin") {
      return respond({ success: false, error: "Only Admin can delete users" }, 403);
    }

    const body = await req.json().catch(() => ({}));
    const targetId = typeof body.id === "string" ? body.id.trim() : "";
    if (!targetId) return respond({ success: false, error: "User ID is required" }, 400);
    if (targetId === authData.user.id) return respond({ success: false, error: "নিজের Account Delete করা যাবে না" }, 400);

    const { data: target, error: targetError } = await adminClient.auth.admin.getUserById(targetId);
    if (targetError || !target.user) return respond({ success: false, error: "User not found" }, 404);

    // Delete the Auth user. Database foreign-key constraints are intentionally respected;
    // news/history must not be silently detached or erased by this operation.
    const { error: deleteError } = await adminClient.auth.admin.deleteUser(targetId, false);
    if (deleteError) {
      return respond({
        success: false,
        error: "User delete failed. Database-এ এই User-এর সঙ্গে যুক্ত News বা অন্য record থাকলে আগে সেগুলোর ownership/relationship ঠিক করতে হবে.",
        details: deleteError.message,
      }, 409);
    }

    return respond({ success: true, message: "User account deleted successfully" });
  } catch (error) {
    return respond({ success: false, error: "Request failed", details: String(error) }, 500);
  }
});
