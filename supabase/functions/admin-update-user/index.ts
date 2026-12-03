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
    if (adminProfileError || String(adminProfile?.role ?? "").toLowerCase() !== "admin") {
      return respond({ success: false, error: "Only Admin can update user accounts" }, 403);
    }

    const body = await req.json().catch(() => ({}));
    const id = typeof body.id === "string" ? body.id.trim() : "";
    const fullName = typeof body.full_name === "string" ? body.full_name.trim() : "";
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const role = typeof body.role === "string" ? body.role.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    if (!id || !fullName || !email || !["admin", "editor", "reporter", "managing_editor"].includes(role)) {
      return respond({ success: false, error: "Valid user ID, name, email, and role are required" }, 400);
    }
    if (password && password.length < 8) {
      return respond({ success: false, error: "Password must be at least 8 characters" }, 400);
    }

    const authUpdates: { email: string; user_metadata: { full_name: string }; password?: string } = {
      email,
      user_metadata: { full_name: fullName },
    };
    if (password) authUpdates.password = password;

    const { data: updatedAuth, error: authUpdateError } =
      await adminClient.auth.admin.updateUserById(id, authUpdates);
    if (authUpdateError || !updatedAuth.user) {
      return respond({ success: false, error: authUpdateError?.message || "Auth account update failed" }, 400);
    }

    const { error: profileError } = await adminClient.from("profiles").upsert({
      id,
      full_name: fullName,
      role,
    }, { onConflict: "id" });
    if (profileError) {
      return respond({ success: false, error: "Profile update failed: " + profileError.message }, 500);
    }

    return respond({
      success: true,
      user: { id, email: updatedAuth.user.email, full_name: fullName, role },
    });
  } catch (error) {
    return respond({ success: false, error: "Request failed", details: String(error) }, 500);
  }
});
