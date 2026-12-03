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
    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) return respond({ error: "Unauthorized" }, 401);

    const authClient = createClient(supabaseUrl, anonKey);
    const { data: authData, error: authError } =
      await authClient.auth.getUser(authHeader.replace("Bearer ", ""));
    if (authError || !authData.user) return respond({ error: "Invalid login session" }, 401);

    const adminClient = createClient(supabaseUrl, serviceKey);
    const { data: profile, error: profileError } = await adminClient
      .from("profiles").select("role").eq("id", authData.user.id).single();

    if (profileError || profile?.role !== "admin") {
      return respond({ error: "Only Admin can create users", details: profileError?.message || "Admin role required" }, 403);
    }

    const { full_name, email, password, role } = await req.json();
    if (
      typeof full_name !== "string" || !full_name.trim() ||
      typeof email !== "string" || !email.trim() ||
      typeof password !== "string" || password.length < 8 ||
      !["reporter", "editor", "managing_editor"].includes(role)
    ) {
      return respond({ error: "Valid name, email, password (minimum 8 characters), and role are required" }, 400);
    }

    const { data: created, error: createError } = await adminClient.auth.admin.createUser({
      email: email.trim().toLowerCase(),
      password,
      email_confirm: true,
      user_metadata: { full_name: full_name.trim() },
    });
    if (createError || !created.user) return respond({ error: createError?.message || "User creation failed" }, 400);

    const { error: saveProfileError } = await adminClient.from("profiles").upsert({
      id: created.user.id,
      full_name: full_name.trim(),
      role,
      must_change_password: true,
      must_change_password_since: new Date().toISOString(),
    }, { onConflict: "id" });

    if (saveProfileError) {
      await adminClient.auth.admin.deleteUser(created.user.id);
      return respond({ error: "Profile creation failed: " + saveProfileError.message }, 500);
    }

    return respond({
      success: true,
      message: "User created. Password change is required at first login.",
      user: { id: created.user.id, email: created.user.email, full_name: full_name.trim(), role },
    });
  } catch (error) {
    return respond({ error: "Request failed: " + String(error) }, 500);
  }
});
