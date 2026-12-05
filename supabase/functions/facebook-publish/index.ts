import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const authorization = req.headers.get("Authorization");
  if (!authorization?.startsWith("Bearer ")) return json({ error: "Authentication required" }, 401);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const pageToken = Deno.env.get("FACEBOOK_PAGE_ACCESS_TOKEN");
  const pageId = Deno.env.get("FACEBOOK_PAGE_ID");

  if (!supabaseUrl || !anonKey || !pageToken || !pageId) {
    return json({ error: "Server configuration is incomplete" }, 500);
  }

  const db = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });

  try {
    const { data: authData, error: authError } = await db.auth.getUser();
    if (authError || !authData.user) return json({ error: "Invalid session" }, 401);

    const { data: profile, error: profileError } = await db
      .from("profiles")
      .select("role")
      .eq("id", authData.user.id)
      .single();

    if (profileError || !["admin", "editor", "managing_editor"].includes(String(profile?.role ?? "").toLowerCase())) {
      return json({ error: "Only Admin, Editor, or Managing Editor can publish to Facebook" }, 403);
    }

    const body = await req.json().catch(() => ({}));
    const newsId = String(body.news_id ?? "").trim();
    if (!newsId || newsId.length > 100) return json({ error: "A valid news_id is required" }, 400);

    const { data: story, error: storyError } = await db
      .from("news")
      .select("id, headline_bn, headline_en, body_bn, body_en, status, deleted_at, is_breaking, cover_image, video_url")
      .eq("id", newsId)
      .single();

    if (storyError || !story) return json({ error: "News not found or access denied" }, 404);
    if (story.status !== "published" || story.deleted_at !== null) {
      return json({ error: "Only active published news can be posted" }, 409);
    }

    const headline = String(story.headline_bn || story.headline_en || "").trim();
    const content = String(story.body_bn || story.body_en || "").trim();
    if (!headline) return json({ error: "News headline is empty" }, 400);

    const { error: insertError } = await db.from("facebook_publications").insert({
      news_id: String(story.id),
      status: "processing",
      created_by: authData.user.id,
    });

    if (insertError) {
      if (insertError.code !== "23505") {
        return json({ error: "Could not reserve Facebook publication", detail: insertError.message }, 500);
      }

      const { data: existing, error: existingError } = await db
        .from("facebook_publications")
        .select("status, facebook_post_id")
        .eq("news_id", String(story.id))
        .single();

      if (existingError) return json({ error: "Could not check publication status" }, 500);
      if (existing.status === "posted") {
        return json({ success: true, already_posted: true, facebook_post_id: existing.facebook_post_id });
      }
      if (existing.status === "processing") {
        return json({ error: "Facebook publication is already processing" }, 409);
      }

      const { error: retryError } = await db
        .from("facebook_publications")
        .update({ status: "processing", error_message: null, updated_at: new Date().toISOString() })
        .eq("news_id", String(story.id))
        .eq("status", "failed");

      if (retryError) return json({ error: "Could not retry Facebook publication" }, 500);
    }

    const message = [
      story.is_breaking ? "🚨 BREAKING NEWS" : "",
      headline,
      content ? content.slice(0, 1200) : "",
      "",
      "বিশ্বদর্পণ | Biswa Darpan",
    ].filter(Boolean).join("\n\n").slice(0, 5000);

    let graphResponse: Response;
    let graphResult: Record<string, unknown>;
    try {
      const coverImage = typeof story.cover_image === "string" ? story.cover_image.trim() : "";
      const videoUrl = typeof story.video_url === "string" ? story.video_url.trim() : "";
      const isVideo = Boolean(videoUrl);
      const params = new URLSearchParams({ access_token: pageToken });
      if (isVideo) {
        const endpoint = `https://graph.facebook.com/v27.0/${encodeURIComponent(pageId)}/videos`;
        params.set("file_url", videoUrl);
        params.set("title", headline.slice(0, 255));
        params.set("description", message);
        graphResponse = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: params,
        });
        graphResult = await graphResponse.json();
      } else if (coverImage) {
        // Upload the image privately first, then create an explicit Page Feed post.
        const photoParams = new URLSearchParams({
          access_token: pageToken,
          url: coverImage,
          published: "false",
        });
        const photoResponse = await fetch(
          `https://graph.facebook.com/v27.0/${encodeURIComponent(pageId)}/photos`,
          {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: photoParams,
          },
        );
        const photoResult = await photoResponse.json();
        if (!photoResponse.ok || typeof photoResult.id !== "string") {
          graphResponse = photoResponse;
          graphResult = photoResult;
        } else {
          const feedParams = new URLSearchParams({
            access_token: pageToken,
            message,
            "attached_media[0]": JSON.stringify({ media_fbid: photoResult.id }),
          });
          graphResponse = await fetch(
            `https://graph.facebook.com/v27.0/${encodeURIComponent(pageId)}/feed`,
            {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded" },
              body: feedParams,
            },
          );
          graphResult = await graphResponse.json();
        }
      } else {
        const endpoint = `https://graph.facebook.com/v27.0/${encodeURIComponent(pageId)}/feed`;
        params.set("message", message);
        graphResponse = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: params,
        });
        graphResult = await graphResponse.json();
      }
      graphResponse = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: params,
      });
      graphResult = await graphResponse.json();
    } catch {
      await db.from("facebook_publications").update({
        status: "failed",
        error_message: "Facebook API network request failed",
        updated_at: new Date().toISOString(),
      }).eq("news_id", String(story.id));
      return json({ error: "Facebook API could not be reached" }, 502);
    }

    if (!graphResponse.ok || typeof graphResult.id !== "string") {
      const graphError = (graphResult.error as Record<string, unknown> | undefined)?.message;
      const safeMessage = typeof graphError === "string" ? graphError.slice(0, 500) : "Facebook rejected the post";
      await db.from("facebook_publications").update({
        status: "failed",
        error_message: safeMessage,
        updated_at: new Date().toISOString(),
      }).eq("news_id", String(story.id));
      return json({ error: safeMessage }, 502);
    }

    // Photo/video publishing can return a media ID in "id" and the actual
    // Page feed post ID in "post_id". Prefer the feed post ID when available.
    const facebookPostId = typeof graphResult.post_id === "string"
      ? graphResult.post_id
      : graphResult.id;

    const { error: saveError } = await db.from("facebook_publications").update({
      status: "posted",
      facebook_post_id: facebookPostId,
      error_message: null,
      posted_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    }).eq("news_id", String(story.id));

    if (saveError) {
      return json({
        success: true,
        warning: "Facebook post succeeded, but its ID could not be saved. Check the Page before retrying.",
        facebook_post_id: facebookPostId,
      }, 202);
    }

    return json({ success: true, facebook_post_id: facebookPostId });
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : "Unexpected server error" }, 500);
  }
});
