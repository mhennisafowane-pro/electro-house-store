const cors = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: cors });

async function sign(text, secret) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(text)
  );
  return btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function tokenValid(token, secret) {
  if (!token) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  return (await sign(parts[0], secret)) === parts[1];
}

async function initDB(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      price REAL NOT NULL,
      image TEXT DEFAULT '',
      active INTEGER DEFAULT 1
    )
  `).run();

  const count = await db.prepare(
    "SELECT COUNT(*) AS total FROM products"
  ).first();

  if (!count.total) {
    await db.prepare(`
      INSERT INTO products (name, description, price, image)
      VALUES (?, ?, ?, ?), (?, ?, ?, ?)
    `).bind(
      "Étagère murale toilette à deux étages avec crochets",
      "Support mural sans perçage. Deux étagères pratiques pour organiser vos affaires. تركيب سهل وتوفير للمساحة.",
      29, "",
      "Coupe-Légumes Multifonction 14-en-1",
      "7 lames interchangeables pour couper, râper et préparer vos légumes. Avec récipient et panier de drainage.",
      32, ""
    ).run();
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path.startsWith("/api/")) {
        await initDB(env.DB);

        if (request.method === "GET" && path === "/api/products") {
          const result = await env.DB.prepare(
            "SELECT * FROM products WHERE active = 1 ORDER BY id DESC"
          ).all();
          return json(result.results);
        }

        if (request.method === "POST" && path === "/api/login") {
          const body = await request.json();
          if (
            body.username !== "adminelectrohouse" ||
            body.password !== env.ADMIN_PASSWORD
          ) return json({ error: "Identifiants incorrects" }, 401);

          const payload = btoa(JSON.stringify({
            user: "admin",
            exp: Date.now() + 86400000
          }));
          const token = payload + "." + await sign(payload, env.AUTH_SECRET);
          return json({ token });
        }

        const auth = request.headers.get("Authorization") || "";
        const valid = await tokenValid(
          auth.replace("Bearer ", ""), env.AUTH_SECRET
        );
        if (!valid) return json({ error: "Accès refusé" }, 401);

        if (path === "/api/products" && request.method === "POST") {
          const p = await request.json();
          if (!p.name || p.price === undefined) {
            return json({ error: "Nom et prix obligatoires" }, 400);
          }
          const result = await env.DB.prepare(
            "INSERT INTO products (name, description, price, image) VALUES (?, ?, ?, ?)"
          ).bind(p.name, p.description || "", Number(p.price), p.image || "").run();
          return json({ success: true, id: result.meta.last_row_id });
        }

        const match = path.match(/^\/api\/products\/(\d+)$/);
        if (match && request.method === "PUT") {
          const p = await request.json();
          await env.DB.prepare(
            "UPDATE products SET name=?, description=?, price=?, image=? WHERE id=?"
          ).bind(p.name, p.description || "", Number(p.price), p.image || "", Number(match[1])).run();
          return json({ success: true });
        }

        if (match && request.method === "DELETE") {
          await env.DB.prepare(
            "DELETE FROM products WHERE id=?"
          ).bind(Number(match[1])).run();
          return json({ success: true });
        }

        return json({ error: "Route introuvable" }, 404);
      }

      return env.ASSETS.fetch(request);
    } catch (error) {
      return json({ error: "Erreur serveur", details: error.message }, 500);
    }
  }
};
