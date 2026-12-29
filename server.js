const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const cloudinary = require("cloudinary").v2;
const multer = require("multer");
const crypto = require("crypto");
const webpush = require("web-push");
const path = require("path");

require("dotenv").config();
// PUSH NOTIFICATION CONFIGURATION
const vapidPublicKey = process.env.VAPID_PUBLIC_KEY;
const vapidPrivateKey = process.env.VAPID_PRIVATE_KEY;
const vapidSubject = process.env.VAPID_SUBJECT || "mailto:hussainiasalamkg7@gmail.com";

const pushEnabled = Boolean(vapidPublicKey && vapidPrivateKey);

if (pushEnabled) {
  webpush.setVapidDetails(
    vapidSubject,
    vapidPublicKey,
    vapidPrivateKey
  );
}

const app = express();
const PORT = process.env.PORT || 10000;

// =====================================
// ENVIRONMENT CHECK
// =====================================

const requiredEnv = [
  "DATABASE_URL",
  "ADMIN_USERNAME",
  "ADMIN_PASSWORD",
  "SESSION_SECRET",
  "CLOUDINARY_CLOUD_NAME",
  "CLOUDINARY_API_KEY",
  "CLOUDINARY_API_SECRET"
];

for (const key of requiredEnv) {
  if (!process.env[key]) {
    throw new Error(`Missing environment variable: ${key}`);
  }
}

// =====================================
// DATABASE CONNECTION
// =====================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

// =====================================
// CLOUDINARY CONFIGURATION
// =====================================

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

// =====================================
// MIDDLEWARE
// =====================================

app.set("trust proxy", 1);

app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "session",
    createTableIfMissing: true
  }),

  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,

  cookie: {
    secure: process.env.NODE_ENV === "production",
    httpOnly: true,
    sameSite: "lax",
    maxAge: 24 * 60 * 60 * 1000
  }
}));

// =====================================
// ADMIN AUTHENTICATION
// =====================================

function requireAdmin(req, res, next) {
  if (!req.session.adminId) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  next();
}

// =====================================
// VISITOR ID
// =====================================

function getVisitorId(req, res) {
  const cookies = req.headers.cookie || "";

  const match = cookies.match(
    /(?:^|;\s*)abn_visitor=([^;]+)/
  );

  if (match && /^[a-f0-9-]{36}$/i.test(match[1])) {
    return match[1];
  }

  const visitorId = crypto.randomUUID();

  res.cookie("abn_visitor", visitorId, {
    maxAge: 365 * 24 * 60 * 60 * 1000,
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });

  return visitorId;
}

// =====================================
// MULTER FILE UPLOAD SETTINGS
// =====================================

const upload = multer({
  storage: multer.memoryStorage(),

  limits: {
    fileSize: 50 * 1024 * 1024,
    files: 10
  },

  fileFilter: (req, file, cb) => {
    const allowed = [
      "image/jpeg",
      "image/png",
      "image/webp",
      "image/gif",
      "video/mp4",
      "video/webm",
      "video/quicktime"
    ];

    if (allowed.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("Unsupported media file"));
    }
  }
});

// =====================================
// CLOUDINARY UPLOAD FUNCTION
// =====================================

function uploadToCloudinary(file) {
  return new Promise((resolve, reject) => {
    const resourceType = file.mimetype.startsWith("video/")
      ? "video"
      : "image";

    const stream = cloudinary.uploader.upload_stream(
      {
        folder: "arewa-breaking-news",
        resource_type: resourceType
      },

      (error, result) => {
        if (error) return reject(error);

        if (!result || !result.secure_url) {
          return reject(
            new Error("Cloudinary returned no media URL")
          );
        }

        resolve({
          url: result.secure_url,
          type: resourceType
        });
      }
    );

    stream.end(file.buffer);
  });
}

// =====================================
// DATABASE SETUP
// =====================================

async function setupDatabase() {

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id SERIAL PRIMARY KEY,
      username VARCHAR(100) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS news (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      category VARCHAR(100),
      image_url TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    ALTER TABLE news
    ADD COLUMN IF NOT EXISTS summary TEXT,
    ADD COLUMN IF NOT EXISTS media_url TEXT,
    ADD COLUMN IF NOT EXISTS media_type VARCHAR(20)
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS news_media (
      id SERIAL PRIMARY KEY,
      news_id INTEGER NOT NULL
        REFERENCES news(id)
        ON DELETE CASCADE,
      media_url TEXT NOT NULL,
      media_type VARCHAR(20) NOT NULL,
      position VARCHAR(20) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    ALTER TABLE news_media
    ADD COLUMN IF NOT EXISTS description TEXT
  `);

  // SITE SETTINGS

  await pool.query(`
    CREATE TABLE IF NOT EXISTS site_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      live_enabled BOOLEAN NOT NULL DEFAULT FALSE,
      breaking_text TEXT NOT NULL DEFAULT 'Stay informed with the latest updates.',
      image_download BOOLEAN NOT NULL DEFAULT FALSE,
      video_download BOOLEAN NOT NULL DEFAULT FALSE,
      image_view BOOLEAN NOT NULL DEFAULT TRUE
    )
  `);

  await pool.query(`
    INSERT INTO site_settings (id)
    VALUES (1)
    ON CONFLICT (id) DO NOTHING
  `);

  // VISITOR ANALYTICS

  await pool.query(`
    CREATE TABLE IF NOT EXISTS analytics_events (
      id BIGSERIAL PRIMARY KEY,
      visitor_id TEXT NOT NULL,
      news_id INTEGER REFERENCES news(id) ON DELETE CASCADE,
      viewed_on DATE NOT NULL DEFAULT CURRENT_DATE,
      viewed_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    analytics_home_unique
    ON analytics_events(visitor_id, viewed_on)
    WHERE news_id IS NULL
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS
    analytics_news_unique
    ON analytics_events(visitor_id, news_id, viewed_on)
    WHERE news_id IS NOT NULL
  `);

  // PUSH NOTIFICATION SUBSCRIPTIONS
  await pool.query(`
    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id SERIAL PRIMARY KEY,
      endpoint TEXT UNIQUE NOT NULL,
      subscription JSONB NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  // CREATE ADMIN IF NOT EXISTS

  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;

  const existing = await pool.query(
    "SELECT id FROM admins WHERE username = $1",
    [username]
  );

  if (!existing.rows.length) {
    const hash = await bcrypt.hash(password, 12);

    await pool.query(
      `INSERT INTO admins
       (username, password_hash)
       VALUES ($1, $2)`,
      [username, hash]
    );
  }

  console.log("Database setup completed");
}
// PUSH NOTIFICATION API

app.get("/api/push/public-key", (req, res) => {
  if (!pushEnabled) {
    return res.status(503).json({ enabled: false });
  }

  res.json({
    enabled: true,
    publicKey: vapidPublicKey
  });
});

app.post("/api/push/subscribe", async (req, res) => {
  try {
    const subscription = req.body.subscription;

    if (
      !subscription ||
      !subscription.endpoint ||
      !subscription.keys ||
      !subscription.keys.p256dh ||
      !subscription.keys.auth
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid subscription"
      });
    }

    await pool.query(
      `INSERT INTO push_subscriptions (endpoint, subscription)
       VALUES ($1, $2)
       ON CONFLICT (endpoint)
       DO UPDATE SET subscription = EXCLUDED.subscription`,
      [subscription.endpoint, JSON.stringify(subscription)]
    );

    res.json({
      success: true,
      message: "Notification subscription saved"
    });

  } catch (error) {
    console.error("Push subscription error:", error);

    res.status(500).json({
      success: false,
      message: "Could not save subscription"
    });
  }
});

app.post("/api/push/unsubscribe", async (req, res) => {
  try {
    const endpoint = req.body.endpoint;

    if (!endpoint) {
      return res.status(400).json({ success: false });
    }

    await pool.query(
      "DELETE FROM push_subscriptions WHERE endpoint = $1",
      [endpoint]
    );

    res.json({ success: true });

  } catch (error) {
    console.error("Unsubscribe error:", error);
    res.status(500).json({ success: false });
  }
});

app.get("/api/admin/push-stats", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT COUNT(*) AS total FROM push_subscriptions"
    );

    res.json({
      success: true,
      subscribers: Number(result.rows[0].total)
    });

  } catch (error) {
    console.error("Push stats error:", error);
    res.status(500).json({ success: false });
  }
});
// SEND PUSH NOTIFICATIONS
async function sendNewsPush(news) {
  if (!pushEnabled) {
    return {
      sent: 0,
      failed: 0,
      skipped: true
    };
  }

  const result = await pool.query(
    "SELECT id, subscription FROM push_subscriptions"
  );

  let sent = 0;
  let failed = 0;

  for (const row of result.rows) {
    try {
      await webpush.sendNotification(
        row.subscription,
        JSON.stringify({
          title: "AREWA BREAKING NEWS",
          body: news.title,
          url: "/"
        })
      );

      sent++;
    } catch (error) {
      failed++;

      if (error.statusCode === 404 || error.statusCode === 410) {
        await pool.query(
          "DELETE FROM push_subscriptions WHERE id = $1",
          [row.id]
        );
      }

      console.error("Push delivery error:", error.message);
    }
  }

  return {
    sent,
    failed,
    skipped: false
  };
}
// =====================================
// HEALTH CHECK
// =====================================

app.get("/health", (req, res) => {
  res.json({
    status: "OK",
    app: "Arewa Breaking News"
  });
});

// =====================================
// ADMIN LOGIN
// =====================================

app.post("/api/admin/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        message: "Username and password are required"
      });
    }

    const result = await pool.query(
      "SELECT * FROM admins WHERE username = $1",
      [username]
    );

    if (
      !result.rows.length ||
      !(await bcrypt.compare(
        password,
        result.rows[0].password_hash
      ))
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid login details"
      });
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({
          error: "Session creation failed"
        });
      }

      req.session.adminId = result.rows[0].id;

      req.session.save((saveError) => {
        if (saveError) {
          return res.status(500).json({
            error: "Login session failed"
          });
        }

        res.json({
          success: true,
          message: "Login successful"
        });
      });
    });

  } catch (error) {
    console.error("Login error:", error);

    res.status(500).json({
      error: "Login failed"
    });
  }
});

// =====================================
// CHECK ADMIN SESSION
// =====================================

app.get("/api/admin/me", (req, res) => {
  res.json({
    authenticated: !!req.session.adminId
  });
});

// =====================================
// ADMIN LOGOUT
// =====================================

app.post("/api/admin/logout", (req, res) => {
  req.session.destroy((error) => {
    if (error) {
      return res.status(500).json({
        error: "Logout failed"
      });
    }

    res.clearCookie("connect.sid");

    res.json({
      success: true
    });
  });
});

// =====================================
// PUBLIC SITE SETTINGS
// =====================================

app.get("/api/site-settings", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        live_enabled,
        breaking_text,
        image_download,
        video_download,
        image_view
      FROM site_settings
      WHERE id = 1
    `);

    res.set("Cache-Control", "no-store");

    res.json(result.rows[0] || {});

  } catch (error) {
    console.error("Public settings error:", error);

    res.status(500).json({
      error: "Unable to load settings"
    });
  }
});

// =====================================
// ADMIN GET SETTINGS
// =====================================

app.get(
  "/api/admin/settings",
  requireAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        "SELECT * FROM site_settings WHERE id = 1"
      );

      res.json(result.rows[0] || {});

    } catch (error) {
      console.error("Admin settings error:", error);

      res.status(500).json({
        error: "Unable to load settings"
      });
    }
  }
);

// =====================================
// ADMIN UPDATE SETTINGS
// =====================================

app.put(
  "/api/admin/settings",
  requireAdmin,
  async (req, res) => {
    try {
      const {
        live_enabled,
        breaking_text,
        image_download,
        video_download,
        image_view
      } = req.body;

      if (
        typeof live_enabled !== "boolean" ||
        typeof breaking_text !== "string" ||
        typeof image_download !== "boolean" ||
        typeof video_download !== "boolean" ||
        typeof image_view !== "boolean" ||
        breaking_text.length > 180
      ) {
        return res.status(400).json({
          error: "Invalid settings information"
        });
      }

      const result = await pool.query(`
        UPDATE site_settings
        SET
          live_enabled = $1,
          breaking_text = $2,
          image_download = $3,
          video_download = $4,
          image_view = $5
        WHERE id = 1
        RETURNING *
      `, [
        live_enabled,
        breaking_text.trim(),
        image_download,
        video_download,
        image_view
      ]);

      res.json({
        success: true,
        settings: result.rows[0]
      });

    } catch (error) {
      console.error("Update settings error:", error);

      res.status(500).json({
        error: "Unable to save settings"
      });
    }
  }
);

// =====================================
// RECORD VISITOR
// =====================================

app.post("/api/analytics/visit", async (req, res) => {
  try {
    // Kada admin ya shiga, kada a ƙirga ziyararsa.
    if (req.session.adminId) {
      return res.json({
        success: true,
        ignored: true
      });
    }

    const visitorId = getVisitorId(req, res);
    const newsId = req.body.newsId || null;

    if (newsId !== null) {
      const id = Number(newsId);

      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({
          error: "Invalid news ID"
        });
      }

      const article = await pool.query(
        "SELECT id FROM news WHERE id = $1",
        [id]
      );

      if (!article.rows.length) {
        return res.status(404).json({
          error: "News not found"
        });
      }

      await pool.query(`
        INSERT INTO analytics_events
          (visitor_id, news_id)
        VALUES ($1, $2)
        ON CONFLICT DO NOTHING
      `, [visitorId, id]);

    } else {
      await pool.query(`
        INSERT INTO analytics_events
          (visitor_id, news_id)
        VALUES ($1, NULL)
        ON CONFLICT DO NOTHING
      `, [visitorId]);
    }

    res.json({
      success: true
    });

  } catch (error) {
    console.error("Analytics tracking error:", error);

    res.status(500).json({
      error: "Unable to record visit"
    });
  }
});

// =====================================
// ADMIN ANALYTICS DASHBOARD API
// =====================================

app.get(
  "/api/admin/analytics",
  requireAdmin,
  async (req, res) => {
    try {
      const totals = await pool.query(`
        SELECT
          COUNT(DISTINCT visitor_id) AS total_visitors,

          COUNT(DISTINCT visitor_id)
            FILTER (
              WHERE viewed_on = CURRENT_DATE
            ) AS today_visitors,

          COUNT(DISTINCT visitor_id)
            FILTER (
              WHERE viewed_on >= CURRENT_DATE - 6
            ) AS weekly_visitors,

          COUNT(DISTINCT visitor_id)
            FILTER (
              WHERE viewed_on >= CURRENT_DATE - 29
            ) AS monthly_visitors

        FROM analytics_events
      `);

      const popular = await pool.query(`
        SELECT
          n.id,
          n.title,
          COUNT(a.id) AS views

        FROM analytics_events a

        JOIN news n ON n.id = a.news_id

        GROUP BY n.id, n.title

        ORDER BY views DESC

        LIMIT 10
      `);

      res.set("Cache-Control", "no-store");

      res.json({
        success: true,
        visitors: totals.rows[0],
        popular_news: popular.rows
      });

    } catch (error) {
      console.error("Analytics dashboard error:", error);

      res.status(500).json({
        error: "Unable to load analytics"
      });
    }
  }
);

// =====================================
// SECURE MEDIA UPLOAD
// =====================================

app.post(
  "/api/admin/upload",
  requireAdmin,

  upload.fields([
    { name: "topMedia", maxCount: 5 },
    { name: "middleMedia", maxCount: 5 }
  ]),

  async (req, res) => {
    try {
      const topFiles = req.files?.topMedia || [];
      const middleFiles = req.files?.middleMedia || [];

      if (!topFiles.length && !middleFiles.length) {
        return res.status(400).json({
          error: "Choose at least one media file"
        });
      }

      const media = [];

      for (const file of topFiles) {
        const result = await uploadToCloudinary(file);

        media.push({
          position: "top",
          media_url: result.url,
          media_type: result.type
        });
      }

      for (const file of middleFiles) {
        const result = await uploadToCloudinary(file);

        media.push({
          position: "middle",
          media_url: result.url,
          media_type: result.type
        });
      }

      res.json({
        success: true,
        media
      });

    } catch (error) {
      console.error("UPLOAD ERROR:", error);

      res.status(500).json({
        error: error.message || "Media upload failed"
      });
    }
  }
);

// =====================================
// GET ALL NEWS
// =====================================

app.get("/api/news", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        n.*,
        COALESCE(
          (
            SELECT json_agg(
              json_build_object(
                'id', m.id,
                'media_url', m.media_url,
                'media_type', m.media_type,
                'position', m.position,
                'description', m.description
              )
              ORDER BY m.id
            )
            FROM news_media m
            WHERE m.news_id = n.id
          ),
          '[]'::json
        ) AS media
      FROM news n
      ORDER BY n.created_at DESC
    `);

    res.json(result.rows);

  } catch (error) {
    console.error("Get news error:", error);

    res.status(500).json({
      error: "Unable to load news"
    });
  }
});

// =====================================
// GET ONE NEWS
// =====================================

app.get("/api/news/:id", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM news WHERE id = $1",
      [req.params.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "News not found"
      });
    }

    const media = await pool.query(
      `SELECT *
       FROM news_media
       WHERE news_id = $1
       ORDER BY id`,
      [req.params.id]
    );

    res.json({
      ...result.rows[0],
      media: media.rows
    });

  } catch (error) {
    console.error("Get one news error:", error);

    res.status(500).json({
      error: "Server error"
    });
  }
});

// =====================================
// PUBLISH NEWS
// =====================================

app.post("/api/news", requireAdmin, async (req, res) => {
  const {
    title, summary, content, category, media_url, media_type, media
  } = req.body || {};

  if (typeof title !== "string" || !title.trim() ||
      typeof content !== "string" || !content.trim()) {
    return res.status(400).json({ error: "Title and content are required" });
  }

  const mediaItems = Array.isArray(media) ? media : [];
  if (mediaItems.length > 10) {
    return res.status(400).json({ error: "Maximum of ten media files allowed" });
  }

  let topCount = 0;
  let middleCount = 0;
  for (const item of mediaItems) {
    if (!item || typeof item.media_url !== "string" || !item.media_url.trim() ||
        !["image", "video"].includes(item.media_type) ||
        !["top", "middle"].includes(item.position)) {
      return res.status(400).json({ error: "Invalid media information" });
    }
    if (item.position === "top") topCount++;
    if (item.position === "middle") middleCount++;
  }
  if (topCount > 5 || middleCount > 5) {
    return res.status(400).json({ error: "Maximum five media files per section" });
  }

  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;

    const result = await client.query(
      `INSERT INTO news
       (title, summary, content, category, media_url, media_type)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [title.trim(), summary || null, content.trim(), category || null,
       media_url || null, media_type || null]
    );
    const publishedNews = result.rows[0];

    for (const item of mediaItems) {
      await client.query(
        `INSERT INTO news_media
         (news_id, media_url, media_type, position, description)
         VALUES ($1, $2, $3, $4, $5)`,
        [publishedNews.id, item.media_url, item.media_type, item.position,
         item.description || null]
      );
    }

    await client.query("COMMIT");
    transactionStarted = false;

    let notifications = { sent: 0, failed: 0, skipped: true };
    try {
      notifications = await sendNewsPush(publishedNews);
    } catch (pushError) {
      console.error("Push notification process failed:", pushError);
    }

    return res.status(201).json({
      success: true,
      message: "News published successfully",
      news: publishedNews,
      notifications
    });
  } catch (error) {
    if (client && transactionStarted) {
      try { await client.query("ROLLBACK"); }
      catch (rollbackError) { console.error("Rollback error:", rollbackError); }
    }
    console.error("Publish news error:", error);
    return res.status(500).json({
      success: false,
      error: "Unable to publish news"
    });
  } finally {
    if (client) client.release();
  }
});

// =====================================
// DELETE NEWS
// =====================================

app.delete("/api/news/:id", requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid news ID" });
    }
    const result = await pool.query(
      "DELETE FROM news WHERE id = $1 RETURNING id", [id]
    );
    if (!result.rowCount) {
      return res.status(404).json({ error: "News not found" });
    }
    return res.json({ success: true, message: "News deleted" });
  } catch (error) {
    console.error("Delete news error:", error);
    return res.status(500).json({ error: "Unable to delete news" });
  }
});
// =====================================
// SEO ARTICLE PAGES AND DYNAMIC SITEMAP
// =====================================

function seoEscape(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

// DYNAMIC SITEMAP
app.get("/sitemap.xml", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, created_at FROM news ORDER BY created_at DESC"
    );

    const articles = result.rows.map(item => `
  <url>
    <loc>https://arewabreakingnews.name.ng/news/${item.id}</loc>
    <lastmod>${new Date(item.created_at).toISOString().slice(0,10)}</lastmod>
  </url>`).join("");

    res.type("application/xml").send(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://arewabreakingnews.name.ng/</loc>
  </url>
    <url>
    <loc>https://arewabreakingnews.name.ng/disclaimer.html</loc>
  </url>
  ${articles}
</urlset>`);

  } catch (error) {
    console.error(error);
    res.status(500).send("Sitemap error");
  }
});

// INDIVIDUAL NEWS PAGE
app.get("/news/:id", async (req, res) => {
  try {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(404).send("News not found");
    }

    const result = await pool.query(
      "SELECT * FROM news WHERE id = $1",
      [id]
    );

    if (!result.rows.length) {
      return res.status(404).send("News not found");
    }

    const article = result.rows[0];

    const mediaResult = await pool.query(
      "SELECT * FROM news_media WHERE news_id = $1 ORDER BY id",
      [id]
    );

    const title = seoEscape(article.title);
    const summary = seoEscape(article.summary || "");
    const content = String(article.content || "")
      .split(/\n\s*\n/)
      .map(p => `<p>${seoEscape(p).replace(/\n/g, "<br>")}</p>`)
      .join("");

    const media = mediaResult.rows.map(item => {
      const url = seoEscape(item.media_url);

      if (!/^https?:\/\//i.test(item.media_url || "")) {
        return "";
      }

      if (item.media_type === "video") {
        return `<video controls playsinline style="max-width:100%">
          <source src="${url}">
        </video>`;
      }

      return `<img src="${url}" alt="${title}" style="max-width:100%">`;
    }).join("");

    const canonical =
      `https://arewabreakingnews.name.ng/news/${id}`;

    res.type("html").send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} | AREWA BREAKING NEWS</title>
<meta name="description" content="${summary}">
<link rel="canonical" href="${canonical}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${summary}">
<meta property="og:url" content="${canonical}">
<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-9430462674297608" crossorigin="anonymous"></script>
<style>
body{font-family:Arial,sans-serif;line-height:1.7;margin:0;color:#222}
header{background:#c90018;color:white;padding:20px}
main{max-width:850px;margin:auto;padding:18px}
img,video{display:block;margin:15px auto}
h1{line-height:1.4}
a{color:#c90018}
</style>
</head>
<body>
<header><a href="/" style="color:white">AREWA BREAKING NEWS</a></header>
<main>
<p><a href="/">← Back to Home</a></p>
<h1>${title}</h1>
<p><strong>${summary}</strong></p>
${media}
<article>${content}</article>
<p><a href="/">Read more news</a></p>
</main>
</body>
</html>`);

  } catch (error) {
    console.error("Article page error:", error);
    res.status(500).send("Unable to load news");
  }
});
// =====================================
// STATIC WEBSITE FILES
// =====================================

app.use(express.static(__dirname));
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "admin.html")));
app.get("/privacy", (req, res) => res.sendFile(path.join(__dirname, "privacy.html")));

// =====================================
// ERROR HANDLER
// =====================================

app.use((error, req, res, next) => {
  console.error("Unhandled application error:", error);
  if (res.headersSent) return next(error);
  return res.status(500).json({ error: "Internal server error" });
});

// =====================================
// START SERVER
// =====================================

async function startServer() {
  try {
    await setupDatabase();
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Arewa Breaking News running on port ${PORT}`);
      console.log(`Push notifications: ${pushEnabled ? "enabled" : "not configured"}`);
    });
  } catch (error) {
    console.error("Server startup failed:", error);
    process.exit(1);
  }
}

startServer();
