const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const cloudinary = require("cloudinary").v2;
const multer = require("multer");
const path = require("path");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL ||
    !process.env.ADMIN_USERNAME ||
    !process.env.ADMIN_PASSWORD ||
    !process.env.SESSION_SECRET) {
  throw new Error("Required environment variables are missing");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
});

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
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

function requireAdmin(req, res, next) {
  if (!req.session.adminId) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

// MEDIA UPLOAD SETTINGS
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024 },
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
      cb(new Error("Only supported image and video files are allowed"));
    }
  }
});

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
        resolve({
          url: result.secure_url,
          type: resourceType
        });
      }
    );

    stream.end(file.buffer);
  });
}

// DATABASE SETUP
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

  // Add new columns without deleting existing news
  await pool.query(`
    ALTER TABLE news
    ADD COLUMN IF NOT EXISTS summary TEXT,
    ADD COLUMN IF NOT EXISTS media_url TEXT,
    ADD COLUMN IF NOT EXISTS media_type VARCHAR(20)
  `);

  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;

  const existing = await pool.query(
    "SELECT id FROM admins WHERE username = $1",
    [username]
  );

  if (!existing.rows.length) {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      "INSERT INTO admins (username, password_hash) VALUES ($1, $2)",
      [username, hash]
    );
  }

  console.log("Database setup completed");
}

// HEALTH
app.get("/health", (req, res) => {
  res.json({ status: "OK", app: "Arewa Breaking News" });
});

// LOGIN
app.post("/api/admin/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const result = await pool.query(
      "SELECT * FROM admins WHERE username = $1",
      [username]
    );

    if (!result.rows.length ||
        !(await bcrypt.compare(password, result.rows[0].password_hash))) {
      return res.status(401).json({
        success: false,
        message: "Invalid login details"
      });
    }

    req.session.adminId = result.rows[0].id;
    res.json({ success: true, message: "Login successful" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Login failed" });
  }
});

// CHECK SESSION
app.get("/api/admin/me", (req, res) => {
  res.json({ authenticated: !!req.session.adminId });
});

// LOGOUT
app.post("/api/admin/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ success: true });
  });
});

// UPLOAD IMAGE OR VIDEO
app.post(
  "/api/admin/upload",
  requireAdmin,
  upload.single("media"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ error: "Choose an image or video" });
      }

      const result = await uploadToCloudinary(req.file);

      res.json({
        success: true,
        media_url: result.url,
        media_type: result.type
      });
    } catch (error) {
      console.error("Upload error:", error);
      res.status(500).json({ error: "Media upload failed" });
    }
  }
);

// GET ALL NEWS
app.get("/api/news", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM news ORDER BY created_at DESC"
    );
    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Unable to load news" });
  }
});

// GET ONE NEWS
app.get("/api/news/:id", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM news WHERE id = $1",
      [req.params.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({ error: "News not found" });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Server error" });
  }
});

// PUBLISH NEWS
app.post("/api/news", requireAdmin, async (req, res) => {
  try {
    const {
      title,
      summary,
      content,
      category,
      media_url,
      media_type
    } = req.body;

    if (!title || !content) {
      return res.status(400).json({
        error: "Title and content are required"
      });
    }

    const result = await pool.query(
      `INSERT INTO news
       (title, summary, content, category, media_url, media_type, image_url)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [
        title,
        summary || "",
        content,
        category || "General",
        media_url || null,
        media_type || null,
        media_type === "image" ? media_url : null
      ]
    );

    res.status(201).json({
      success: true,
      news: result.rows[0]
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Unable to publish news" });
  }
});

// DELETE NEWS
app.delete("/api/news/:id", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM news WHERE id = $1 RETURNING id",
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "News not found" });
    }

    res.json({ success: true });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Unable to delete news" });
  }
});

// STATIC WEBSITE
app.use(express.static(__dirname));

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// UPLOAD ERRORS
app.use((error, req, res, next) => {
  console.error(error);
  res.status(400).json({
    error: error.message || "Request failed"
  });
});

app.use((req, res) => {
  res.status(404).json({ error: "Page not found" });
});

// START SERVER
async function startServer() {
  try {
    await setupDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`Arewa Breaking News running on port ${PORT}`);
    });
  } catch (error) {
    console.error("SERVER STARTUP FAILED:", error);
    process.exit(1);
  }
}

startServer();
