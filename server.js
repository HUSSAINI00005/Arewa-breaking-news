require("dotenv").config();

const express = require("express");
const session = require("express-session");
const pgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL ||
    !process.env.ADMIN_USERNAME ||
    !process.env.ADMIN_PASSWORD) {
  throw new Error("Missing required environment variables.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false }
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  store: new pgSession({
    pool,
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 8
  }
}));

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS news (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      content TEXT NOT NULL,
      image_url TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    )
  `);

  const username = process.env.ADMIN_USERNAME;
  const passwordHash = await bcrypt.hash(
    process.env.ADMIN_PASSWORD, 12
  );

  await pool.query(`
    INSERT INTO admins (username, password_hash)
    VALUES ($1, $2)
    ON CONFLICT (username) DO NOTHING
  `, [username, passwordHash]);
}

function requireAdmin(req, res, next) {
  if (!req.session.adminId) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
}

// Admin login
app.post("/api/admin/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const result = await pool.query(
      "SELECT * FROM admins WHERE username = $1",
      [username]
    );

    if (!result.rows.length) {
      return res.status(401).json({ error: "Invalid login" });
    }

    const admin = result.rows[0];
    const valid = await bcrypt.compare(
      password,
      admin.password_hash
    );

    if (!valid) {
      return res.status(401).json({ error: "Invalid login" });
    }

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: "Session error" });

      req.session.adminId = admin.id;
      res.json({ success: true });
    });
  } catch (error) {
    res.status(500).json({ error: "Login failed" });
  }
});

// Check login
app.get("/api/admin/me", requireAdmin, (req, res) => {
  res.json({ authenticated: true });
});

// Logout
app.post("/api/admin/logout", requireAdmin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ success: true });
  });
});

// Public news
app.get("/api/news", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM news ORDER BY created_at DESC"
    );
    res.json(result.rows);
  } catch {
    res.status(500).json({ error: "Could not load news" });
  }
});

// Publish news
app.post("/api/news", requireAdmin, async (req, res) => {
  try {
    const { title, category, content, image_url } = req.body;

    if (!title || !category || !content) {
      return res.status(400).json({ error: "Fill required fields" });
    }

    const result = await pool.query(
      `INSERT INTO news (title, category, content, image_url)
       VALUES ($1, $2, $3, $4) RETURNING *`,
      [title, category, content, image_url || null]
    );

    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Could not publish news" });
  }
});

// Delete news
app.delete("/api/news/:id", requireAdmin, async (req, res) => {
  try {
    await pool.query(
      "DELETE FROM news WHERE id = $1",
      [req.params.id]
    );
    res.json({ success: true });
  } catch {
    res.status(500).json({ error: "Could not delete news" });
  }
});

app.use(express.static(path.join(__dirname)));

setupDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Arewa Breaking News running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Database setup failed:", error);
    process.exit(1);
  });
