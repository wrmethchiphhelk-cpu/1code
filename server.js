const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

const ROOT = __dirname;
const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT || 3000);
const databasePath = path.resolve(process.env.DB_PATH || path.join(ROOT, "data", "baan-dee.sqlite"));
const sessions = new Map();
const loginAttempts = new Map();
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".jpeg": "image/jpeg",
  ".jpg": "image/jpeg",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".mp4": "video/mp4",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};

function loadLocalEnvironment() {
  const envPath = path.join(ROOT, ".env");
  if (!fs.existsSync(envPath)) return;

  for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || Object.hasOwn(process.env, match[1])) continue;
    const value = match[2].replace(/^(['"])(.*)\1$/, "$2");
    process.env[match[1]] = value;
  }
}

loadLocalEnvironment();

if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_USERNAME and an ADMIN_PASSWORD of at least 12 characters in .env before starting the server.");
  process.exit(1);
}

fs.mkdirSync(path.dirname(databasePath), { recursive: true });
const database = new DatabaseSync(databasePath);
database.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS properties (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    location TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL,
    price REAL NOT NULL CHECK (price > 0),
    beds INTEGER NOT NULL CHECK (beds >= 0),
    baths INTEGER NOT NULL CHECK (baths >= 0),
    area REAL NOT NULL CHECK (area > 0),
    image TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('published', 'draft', 'sold')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS inquiries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    property_id TEXT,
    property_name TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'contacted', 'visit', 'closed')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

if (database.prepare("SELECT COUNT(*) AS count FROM properties").get().count === 0) {
  const seed = JSON.parse(fs.readFileSync(path.join(ROOT, "data", "default-properties.json"), "utf8"));
  const insert = database.prepare(`
    INSERT INTO properties (id, name, location, detail, type, price, beds, baths, area, image, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  database.exec("BEGIN");
  try {
    for (const property of seed) {
      insert.run(
        property.id, property.name, property.location, property.detail, property.type,
        property.price, property.beds, property.baths, property.area, property.image, property.status,
      );
    }
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}

const propertyColumns = "id, name, location, detail, type, price, beds, baths, area, image, status, created_at, updated_at";
const selectProperties = database.prepare(`SELECT ${propertyColumns} FROM properties ORDER BY created_at DESC, name`);
const selectPublishedProperties = database.prepare(`SELECT ${propertyColumns} FROM properties WHERE status = 'published' ORDER BY created_at DESC, name`);
const selectProperty = database.prepare(`SELECT ${propertyColumns} FROM properties WHERE id = ?`);
const selectInquiries = database.prepare("SELECT id, name, phone, email, property_id AS propertyId, property_name AS propertyName, message, status, created_at AS createdAt FROM inquiries ORDER BY created_at DESC, id DESC");

function sendJson(response, status, value, headers = {}) {
  response.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
  response.end(JSON.stringify(value));
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
      if (Buffer.byteLength(body) > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Request body is too large"), { status: 413 }));
        request.destroy();
      }
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { status: 400 }));
      }
    });
    request.on("error", reject);
  });
}

function getCookies(request) {
  return Object.fromEntries((request.headers.cookie || "").split(";").map((part) => {
    const separator = part.indexOf("=");
    if (separator < 0) return ["", ""];
    return [part.slice(0, separator).trim(), decodeURIComponent(part.slice(separator + 1).trim())];
  }).filter(([key]) => key));
}

function getSession(request) {
  const token = getCookies(request).baan_dee_session;
  const session = token && sessions.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return null;
  }
  session.expiresAt = Date.now() + SESSION_TTL_MS;
  return token;
}

function unauthorized(response) {
  sendJson(response, 401, { error: "กรุณาเข้าสู่ระบบแอดมินก่อน" });
}

function checkLoginLimit(request) {
  const key = request.socket.remoteAddress || "unknown";
  const now = Date.now();
  const record = loginAttempts.get(key);
  if (record && record.blockedUntil > now) return false;
  if (!record || now - record.startedAt > 15 * 60 * 1000) {
    loginAttempts.set(key, { count: 0, startedAt: now, blockedUntil: 0 });
  }
  return true;
}

function recordFailedLogin(request) {
  const key = request.socket.remoteAddress || "unknown";
  const now = Date.now();
  const record = loginAttempts.get(key) || { count: 0, startedAt: now, blockedUntil: 0 };
  record.count += 1;
  if (record.count >= 5) record.blockedUntil = now + 15 * 60 * 1000;
  loginAttempts.set(key, record);
}

function validText(value, maxLength, required = true) {
  return typeof value === "string" && value.trim().length <= maxLength && (!required || value.trim().length > 0);
}

function validateProperty(value) {
  const allowedTypes = ["บ้านเดี่ยว", "บ้านสองชั้น", "ทาวน์เฮาส์", "คอนโด"];
  const allowedStatuses = ["published", "draft", "sold"];
  let image;
  try {
    image = new URL(value.image, "http://localhost");
  } catch {
    return "รูปภาพต้องเป็น URL หรือพาธที่ถูกต้อง";
  }

  if (!validText(value.name, 120) || !validText(value.location, 80) ||
      !validText(value.detail || "", 160, false) || !allowedTypes.includes(value.type) ||
      !Number.isFinite(Number(value.price)) || Number(value.price) <= 0 ||
      !Number.isInteger(Number(value.beds)) || Number(value.beds) < 0 ||
      !Number.isInteger(Number(value.baths)) || Number(value.baths) < 0 ||
      !Number.isFinite(Number(value.area)) || Number(value.area) <= 0 ||
      !validText(value.image, 1000) || !allowedStatuses.includes(value.status) ||
      !["http:", "https:"].includes(image.protocol) && !value.image.startsWith("/")) {
    return "ข้อมูลบ้านไม่ถูกต้อง กรุณาตรวจสอบช่องที่กรอก";
  }
  return null;
}

function createProperty(value, id = crypto.randomUUID()) {
  database.prepare(`
    INSERT INTO properties (id, name, location, detail, type, price, beds, baths, area, image, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id, value.name.trim(), value.location.trim(), (value.detail || "").trim(), value.type,
    Number(value.price), Number(value.beds), Number(value.baths), Number(value.area),
    value.image.trim(), value.status,
  );
  return selectProperty.get(id);
}

function updateProperty(id, value) {
  const result = database.prepare(`
    UPDATE properties SET name = ?, location = ?, detail = ?, type = ?, price = ?, beds = ?, baths = ?,
      area = ?, image = ?, status = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    value.name.trim(), value.location.trim(), (value.detail || "").trim(), value.type,
    Number(value.price), Number(value.beds), Number(value.baths), Number(value.area),
    value.image.trim(), value.status, id,
  );
  return result.changes ? selectProperty.get(id) : null;
}

function safeEqual(first, second) {
  const firstBuffer = Buffer.from(first);
  const secondBuffer = Buffer.from(second);
  return firstBuffer.length === secondBuffer.length && crypto.timingSafeEqual(firstBuffer, secondBuffer);
}

async function handleApi(request, response, url) {
  const { pathname } = url;

  if (pathname === "/api/login" && request.method === "POST") {
    if (!checkLoginLimit(request)) return sendJson(response, 429, { error: "ลองเข้าสู่ระบบใหม่ในอีก 15 นาที" });
    const body = await readJson(request);
    const valid = safeEqual(String(body.username || ""), process.env.ADMIN_USERNAME) &&
      safeEqual(String(body.password || ""), process.env.ADMIN_PASSWORD);
    if (!valid) {
      recordFailedLogin(request);
      return sendJson(response, 401, { error: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง" });
    }
    loginAttempts.delete(request.socket.remoteAddress || "unknown");
    const token = crypto.randomBytes(32).toString("base64url");
    sessions.set(token, { expiresAt: Date.now() + SESSION_TTL_MS });
    const secure = request.socket.encrypted ? "; Secure" : "";
    return sendJson(response, 200, { ok: true }, {
      "Set-Cookie": `baan_dee_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${secure}`,
    });
  }

  if (pathname === "/api/logout" && request.method === "POST") {
    const token = getCookies(request).baan_dee_session;
    if (token) sessions.delete(token);
    return sendJson(response, 200, { ok: true }, {
      "Set-Cookie": "baan_dee_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
    });
  }

  if (pathname === "/api/properties" && request.method === "GET") {
    return sendJson(response, 200, selectPublishedProperties.all());
  }

  if (pathname === "/api/inquiries" && request.method === "POST") {
    const body = await readJson(request);
    const property = body.propertyId ? selectProperty.get(body.propertyId) : null;
    const propertyName = property ? property.name : "ยังไม่ระบุ";
    if (!validText(body.name, 120) || !validText(body.phone, 40) ||
        !validText(body.email || "", 254, false) || !validText(body.message, 3000) ||
        !validText(String(body.propertyId || ""), 100, false) || body.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email) ||
        body.propertyId && !property) {
      return sendJson(response, 400, { error: "กรุณาตรวจสอบข้อมูลแบบสอบถาม" });
    }
    const result = database.prepare(`
      INSERT INTO inquiries (name, phone, email, property_id, property_name, message)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(body.name.trim(), body.phone.trim(), (body.email || "").trim(), body.propertyId || null, propertyName, body.message.trim());
    return sendJson(response, 201, { id: Number(result.lastInsertRowid), message: "บันทึกแบบสอบถามแล้ว" });
  }

  if (!pathname.startsWith("/api/admin/")) {
    return sendJson(response, 404, { error: "ไม่พบ API ที่ร้องขอ" });
  }
  if (!getSession(request)) return unauthorized(response);

  if (pathname === "/api/admin/session" && request.method === "GET") {
    return sendJson(response, 200, { authenticated: true });
  }
  if (pathname === "/api/admin/properties" && request.method === "GET") {
    return sendJson(response, 200, selectProperties.all());
  }
  if (pathname === "/api/admin/properties" && request.method === "POST") {
    const body = await readJson(request);
    const error = validateProperty(body);
    if (error) return sendJson(response, 400, { error });
    return sendJson(response, 201, createProperty(body));
  }
  const propertyRoute = pathname.match(/^\/api\/admin\/properties\/([^/]+)$/);
  if (propertyRoute && request.method === "PUT") {
    const id = decodeURIComponent(propertyRoute[1]);
    const body = await readJson(request);
    const error = validateProperty(body);
    if (error) return sendJson(response, 400, { error });
    const property = updateProperty(id, body);
    return property ? sendJson(response, 200, property) : sendJson(response, 404, { error: "ไม่พบรายการบ้าน" });
  }
  if (propertyRoute && request.method === "DELETE") {
    const id = decodeURIComponent(propertyRoute[1]);
    const result = database.prepare("DELETE FROM properties WHERE id = ?").run(id);
    return result.changes ? sendJson(response, 200, { ok: true }) : sendJson(response, 404, { error: "ไม่พบรายการบ้าน" });
  }
  if (pathname === "/api/admin/inquiries" && request.method === "GET") {
    return sendJson(response, 200, selectInquiries.all());
  }
  const inquiryRoute = pathname.match(/^\/api\/admin\/inquiries\/(\d+)$/);
  if (inquiryRoute && request.method === "PATCH") {
    const body = await readJson(request);
    const allowedStatuses = ["new", "contacted", "visit", "closed"];
    if (!allowedStatuses.includes(body.status)) return sendJson(response, 400, { error: "สถานะไม่ถูกต้อง" });
    const result = database.prepare("UPDATE inquiries SET status = ? WHERE id = ?").run(body.status, Number(inquiryRoute[1]));
    return result.changes ? sendJson(response, 200, { ok: true }) : sendJson(response, 404, { error: "ไม่พบแบบสอบถาม" });
  }
  if (inquiryRoute && request.method === "DELETE") {
    const result = database.prepare("DELETE FROM inquiries WHERE id = ?").run(Number(inquiryRoute[1]));
    return result.changes ? sendJson(response, 200, { ok: true }) : sendJson(response, 404, { error: "ไม่พบแบบสอบถาม" });
  }
  return sendJson(response, 404, { error: "ไม่พบ API ที่ร้องขอ" });
}

function serveStatic(request, response, url) {
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch {
    response.writeHead(400).end("Bad request");
    return;
  }
  if (pathname === "/") pathname = "/index.html";
  if (pathname === "/admin" || pathname === "/admin/") pathname = "/admin.html";
  const filePath = path.resolve(ROOT, `.${pathname}`);
  if (!filePath.startsWith(`${ROOT}${path.sep}`) || pathname.startsWith("/data/") || pathname === "/server.js") {
    response.writeHead(404).end("Not found");
    return;
  }
  fs.stat(filePath, (error, stats) => {
    if (error || !stats.isFile()) {
      response.writeHead(404).end("Not found");
      return;
    }
    response.writeHead(200, {
      "Cache-Control": "no-cache",
      "Content-Type": MIME_TYPES[path.extname(filePath).toLowerCase()] || "application/octet-stream",
    });
    fs.createReadStream(filePath).pipe(response);
  });
}

const server = http.createServer((request, response) => {
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  let url;
  try {
    url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  } catch {
    return sendJson(response, 400, { error: "Invalid request URL" });
  }
  if (url.pathname.startsWith("/api/")) {
    handleApi(request, response, url).catch((error) => {
      if (!response.headersSent) sendJson(response, error.status || 500, { error: error.status ? error.message : "เกิดข้อผิดพลาดในเซิร์ฟเวอร์" });
      if (!error.status) console.error(error);
    });
    return;
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405, { Allow: "GET, HEAD" }).end("Method not allowed");
    return;
  }
  serveStatic(request, response, url);
});

server.listen(PORT, HOST, () => {
  console.log(`Baan Dee server listening at http://${HOST}:${PORT}`);
  console.log(`SQLite database: ${databasePath}`);
});

function closeServer() {
  server.close(() => {
    database.close();
    process.exit(0);
  });
}

process.on("SIGINT", closeServer);
process.on("SIGTERM", closeServer);
