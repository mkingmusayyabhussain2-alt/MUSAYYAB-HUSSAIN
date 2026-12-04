// POST /api/auth/login — log in with username or email + password.
// 5 wrong attempts on one identifier = 15 minute lock.
var bcrypt = require("bcryptjs");
var crypto = require("crypto");

var MAX_ATTEMPTS = 5;
var LOCK_SECONDS = 900;

function kvClient() {
  if (!process.env.KV_REST_API_URL || !process.env.KV_REST_API_TOKEN) return null;
  try { return require("@vercel/kv").kv; } catch (e) { return null; }
}
function send(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  var b = req.body;
  if (typeof b === "string") { try { b = JSON.parse(b); } catch (e) { b = {}; } }
  return (b && typeof b === "object") ? b : {};
}
function newToken() { return crypto.randomBytes(32).toString("hex"); }

module.exports = async function handler(req, res) {
  try {
    if (req.method !== "POST") {
      return send(res, 405, { ok: false, error: "method_not_allowed", message: "POST only." });
    }
    var kv = kvClient();
    if (!kv) {
      return send(res, 503, { ok: false, error: "service_unavailable", message: "Login abhi available nahi hai." });
    }
    var body = readBody(req);
    var identifier = String(body.identifier || "").trim().toLowerCase();
    var password = String(body.password || "");
    if (!identifier || !password) {
      return send(res, 400, { ok: false, error: "missing_fields", message: "Username/email aur password dono likho." });
    }

    var attemptsKey = "login-attempts:" + identifier;
    var attempts = await kv.get(attemptsKey);
    if (attempts && Number(attempts) >= MAX_ATTEMPTS) {
      return send(res, 429, { ok: false, error: "locked", message: "Bohat ghalat koshishein — 15 minute baad dobara try karo." });
    }

    var email = identifier;
    var user = null;
    if (identifier.indexOf("@") === -1) {
      var mapped = await kv.get("user:name:" + identifier);
      if (mapped) email = String(mapped);
    }
    if (email) user = await kv.get("user:email:" + email);

    var okPass = false;
    if (user && user.passwordHash) okPass = await bcrypt.compare(password, user.passwordHash);
    if (!okPass) {
      var count = await kv.incr(attemptsKey);
      if (count === 1) await kv.expire(attemptsKey, LOCK_SECONDS);
      var left = MAX_ATTEMPTS - count;
      var msg = left > 0
        ? "Ghalat username/email ya password. (" + left + " koshish baqi)"
        : "Bohat ghalat koshishein — 15 minute baad dobara try karo.";
      return send(res, 401, { ok: false, error: "bad_credentials", message: msg });
    }

    await kv.del(attemptsKey);
    var token = newToken();
    await kv.set("session:" + token, { username: user.username, email: user.email }, { ex: 604800 });
    return send(res, 200, { ok: true, token: token, user: { username: user.username, email: user.email } });
  } catch (e) {
    return send(res, 500, { ok: false, error: "server_error", message: "Kuch ghalat ho gaya. Dobara try karo." });
  }
};
