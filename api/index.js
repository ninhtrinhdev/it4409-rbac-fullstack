// Điểm vào serverless trên Vercel: kết nối MongoDB một lần rồi chuyển request cho Express
const mongoose = require("../backend/node_modules/mongoose");
const app = require("../backend/server");

let connecting;

module.exports = async (req, res) => {
  try {
    connecting ||= mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 8000 });
    await connecting;
  } catch (err) {
    connecting = undefined;
    console.error("MongoDB Error:", err.message);
    res.statusCode = 500;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    return res.end(JSON.stringify({ error: { code: "INTERNAL_ERROR", message: "Máy chủ chưa kết nối được cơ sở dữ liệu." } }));
  }
  return app(req, res);
};
