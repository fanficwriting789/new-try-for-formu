// server.js - 使用 Cloudflare R2 做存储的最小可用 API
// 功能：登录 / 发帖 / 列表 / 详情 / 评论 / 点赞 / 收藏 / 更新用户资料

require("dotenv").config();

const express = require("express");
const cors = require("cors");
const bodyParser = require("body-parser");
const xss = require("xss");
const {
  S3Client,
  GetObjectCommand,
  PutObjectCommand,
} = require("@aws-sdk/client-s3");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const app = express();
app.use(cors());
app.use(bodyParser.json({ limit: "200mb" })); // 支持长文 + base64 图片

// 兼容旧版前端未带 /api 前缀的请求
const legacyApiPrefixes = [
  "/users",
  "/posts",
  "/uploads",
  "/comments",
  "/admin",
  "/health",
];
app.use((req, _res, next) => {
  if (req.path === "/" || req.path.startsWith("/api")) {
    return next();
  }
  const needRewrite = legacyApiPrefixes.some(
    (prefix) =>
      req.path === prefix || req.path.startsWith(`${prefix}/`)
  );
  if (needRewrite) {
    req.url = `/api${req.url}`;
  }
  next();
});

/**********************
 * 1. R2 客户端初始化
 **********************/
const R2_ENDPOINT = process.env.R2_ENDPOINT; // 例如：https://a680....cloudflarestorage.com
const R2_BUCKET_NAME = process.env.R2_BUCKET_NAME; // 例如：hrkilove
const formatEndpoint = (url) => (url ? url.replace(/\/$/, "") : "");
const cleanEndpoint = formatEndpoint(R2_ENDPOINT);
const R2_PUBLIC_BASE =
  process.env.R2_PUBLIC_BASE ||
  process.env.R2_PUBLIC_DOMAIN ||
  `${cleanEndpoint}/${R2_BUCKET_NAME}`;
const MAX_UPLOAD_SIZE_MB = parseInt(
  process.env.MAX_UPLOAD_SIZE_MB || "200",
  10
);
const MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024;
const ADMIN_INVITE_CODE = (process.env.ADMIN_INVITE_CODE || "").trim();
const ADMIN_APPLY_SECRET = (process.env.ADMIN_APPLY_SECRET || "guanliyuan").trim();

if (!R2_ENDPOINT || !R2_BUCKET_NAME) {
  console.error("❌ 请在 .env 里配置 R2_ENDPOINT 和 R2_BUCKET_NAME");
  process.exit(1);
}

const s3 = new S3Client({
  region: "auto",
  endpoint: R2_ENDPOINT,
  credentials: {
    accessKeyId: process.env.R2_ACCESS_KEY_ID,
    secretAccessKey: process.env.R2_SECRET_ACCESS_KEY,
  },
});

/**********************
 * 2. R2 JSON 帮助函数
 **********************/
function streamToString(stream) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    stream.on("data", (chunk) => chunks.push(chunk));
    stream.on("end", () =>
      resolve(Buffer.concat(chunks).toString("utf8"))
    );
    stream.on("error", reject);
  });
}

async function readJson(key, fallback) {
  try {
    const result = await s3.send(
      new GetObjectCommand({
        Bucket: R2_BUCKET_NAME,
        Key: key,
      })
    );
    const text = await streamToString(result.Body);
    return JSON.parse(text);
  } catch (err) {
    // R2 不存在这个 Key 时会报错，这里直接返回默认值
    if (
      err.name === "NoSuchKey" ||
      err.$metadata?.httpStatusCode === 404
    ) {
      return fallback;
    }
    console.error("读取 R2 失败:", key, err);
    return fallback;
  }
}

async function writeJson(key, data) {
  const body = JSON.stringify(data, null, 2);
  try {
    await s3.send(
      new PutObjectCommand({
        Bucket: R2_BUCKET_NAME,
        Key: key,
        Body: body,
        ContentType: "application/json; charset=utf-8",
      })
    );
  } catch (err) {
    console.error("写入 R2 失败:", key, err);
    throw err;
  }
}

function sanitizeFilename(filename = "") {
  return filename.replace(/[^a-zA-Z0-9-_.]/g, "_");
}

function decodeDataUrl(dataUrl) {
  if (!dataUrl) {
    throw new Error("缺少数据内容");
  }
  const matches = dataUrl.match(/^data:(.*?);base64,(.*)$/);
  if (!matches) {
    throw new Error("数据格式不正确");
  }
  const [, contentType, base64] = matches;
  const buffer = Buffer.from(base64, "base64");
  return { buffer, contentType };
}

// 简单生成唯一 ID（字符串）
function uid() {
  return (
    Date.now().toString(36) +
    Math.random().toString(36).slice(2, 8)
  );
}

// 计算用户等级（基于积分）
function calculateLevel(points = 0) {
  if (points < 100) return 1;
  if (points < 200) return 2;
  if (points < 300) return 3;
  if (points < 400) return 4;
  if (points < 500) return 5;
  if (points < 600) return 6;
  if (points < 700) return 7;
  if (points < 800) return 8;
  if (points < 900) return 9;
  return 10;
}

function summarizeUser(user, viewer = null) {
  if (!user) return null;
  const canSeeEmail =
    !!user.publicEmail ||
    !user.email ||
    (viewer &&
      (String(viewer.id) === String(user.id) || viewer.isAdmin === true));
  const userLevel = user.level || calculateLevel(user.points || 0);
  return {
    id: user.id,
    username: user.username,
    avatar: user.avatar,
    tagline: user.tagline,
    bio: user.bio,
    level: userLevel,
    points: user.points || 0,
    isAdmin: !!user.isAdmin,
    publicEmail: !!user.publicEmail,
    email: canSeeEmail ? user.email : undefined,
    stats: user.stats || {},
  };
}

// 生成6位数字验证码
function generateVerificationCode() {
  const code = crypto.randomInt(0, 1000000);
  return code.toString().padStart(6, "0");
}

// 生成20位字母+数字邀请码
function generateAdminInviteCode() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let code = '';
  for (let i = 0; i < 20; i++) {
    code += chars.charAt(crypto.randomInt(0, chars.length));
  }
  return code;
}

/**********************
 * 3. 邮件发送配置
 **********************/
let mailTransporter = null;
const EMAIL_CONFIG = {
  host: process.env.EMAIL_HOST || "smtp.gmail.com",
  port: parseInt(process.env.EMAIL_PORT || "587"),
  secure: process.env.EMAIL_SECURE === "true", // true for 465, false for other ports
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
};

// 初始化邮件发送器
if (EMAIL_CONFIG.auth.user && EMAIL_CONFIG.auth.pass) {
  mailTransporter = nodemailer.createTransport(EMAIL_CONFIG);
  console.log("✅ 邮件服务已配置");
} else {
  console.warn("⚠️  邮件服务未配置，请在 .env 中设置 EMAIL_USER 和 EMAIL_PASS");
}

// 发送邮件函数（支持重试机制）
async function sendEmail(to, subject, html, text = null, retries = 3) {
  if (!mailTransporter) {
    throw new Error("邮件服务未配置");
  }

  const mailOptions = {
    from: `"hrkilove.org" <${EMAIL_CONFIG.auth.user}>`,
    to,
    subject,
    html,
  };

  // 如果提供了纯文本版本，也添加进去
  if (text) {
    mailOptions.text = text;
  }

  let lastError = null;
  for (let i = 0; i < retries; i++) {
    try {
      const info = await mailTransporter.sendMail(mailOptions);
      console.log(`✅ 邮件已发送到 ${to}:`, info.messageId);
      return info;
    } catch (error) {
      lastError = error;
      console.error(`❌ 发送邮件失败 (尝试 ${i + 1}/${retries}):`, error.message);
      if (i < retries - 1) {
        // 等待后重试（指数退避）
        await new Promise((resolve) => setTimeout(resolve, Math.pow(2, i) * 1000));
      }
    }
  }
  throw lastError || new Error("发送邮件失败");
}

// 邮件模板生成函数
const emailTemplates = {
  // 验证码邮件模板
  verificationCode: (code) => ({
    subject: "叶流圭同人论坛 注册验证码",
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: linear-gradient(135deg, #8FB8CA 0%, #5A7D8F 100%); color: white; padding: 30px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9f9f9; padding: 30px; border-radius: 0 0 8px 8px; }
          .code-box { background: #E8F1F5; padding: 25px; text-align: center; margin: 25px 0; border-radius: 8px; border: 2px dashed #8FB8CA; }
          .code { font-size: 36px; font-weight: bold; color: #5A7D8F; letter-spacing: 8px; font-family: 'Courier New', monospace; }
          .footer { text-align: center; margin-top: 30px; color: #888; font-size: 12px; }
          .warning { background: #FFF3CD; border-left: 4px solid #FFC107; padding: 15px; margin: 20px 0; border-radius: 4px; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1 style="margin: 0;">⚾ 叶流圭同人论坛</h1>
            <p style="margin: 10px 0 0 0; opacity: 0.9;">投捕同人社区</p>
          </div>
          <div class="content">
            <h2 style="color: #5A7D8F; margin-top: 0;">注册验证码</h2>
            <p>您好，</p>
            <p>感谢您注册 叶流圭同人论坛！您的注册验证码是：</p>
            <div class="code-box">
              <div class="code">${code}</div>
            </div>
            <div class="warning">
              <strong>⚠️ 安全提示：</strong>
              <ul style="margin: 10px 0; padding-left: 20px;">
                <li>验证码有效期为 <strong>5 分钟</strong></li>
                <li>请勿将验证码泄露给他人</li>
                <li>如非本人操作，请忽略此邮件</li>
              </ul>
            </div>
            <p>如果验证码已过期，请重新获取。</p>
          </div>
          <div class="footer">
            <p>此邮件由系统自动发送，请勿回复。</p>
            <p>© 叶流圭同人论坛 - 投捕同人社区</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `叶流圭同人论坛 注册验证码\n\n您的验证码是：${code}\n\n验证码有效期为 5 分钟，请勿泄露给他人。\n\n如非本人操作，请忽略此邮件。`,
  }),

  // 欢迎邮件模板
  welcome: (username) => ({
    subject: "欢迎加入 叶流圭同人论坛！",
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: linear-gradient(135deg, #8FB8CA 0%, #5A7D8F 100%); color: white; padding: 30px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9f9f9; padding: 30px; border-radius: 0 0 8px 8px; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1 style="margin: 0;">⚾ 叶流圭同人论坛</h1>
          </div>
          <div class="content">
            <h2 style="color: #5A7D8F;">欢迎，${username}！</h2>
            <p>恭喜您成功注册 忘却バッテリー | 投捕同人社区！</p>
            <p>现在您可以：</p>
            <ul>
              <li>发布作品（文区、图区、汉化区）</li>
              <li>浏览和评论其他用户的作品</li>
              <li>收藏喜欢的帖子</li>
              <li>参与社区讨论</li>
            </ul>
            <p>祝您在社区中创作愉快！</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `欢迎加入 叶流圭同人论坛！\n\n恭喜您成功注册，现在可以开始使用社区功能了。`,
  }),

  // 密码重置邮件模板（预留）
  passwordReset: (resetLink) => ({
    subject: "叶流圭同人论坛 密码重置",
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .button { display: inline-block; background: #8FB8CA; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; margin: 20px 0; }
        </style>
      </head>
      <body>
        <div class="container">
          <h2>密码重置</h2>
          <p>您请求重置密码，请点击以下链接：</p>
          <a href="${resetLink}" class="button">重置密码</a>
          <p>链接有效期为 1 小时。</p>
          <p>如非本人操作，请忽略此邮件。</p>
        </div>
      </body>
      </html>
    `,
    text: `密码重置\n\n请访问以下链接重置密码：${resetLink}\n\n链接有效期为 1 小时。`,
  }),

  // 管理员邀请码邮件模板
  adminInviteCode: (code) => ({
    subject: "叶流圭同人论坛 管理员邀请码",
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: linear-gradient(135deg, #8FB8CA 0%, #5A7D8F 100%); color: white; padding: 30px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9f9f9; padding: 30px; border-radius: 0 0 8px 8px; }
          .code-box { background: #E8F1F5; padding: 25px; text-align: center; margin: 25px 0; border-radius: 8px; border: 2px dashed #8FB8CA; }
          .code { font-size: 24px; font-weight: bold; color: #5A7D8F; letter-spacing: 2px; font-family: 'Courier New', monospace; word-break: break-all; }
          .footer { text-align: center; margin-top: 30px; color: #888; font-size: 12px; }
          .warning { background: #FFF3CD; border-left: 4px solid #FFC107; padding: 15px; margin: 20px 0; border-radius: 4px; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1 style="margin: 0;">⚾ 叶流圭同人论坛</h1>
            <p style="margin: 10px 0 0 0; opacity: 0.9;">投捕同人社区</p>
          </div>
          <div class="content">
            <h2 style="color: #5A7D8F; margin-top: 0;">管理员邀请码</h2>
            <p>您好，</p>
            <p>您已申请 叶流圭同人论坛 管理员注册邀请码，您的邀请码是：</p>
            <div class="code-box">
              <div class="code">${code}</div>
            </div>
            <div class="warning">
              <strong>⚠️ 安全提示：</strong>
              <ul style="margin: 10px 0; padding-left: 20px;">
                <li>邀请码有效期为 <strong>15 分钟</strong></li>
                <li>请勿将邀请码泄露给他人</li>
                <li>如非本人操作，请忽略此邮件</li>
              </ul>
            </div>
            <p>请在有效期内完成管理员注册。</p>
          </div>
          <div class="footer">
            <p>此邮件由系统自动发送，请勿回复。</p>
            <p>© 忘却バッテリー | 投捕同人社区</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `叶流圭同人论坛 管理员邀请码\n\n您的邀请码是：${code}\n\n邀请码有效期为 15 分钟，请勿泄露给他人。\n\n如非本人操作，请忽略此邮件。`,
  }),

  // 管理员操作通知邮件模板
  adminAction: (data) => {
    const { postTitle, actionType, adminId, reason } = data;
    const actionLabels = {
      'feature': { label: '加精', icon: '⭐', color: '#FFD700' },
      'pin': { label: '置顶', icon: '📌', color: '#4A90E2' },
      'delete': { label: '删除', icon: '🗑️', color: '#E74C3C' }
    };
    const actionInfo = actionLabels[actionType] || { label: '操作', icon: '⚙️', color: '#8FB8CA' };
    
    return {
      subject: `叶流圭同人论坛 管理员操作通知 - ${actionInfo.label}`,
      html: `
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="UTF-8">
          <style>
            body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
            .container { max-width: 600px; margin: 0 auto; padding: 20px; }
            .header { background: linear-gradient(135deg, #8FB8CA 0%, #5A7D8F 100%); color: white; padding: 30px; text-align: center; border-radius: 8px 8px 0 0; }
            .content { background: #f9f9f9; padding: 30px; border-radius: 0 0 8px 8px; }
            .action-box { background: ${actionInfo.color}15; border-left: 4px solid ${actionInfo.color}; padding: 20px; margin: 20px 0; border-radius: 4px; }
            .reason-box { background: #E8F1F5; padding: 20px; margin: 20px 0; border-radius: 8px; border: 1px solid #8FB8CA; }
            .footer { text-align: center; margin-top: 30px; color: #888; font-size: 12px; }
          </style>
        </head>
        <body>
          <div class="container">
            <div class="header">
              <h1 style="margin: 0;">⚾ 叶流圭同人论坛</h1>
              <p style="margin: 10px 0 0 0; opacity: 0.9;">投捕同人社区</p>
            </div>
            <div class="content">
              <h2 style="color: #5A7D8F; margin-top: 0;">${actionInfo.icon} 管理员操作通知</h2>
              <p>您好，</p>
              <p>您的帖子已被管理员执行了 <strong>${actionInfo.label}</strong> 操作。</p>
              <div class="action-box">
                <p style="margin: 0 0 10px 0;"><strong>帖子标题：</strong></p>
                <p style="margin: 0; font-size: 18px; color: #5A7D8F;">${postTitle || '未知标题'}</p>
              </div>
              <div class="reason-box">
                <p style="margin: 0 0 10px 0;"><strong>操作理由：</strong></p>
                <p style="margin: 0; white-space: pre-wrap;">${reason || '未提供理由'}</p>
              </div>
              <p><strong>执行管理员：</strong> ${adminId || '未知'}</p>
              <p>如有疑问，请联系管理员。</p>
            </div>
            <div class="footer">
              <p>此邮件由系统自动发送，请勿回复。</p>
              <p>© 忘却バッテリー | 投捕同人社区</p>
            </div>
          </div>
        </body>
        </html>
      `,
      text: `叶流圭同人论坛 管理员操作通知\n\n您的帖子"${postTitle || '未知标题'}"已被管理员执行了${actionInfo.label}操作。\n\n操作理由：${reason || '未提供理由'}\n执行管理员：${adminId || '未知'}\n\n如有疑问，请联系管理员。`,
    };
  },

  // 管理员申请成功通知邮件模板
  adminApproved: (username) => ({
    subject: "叶流圭同人论坛 管理员权限已开通",
    html: `
      <!DOCTYPE html>
      <html>
      <head>
        <meta charset="UTF-8">
        <style>
          body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; }
          .container { max-width: 600px; margin: 0 auto; padding: 20px; }
          .header { background: linear-gradient(135deg, #8FB8CA 0%, #5A7D8F 100%); color: white; padding: 30px; text-align: center; border-radius: 8px 8px 0 0; }
          .content { background: #f9f9f9; padding: 30px; border-radius: 0 0 8px 8px; }
          .success-box { background: #D4EDDA; border-left: 4px solid #28A745; padding: 20px; margin: 20px 0; border-radius: 4px; }
          .info-box { background: #E8F1F5; padding: 20px; margin: 20px 0; border-radius: 8px; border: 1px solid #8FB8CA; }
          .footer { text-align: center; margin-top: 30px; color: #888; font-size: 12px; }
        </style>
      </head>
      <body>
        <div class="container">
          <div class="header">
            <h1 style="margin: 0;">⚾ 叶流圭同人论坛</h1>
            <p style="margin: 10px 0 0 0; opacity: 0.9;">投捕同人社区</p>
          </div>
          <div class="content">
            <h2 style="color: #5A7D8F; margin-top: 0;">🎉 管理员权限已开通</h2>
            <p>您好，${username}，</p>
            <div class="success-box">
              <p style="margin: 0; font-size: 18px; color: #155724; font-weight: bold;">恭喜！您的管理员权限已成功开通！</p>
            </div>
            <p>现在您拥有以下管理员权限：</p>
            <div class="info-box">
              <ul style="margin: 10px 0; padding-left: 20px;">
                <li>帖子加精和置顶</li>
                <li>删除不当内容</li>
                <li>管理社区内容</li>
                <li>查看管理统计</li>
              </ul>
            </div>
            <p><strong>重要提示：</strong></p>
            <ul style="margin: 10px 0; padding-left: 20px;">
              <li>您的初始积分为 <strong>1000</strong>，等级已自动提升</li>
              <li>请合理使用管理员权限，维护社区秩序</li>
              <li>如有任何问题，请联系其他管理员</li>
            </ul>
            <p>感谢您为 叶流圭同人论坛 社区做出的贡献！</p>
          </div>
          <div class="footer">
            <p>此邮件由系统自动发送，请勿回复。</p>
            <p>© 叶流圭同人论坛 - 投捕同人社区</p>
          </div>
        </div>
      </body>
      </html>
    `,
    text: `叶流圭同人论坛 管理员权限已开通\n\n您好，${username}，\n\n恭喜！您的管理员权限已成功开通！\n\n现在您拥有以下管理员权限：\n- 帖子加精和置顶\n- 删除不当内容\n- 管理社区内容\n- 查看管理统计\n\n重要提示：\n- 您的初始积分为 1000，等级已自动提升\n- 请合理使用管理员权限，维护社区秩序\n- 如有任何问题，请联系其他管理员\n\n感谢您为 叶流圭同人论坛 社区做出的贡献！`,
  }),
};

// 便捷的邮件发送函数（使用模板）
async function sendTemplatedEmail(to, templateName, data) {
  const template = emailTemplates[templateName];
  if (!template) {
    throw new Error(`邮件模板 ${templateName} 不存在`);
  }

  const emailData = typeof template === "function" ? template(data) : template;
  return await sendEmail(
    to,
    emailData.subject,
    emailData.html,
    emailData.text
  );
}

// 验证码存储（内存存储，生产环境建议使用 Redis）
const verificationCodes = new Map(); // email -> { code, expiresAt }

// 管理员邀请码存储（内存存储，生产环境建议使用 Redis）
const adminInviteCodes = new Map(); // email -> { codeId, code, expiresAt, createdAt }
const adminVerificationCodes = new Map(); // email -> { codeId, code, expiresAt, createdAt } - 用于普通注册流程中的管理员验证码
const adminApplyVerificationCodes = new Map(); // email -> { codeId, code, expiresAt, createdAt } - 用于管理员申请流程中的验证码

// 存储验证码（5分钟有效期）
function storeVerificationCode(email, code) {
  verificationCodes.set(email.toLowerCase(), {
    code,
    expiresAt: Date.now() + 5 * 60 * 1000, // 5分钟
  });
}

// 富文本 / 评论内容的 XSS 过滤配置
const richTextXssFilter = new xss.FilterXSS({
  whiteList: {
    a: ["href", "title", "target", "rel", "class"],
    img: ["src", "alt", "title", "width", "height", "class", "style"],
    p: ["class", "style"],
    span: ["class", "style"],
    div: ["class", "style"],
    br: [],
    b: ["class", "style"],
    strong: ["class", "style"],
    i: ["class", "style"],
    em: ["class", "style"],
    u: ["class", "style"],
    ul: ["class", "style"],
    ol: ["class", "style"],
    li: ["class", "style"],
    h1: ["class", "style"],
    h2: ["class", "style"],
    h3: ["class", "style"],
    h4: ["class", "style"],
    h5: ["class", "style"],
    h6: ["class", "style"],
    table: ["class", "style"],
    thead: ["class", "style"],
    tbody: ["class", "style"],
    tr: ["class", "style"],
    th: ["class", "style"],
    td: ["class", "style"],
    code: ["class"],
    pre: ["class"],
  },
  css: {
    whiteList: {
      "text-indent": true,
      "line-height": true,
      "text-align": true,
      "font-weight": true,
      "font-style": true,
      "text-decoration": true,
    },
  },
});

function sanitizePostField(value) {
  if (value == null) return "";
  const str = String(value);
  // 标题通常不需要富文本，只做基础转义
  return xss(str, {
    whiteList: {},
    stripIgnoreTag: true,
  });
}

function sanitizeRichContent(html) {
  if (!html) return "";
  return richTextXssFilter.process(String(html));
}

// 验证验证码
function verifyCode(email, code) {
  const stored = verificationCodes.get(email.toLowerCase());
  if (!stored) {
    return { valid: false, message: "验证码不存在或已过期" };
  }
  if (Date.now() > stored.expiresAt) {
    verificationCodes.delete(email.toLowerCase());
    return { valid: false, message: "验证码已过期，请重新获取" };
  }
  if (stored.code !== code) {
    return { valid: false, message: "验证码错误" };
  }
  // 验证成功后删除验证码
  verificationCodes.delete(email.toLowerCase());
  return { valid: true };
}

// 清理过期验证码（每10分钟执行一次）
setInterval(() => {
  const now = Date.now();
  let cleaned = 0;
  for (const [email, data] of verificationCodes.entries()) {
    if (now > data.expiresAt) {
      verificationCodes.delete(email);
      cleaned++;
    }
  }
  if (cleaned > 0) {
    console.log(`🧹 清理了 ${cleaned} 个过期验证码`);
  }
  
  // 清理过期管理员邀请码
  let adminCleaned = 0;
  for (const [email, data] of adminInviteCodes.entries()) {
    if (now > data.expiresAt) {
      adminInviteCodes.delete(email);
      adminCleaned++;
    }
  }
  if (adminCleaned > 0) {
    console.log(`🧹 清理了 ${adminCleaned} 个过期管理员邀请码`);
  }
  
  // 清理过期管理员验证码（普通注册流程）
  let adminVerificationCleaned = 0;
  for (const [email, data] of adminVerificationCodes.entries()) {
    if (now > data.expiresAt) {
      adminVerificationCodes.delete(email);
      adminVerificationCleaned++;
    }
  }
  if (adminVerificationCleaned > 0) {
    console.log(`🧹 清理了 ${adminVerificationCleaned} 个过期管理员验证码`);
  }
  
  // 清理过期管理员申请验证码
  let adminApplyCleaned = 0;
  for (const [email, data] of adminApplyVerificationCodes.entries()) {
    if (now > data.expiresAt) {
      adminApplyVerificationCodes.delete(email);
      adminApplyCleaned++;
    }
  }
  if (adminApplyCleaned > 0) {
    console.log(`🧹 清理了 ${adminApplyCleaned} 个过期管理员申请验证码`);
  }
}, 10 * 60 * 1000);

// 邮件发送统计（可选，用于监控）
const emailStats = {
  sent: 0,
  failed: 0,
  lastSent: null,
};

// 增强的发送邮件函数，带统计
async function sendEmailWithStats(to, subject, html, text = null) {
  try {
    const result = await sendEmail(to, subject, html, text);
    emailStats.sent++;
    emailStats.lastSent = new Date().toISOString();
    return result;
  } catch (error) {
    emailStats.failed++;
    throw error;
  }
}

// 获取邮件发送统计（用于监控接口）
app.get("/api/admin/email-stats", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user || !user.isAdmin) {
      return res
        .status(403)
        .json({ success: false, message: "仅管理员可访问" });
    }
    res.json({
      success: true,
      stats: {
        ...emailStats,
        verificationCodesCount: verificationCodes.size,
        mailConfigured: !!mailTransporter,
      },
    });
  } catch (err) {
    console.error("获取邮件统计失败:", err);
    res.status(500).json({ success: false, message: "服务器错误" });
  }
});

// 测试邮件发送（仅开发环境，用于调试）
app.post("/api/admin/test-email", async (req, res) => {
  try {
    // 仅允许在开发环境或管理员使用
    const user = await getUserFromToken(req);
    const isDev = process.env.NODE_ENV !== "production";
    
    if (!isDev && (!user || !user.isAdmin)) {
      return res
        .status(403)
        .json({ success: false, message: "仅管理员可访问" });
    }

    const { to, template = "verificationCode", data } = req.body || {};
    
    if (!to) {
      return res
        .status(400)
        .json({ success: false, message: "请提供收件人邮箱" });
    }

    // 如果使用验证码模板，自动生成测试验证码
    let templateData = data;
    if (template === "verificationCode" && !data) {
      templateData = generateVerificationCode();
    } else if (template === "welcome" && !data) {
      templateData = "测试用户";
    }

    await sendTemplatedEmail(to, template, templateData);
    
    res.json({
      success: true,
      message: `测试邮件已发送到 ${to}`,
      template,
      data: templateData,
    });
  } catch (err) {
    console.error("测试邮件发送失败:", err);
    res.status(500).json({
      success: false,
      message: err.message || "发送测试邮件失败",
    });
  }
});

/**********************
 * 4. 简单"鉴权"工具
 **********************/
async function getUserFromToken(req) {
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.replace("Bearer ", "");
  if (!token.startsWith("uid:")) return null;
  const userId = token.slice(4);

  const users = await readJson("users.json", []);
  return users.find((u) => String(u.id) === String(userId)) || null;
}

/**********************
 * 5. 用户相关路由
 **********************/

async function handleSendVerificationCode(req, res) {
  try {
    const { email } = req.body || {};
    if (!email || !String(email).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱不能为空" });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱格式不正确" });
    }

    // 检查邮箱是否已注册
    const users = await readJson("users.json", []);
    const existingUser = users.find(
      (u) => u.email && u.email.toLowerCase() === email.toLowerCase()
    );
    if (existingUser) {
      return res
        .status(400)
        .json({ success: false, message: "该邮箱已被注册" });
    }

    // 生成验证码
    const code = generateVerificationCode();
    storeVerificationCode(email, code);

    // 使用模板发送邮件（带统计）
    const template = emailTemplates.verificationCode(code);
    await sendEmailWithStats(
      email,
      template.subject,
      template.html,
      template.text
    );

    res.json({
      success: true,
      message: "验证码已发送到邮箱",
    });
  } catch (err) {
    console.error("发送验证码失败:", err);
    res.status(500).json({
      success: false,
      message: err.message || "发送验证码失败，请稍后重试",
    });
  }
}

// 发送验证码（前端 sendVerificationCode 调用）
app.post("/api/users/send-code", handleSendVerificationCode);
app.post("/api/verify/send-code", handleSendVerificationCode);
app.post("/api/users/register/send-code", handleSendVerificationCode);

// 申请管理员邀请码
app.post("/api/admin/send-code", async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email || !String(email).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱不能为空" });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱格式不正确" });
    }

    // 检查邮箱是否已注册
    const users = await readJson("users.json", []);
    const existingUser = users.find(
      (u) => u.email && u.email.toLowerCase() === email.toLowerCase()
    );
    if (existingUser) {
      return res
        .status(400)
        .json({ success: false, message: "该邮箱已被注册" });
    }

    // 检查是否已有未过期的邀请码
    const existing = adminInviteCodes.get(email.toLowerCase());
    if (existing && Date.now() < existing.expiresAt) {
      // 检查是否在60秒内重复申请
      const timeSinceCreation = Date.now() - existing.createdAt;
      if (timeSinceCreation < 60 * 1000) {
        const remainingSeconds = Math.ceil((60 * 1000 - timeSinceCreation) / 1000);
        return res.status(429).json({
          success: false,
          message: `请等待 ${remainingSeconds} 秒后再次申请`,
          retryAfter: remainingSeconds,
        });
      }
    }

    // 生成20位邀请码
    const codeId = uid();
    const code = generateAdminInviteCode();
    const expiresAt = Date.now() + 15 * 60 * 1000; // 15分钟有效期

    adminInviteCodes.set(email.toLowerCase(), {
      codeId,
      code,
      expiresAt,
      createdAt: Date.now(),
    });

    // 发送邮件
    const template = emailTemplates.adminInviteCode(code);
    await sendEmailWithStats(
      email,
      template.subject,
      template.html,
      template.text
    );

    res.json({
      success: true,
      message: "邀请码已发送到邮箱",
      codeId, // 返回codeId用于后续验证
    });
  } catch (err) {
    console.error("发送管理员邀请码失败:", err);
    res.status(500).json({
      success: false,
      message: err.message || "发送邀请码失败，请稍后重试",
    });
  }
});

// 验证管理员邀请码
app.post("/api/admin/verify-code", async (req, res) => {
  try {
    const { email, codeId, code } = req.body || {};
    if (!email || !codeId || !code) {
      return res
        .status(400)
        .json({ success: false, message: "请提供完整信息" });
    }

    // 验证格式：20位字母+数字
    if (!/^[0-9a-zA-Z]{20}$/.test(code)) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码格式不正确" });
    }

    const stored = adminInviteCodes.get(email.toLowerCase());
    if (!stored) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码不存在或已过期" });
    }

    if (Date.now() > stored.expiresAt) {
      adminInviteCodes.delete(email.toLowerCase());
      return res
        .status(400)
        .json({ success: false, message: "邀请码已过期，请重新申请" });
    }

    if (stored.codeId !== codeId) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码ID不匹配" });
    }

    if (stored.code !== code) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码错误" });
    }

    // 验证成功，返回token用于后续注册
    res.json({
      success: true,
      adminEligible: true,
      token: stored.codeId, // 使用codeId作为临时token
      message: "邀请码验证成功",
    });
  } catch (err) {
    console.error("验证管理员邀请码失败:", err);
    res.status(500).json({
      success: false,
      message: "验证失败，请稍后重试",
    });
  }
});

// 管理员注册（前端 registerAdmin 调用）
app.post("/api/admin/register", async (req, res) => {
  try {
    const {
      email,
      code,
      username,
      password,
      confirmPassword,
      token, // 来自验证邀请码的token
    } = req.body || {};

    if (!email || !code || !username || !password || !token) {
      return res
        .status(400)
        .json({ success: false, message: "请填写完整信息" });
    }

    if (!/^[0-9a-zA-Z]{20}$/.test(code)) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码格式不正确" });
    }

    if (password.length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "密码至少6位" });
    }

    if (!confirmPassword || confirmPassword !== password) {
      return res.status(400).json({
        success: false,
        message: "两次输入的密码不一致",
      });
    }

    // 验证邀请码token
    const stored = adminInviteCodes.get(email.toLowerCase());
    if (!stored || stored.codeId !== token) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码验证失败，请重新验证" });
    }

    if (Date.now() > stored.expiresAt) {
      adminInviteCodes.delete(email.toLowerCase());
      return res
        .status(400)
        .json({ success: false, message: "邀请码已过期，请重新申请" });
    }

    if (stored.code !== code) {
      return res
        .status(400)
        .json({ success: false, message: "邀请码错误" });
    }

    // 检查邮箱是否已注册
    let users = await readJson("users.json", []);
    const existingUser = users.find(
      (u) => u.email && u.email.toLowerCase() === email.toLowerCase()
    );
    if (existingUser) {
      return res
        .status(400)
        .json({ success: false, message: "该邮箱已被注册" });
    }

    // 检查用户名是否已存在
    const existingUsername = users.find(
      (u) => u.username === String(username).trim()
    );
    if (existingUsername) {
      return res
        .status(400)
        .json({ success: false, message: "用户名已存在" });
    }

    // 创建管理员用户，初始积分为1000
    const user = {
      id: uid(),
      email: email.toLowerCase(),
      username: String(username).trim(),
      password: String(password), // 生产环境应使用 bcrypt 加密
      avatar:
        "https://api.dicebear.com/7.x/avataaars/svg?seed=" +
        encodeURIComponent(username),
      cover:
        "https://api.dicebear.com/7.x/shapes/svg?seed=" +
        encodeURIComponent(username),
      bio: "",
      tagline: "",
      joinedAt: Date.now(),
      points: 1000, // 管理员初始积分1000
      level: calculateLevel(1000), // 根据积分计算等级
      stats: { posts: 0, fans: 0, likes: 0 },
      isAdmin: true,
      role: 'admin', // 通过验证码验证的管理员角色
      publicEmail: false,
    };

    users.push(user);
    await writeJson("users.json", users);

    // 删除已使用的邀请码
    adminInviteCodes.delete(email.toLowerCase());

    // 发送欢迎邮件（异步，不阻塞响应）
    sendTemplatedEmail(user.email, "welcome", user.username).catch((err) => {
      console.error("发送欢迎邮件失败:", err);
      // 不抛出错误，注册成功不受影响
    });

    const authToken = "uid:" + user.id;
    return res.json({
      success: true,
      token: authToken,
      user: {
        ...user,
        password: undefined, // 不返回密码
      },
    });
  } catch (err) {
    console.error("管理员注册失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（管理员注册）" });
  }
});

// 管理员申请：校验口令（前端 submitAdminApply 调用）
app.post("/api/admin/verify-secret", async (req, res) => {
  try {
    const { secret } = req.body || {};
    if (!secret || !String(secret).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "口令不能为空" });
    }

    if (String(secret).trim() !== ADMIN_APPLY_SECRET) {
      return res
        .status(401)
        .json({ success: false, message: "口令错误" });
    }

    res.json({ success: true, message: "口令验证通过" });
  } catch (err) {
    console.error("验证管理员口令失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（验证管理员口令）" });
  }
});

// 发送管理员申请验证码（口令验证成功后调用）
app.post("/api/admin/apply/send-code", async (req, res) => {
  try {
    const { email, userId } = req.body || {};
    if (!email || !String(email).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱不能为空" });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱格式不正确" });
    }

    // 校验用户
    if (!userId) {
      return res
        .status(400)
        .json({ success: false, message: "用户ID不能为空" });
    }

    // 检查用户是否存在且为admin_pending状态
    const users = await readJson("users.json", []);
    const user = users.find((u) => String(u.id) === String(userId));
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "用户不存在" });
    }

    // 获取用户注册时保存的邮箱地址（优先使用 email，如果没有则使用 publicEmail）
    const userEmail = user.email || user.publicEmail;
    if (!userEmail) {
      return res
        .status(400)
        .json({ success: false, message: "用户未设置邮箱，无法发送验证码" });
    }

    // 验证请求参数中的邮箱是否与用户注册的邮箱匹配
    if (email && userEmail.toLowerCase() !== email.toLowerCase()) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱与用户注册邮箱不匹配" });
    }
    
    // 允许普通用户（role === 'user'）或已通过口令验证的用户（role === 'admin_pending'）申请管理员
    if (user.role && user.role !== 'user' && user.role !== 'admin_pending') {
      return res
        .status(400)
        .json({ success: false, message: "用户状态不正确" });
    }
    
    // 如果用户还不是 admin_pending 状态，更新为 admin_pending
    if (user.role !== 'admin_pending') {
      const userIndex = users.findIndex((u) => String(u.id) === String(userId));
      if (userIndex !== -1) {
        users[userIndex].role = 'admin_pending';
        await writeJson("users.json", users);
      }
    }

    // 使用用户注册时保存的邮箱地址作为 key 存储验证码
    const emailKey = userEmail.toLowerCase();
    
    // 检查是否已有未过期的验证码
    const existing = adminApplyVerificationCodes.get(emailKey);
    if (existing && Date.now() < existing.expiresAt) {
      // 检查是否在60秒内重复申请
      const timeSinceCreation = Date.now() - existing.createdAt;
      if (timeSinceCreation < 60 * 1000) {
        const remainingSeconds = Math.ceil((60 * 1000 - timeSinceCreation) / 1000);
        return res.status(429).json({
          success: false,
          message: `请等待 ${remainingSeconds} 秒后再次申请`,
          retryAfter: remainingSeconds,
        });
      }
    }

    // 生成20位验证码
    const codeId = uid();
    const code = generateAdminInviteCode(); // 复用20位字母数字生成函数
    const expiresAt = Date.now() + 15 * 60 * 1000; // 15分钟有效期

    adminApplyVerificationCodes.set(emailKey, {
      codeId,
      code,
      expiresAt,
      createdAt: Date.now(),
    });

    // 检查邮件服务是否已配置
    if (!mailTransporter) {
      return res.status(500).json({
        success: false,
        message: "邮件服务未配置，请联系管理员",
      });
    }

    // 发送邮件到用户注册时保存的邮箱地址（使用管理员邀请码邮件模板）
    try {
      const template = emailTemplates.adminInviteCode(code);
      await sendEmailWithStats(
        userEmail,
        template.subject,
        template.html,
        template.text
      );

      res.json({
        success: true,
        message: "验证码已发送到邮箱",
        codeId, // 返回codeId用于后续验证
      });
    } catch (emailErr) {
      console.error("发送邮件失败:", emailErr);
      // 返回更详细的错误信息
      let errorMessage = "发送验证码失败，请稍后重试";
      if (emailErr.message) {
        if (emailErr.message.includes("邮件服务未配置")) {
          errorMessage = "邮件服务未配置，请联系管理员";
        } else if (emailErr.code === "EAUTH") {
          errorMessage = "邮件认证失败，请检查邮件配置";
        } else if (emailErr.code === "ECONNECTION") {
          errorMessage = "无法连接到邮件服务器，请检查网络连接";
        } else {
          errorMessage = emailErr.message;
        }
      }
      return res.status(500).json({
        success: false,
        message: errorMessage,
      });
    }
  } catch (err) {
    console.error("发送管理员申请验证码失败:", err);
    res.status(500).json({
      success: false,
      message: err.message || "发送验证码失败，请稍后重试",
    });
  }
});

// 验证管理员申请验证码并更新用户角色
app.post("/api/admin/apply/verify-code", async (req, res) => {
  try {
    const { email, userId, code } = req.body || {};
    if (!email || !userId || !code) {
      return res
        .status(400)
        .json({ success: false, message: "请提供完整信息" });
    }

    // 验证格式：20位字母+数字
    if (!/^[0-9a-zA-Z]{20}$/.test(code)) {
      return res
        .status(400)
        .json({ success: false, message: "验证码格式不正确" });
    }

    // 验证用户
    let users = await readJson("users.json", []);
    const user = users.find((u) => String(u.id) === String(userId));
    if (!user) {
      return res
        .status(404)
        .json({ success: false, message: "用户不存在" });
    }

    // 获取用户注册时保存的邮箱地址
    const userEmail = user.email || user.publicEmail;
    if (!userEmail) {
      return res
        .status(400)
        .json({ success: false, message: "用户未设置邮箱" });
    }

    // 验证请求参数中的邮箱是否与用户注册的邮箱匹配
    if (email && userEmail.toLowerCase() !== email.toLowerCase()) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱与用户注册邮箱不匹配" });
    }

    if (user.role !== 'admin_pending') {
      return res
        .status(400)
        .json({ success: false, message: "用户状态不正确" });
    }

    // 使用用户注册时保存的邮箱地址查找验证码
    const emailKey = userEmail.toLowerCase();
    const stored = adminApplyVerificationCodes.get(emailKey);
    if (!stored) {
      return res
        .status(400)
        .json({ success: false, message: "验证码不存在或已过期" });
    }

    if (Date.now() > stored.expiresAt) {
      adminApplyVerificationCodes.delete(emailKey);
      return res
        .status(400)
        .json({ success: false, message: "验证码已过期，请重新申请" });
    }

    if (stored.code !== code) {
      return res
        .status(400)
        .json({ success: false, message: "验证码错误" });
    }

    // 验证成功，更新用户角色为admin，初始化积分为1000
    const userIndex = users.findIndex((u) => String(u.id) === String(userId));
    if (userIndex !== -1) {
      users[userIndex].role = 'admin';
      users[userIndex].isAdmin = true;
      users[userIndex].points = 1000; // 初始化积分为1000
      users[userIndex].level = calculateLevel(1000); // 根据积分计算等级
      await writeJson("users.json", users);
    }

    // 删除已使用的验证码（使用用户注册的邮箱地址）
    adminApplyVerificationCodes.delete(emailKey);

    // 发送管理员权限开通通知邮件（异步，不阻塞响应）
    // 使用用户注册时保存的邮箱地址
    if (mailTransporter && users[userIndex]) {
      const userEmail = users[userIndex].email || email;
      if (userEmail) {
        sendTemplatedEmail(
          userEmail,
          "adminApproved",
          users[userIndex].username || users[userIndex].name || "用户"
        ).catch((err) => {
          console.error("发送管理员权限开通通知邮件失败:", err);
          // 不抛出错误，权限开通成功不受影响
        });
      }
    }

    res.json({
      success: true,
      message: "管理员权限已开通",
      user: {
        ...users[userIndex],
        password: undefined, // 不返回密码
      },
    });
  } catch (err) {
    console.error("验证管理员申请验证码失败:", err);
    res.status(500).json({
      success: false,
      message: "验证失败，请稍后重试",
    });
  }
});

// 发送管理员验证码（普通注册流程中的管理员验证）
app.post("/api/auth/send-admin-code", async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!email || !String(email).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱不能为空" });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      return res
        .status(400)
        .json({ success: false, message: "邮箱格式不正确" });
    }

    // 检查邮箱是否已注册
    const users = await readJson("users.json", []);
    const existingUser = users.find(
      (u) => u.email && u.email.toLowerCase() === email.toLowerCase()
    );
    if (existingUser) {
      return res
        .status(400)
        .json({ success: false, message: "该邮箱已被注册" });
    }

    // 检查是否已有未过期的验证码
    const existing = adminVerificationCodes.get(email.toLowerCase());
    if (existing && Date.now() < existing.expiresAt) {
      // 检查是否在60秒内重复申请
      const timeSinceCreation = Date.now() - existing.createdAt;
      if (timeSinceCreation < 60 * 1000) {
        const remainingSeconds = Math.ceil((60 * 1000 - timeSinceCreation) / 1000);
        return res.status(429).json({
          success: false,
          message: `请等待 ${remainingSeconds} 秒后再次申请`,
          retryAfter: remainingSeconds,
        });
      }
    }

    // 生成20位验证码
    const codeId = uid();
    const code = generateAdminInviteCode(); // 复用20位字母数字生成函数
    const expiresAt = Date.now() + 15 * 60 * 1000; // 15分钟有效期

    adminVerificationCodes.set(email.toLowerCase(), {
      codeId,
      code,
      expiresAt,
      createdAt: Date.now(),
    });

    // 发送邮件
    const template = emailTemplates.adminInviteCode(code); // 复用管理员邀请码邮件模板
    await sendEmailWithStats(
      email,
      template.subject,
      template.html,
      template.text
    );

    res.json({
      success: true,
      message: "管理员验证码已发送到邮箱",
      codeId, // 返回codeId用于后续验证
    });
  } catch (err) {
    console.error("发送管理员验证码失败:", err);
    res.status(500).json({
      success: false,
      message: err.message || "发送验证码失败，请稍后重试",
    });
  }
});

// 验证管理员验证码（普通注册流程中的管理员验证）
app.post("/api/auth/verify-admin-code", async (req, res) => {
  try {
    const { email, codeId, code } = req.body || {};
    if (!email || !codeId || !code) {
      return res
        .status(400)
        .json({ success: false, message: "请提供完整信息" });
    }

    // 验证格式：20位字母+数字
    if (!/^[0-9a-zA-Z]{20}$/.test(code)) {
      return res
        .status(400)
        .json({ success: false, message: "验证码格式不正确" });
    }

    const stored = adminVerificationCodes.get(email.toLowerCase());
    if (!stored) {
      return res
        .status(400)
        .json({ success: false, message: "验证码不存在或已过期" });
    }

    if (Date.now() > stored.expiresAt) {
      adminVerificationCodes.delete(email.toLowerCase());
      return res
        .status(400)
        .json({ success: false, message: "验证码已过期，请重新申请" });
    }

    if (stored.codeId !== codeId) {
      return res
        .status(400)
        .json({ success: false, message: "验证码ID不匹配" });
    }

    if (stored.code !== code) {
      return res
        .status(400)
        .json({ success: false, message: "验证码错误" });
    }

    // 验证成功，返回token用于后续注册
    res.json({
      success: true,
      adminEligible: true,
      token: stored.codeId, // 使用codeId作为临时token
      message: "验证码验证成功",
    });
  } catch (err) {
    console.error("验证管理员验证码失败:", err);
    res.status(500).json({
      success: false,
      message: "验证失败，请稍后重试",
    });
  }
});

// 注册（前端 register 调用）
app.post("/api/users/register", async (req, res) => {
  try {
    const {
      email,
      code,
      username,
      password,
      confirmPassword,
      adminInviteCode,
      role,
      adminCodeId,
      adminCode,
    } = req.body || {};

    if (!email || !code || !username || !password) {
      return res
        .status(400)
        .json({ success: false, message: "请填写完整信息" });
    }

    // 角色验证
    if (role && role !== 'user' && role !== 'admin_pending') {
      return res
        .status(400)
        .json({ success: false, message: "无效的角色类型" });
    }

    if (!/^\d{6}$/.test(code)) {
      return res
        .status(400)
        .json({ success: false, message: "验证码为6位数字" });
    }

    if (password.length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "密码至少6位" });
    }

    if (!confirmPassword || confirmPassword !== password) {
      return res.status(400).json({
        success: false,
        message: "两次输入的密码不一致",
      });
    }

    // 验证验证码
    const verifyResult = verifyCode(email, code);
    if (!verifyResult.valid) {
      return res
        .status(400)
        .json({ success: false, message: verifyResult.message });
    }

    // 检查邮箱是否已注册
    let users = await readJson("users.json", []);
    const existingUser = users.find(
      (u) => u.email && u.email.toLowerCase() === email.toLowerCase()
    );
    if (existingUser) {
      return res
        .status(400)
        .json({ success: false, message: "该邮箱已被注册" });
    }

    // 检查用户名是否已存在
    const existingUsername = users.find(
      (u) => u.username === String(username).trim()
    );
    if (existingUsername) {
      return res
        .status(400)
        .json({ success: false, message: "用户名已存在" });
    }

    // 处理管理员注册验证码验证
    let isAdminVerified = false;
    if (role === 'admin_pending') {
      if (!adminCodeId || !adminCode) {
        return res
          .status(400)
          .json({ success: false, message: "管理员注册需要验证码" });
      }
      
      // 验证管理员验证码
      const stored = adminVerificationCodes.get(email.toLowerCase());
      if (!stored) {
        return res
          .status(400)
          .json({ success: false, message: "验证码不存在或已过期" });
      }
      
      if (Date.now() > stored.expiresAt) {
        adminVerificationCodes.delete(email.toLowerCase());
        return res
          .status(400)
          .json({ success: false, message: "验证码已过期，请重新申请" });
      }
      
      if (stored.codeId !== adminCodeId) {
        return res
          .status(400)
          .json({ success: false, message: "验证码ID不匹配" });
      }
      
      if (stored.code !== adminCode) {
        return res
          .status(400)
          .json({ success: false, message: "验证码错误" });
      }
      
      // 验证成功
      isAdminVerified = true;
      // 删除已使用的验证码
      adminVerificationCodes.delete(email.toLowerCase());
    }
    
    // 创建新用户
    const userRole = role || 'user';
    const initialPoints = isAdminVerified ? 1000 : 0; // 通过验证码验证的管理员初始积分为1000
    
    const user = {
      id: uid(),
      email: email.toLowerCase(),
      username: String(username).trim(),
      password: String(password), // 生产环境应使用 bcrypt 加密
      avatar:
        "https://api.dicebear.com/7.x/avataaars/svg?seed=" +
        encodeURIComponent(username),
      cover:
        "https://api.dicebear.com/7.x/shapes/svg?seed=" +
        encodeURIComponent(username),
      bio: "",
      tagline: "",
      joinedAt: Date.now(),
      points: initialPoints,
      level: calculateLevel(initialPoints), // 根据积分计算等级
      stats: { posts: 0, fans: 0, likes: 0 },
      isAdmin: isAdminVerified, // 只有真正通过验证码验证的管理员才设为true
      role: isAdminVerified ? 'admin' : userRole, // 通过验证的管理员角色为'admin'
      publicEmail: false,
    };

    users.push(user);
    await writeJson("users.json", users);

    // 发送欢迎邮件（异步，不阻塞响应）
    sendTemplatedEmail(user.email, "welcome", user.username).catch((err) => {
      console.error("发送欢迎邮件失败:", err);
      // 不抛出错误，注册成功不受影响
    });

    const token = "uid:" + user.id;
    return res.json({
      success: true,
      token,
      user: {
        ...user,
        password: undefined, // 不返回密码
      },
    });
  } catch (err) {
    console.error("注册失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（注册）" });
  }
});

// 账号找回（前端 recoverAccount 调用）
app.post("/api/users/recover", async (req, res) => {
  try {
    const { email, username } = req.body || {};
    if (!email || !username) {
      return res
        .status(400)
        .json({ success: false, message: "请提供邮箱和用户名" });
    }

    const users = await readJson("users.json", []);
    const normalizedEmail = String(email).toLowerCase();
    const target = users.find(
      (u) =>
        u.email &&
        u.email.toLowerCase() === normalizedEmail &&
        (u.username === username || u.name === username)
    );

    if (target && mailTransporter) {
      const resetLink = `${
        process.env.APP_BASE_URL || "https://hrkilove.onrender.com"
      }/reset?user=${encodeURIComponent(target.id)}`;
      sendTemplatedEmail(target.email, "passwordReset", resetLink).catch(
        (err) => {
          console.error("发送找回邮件失败:", err);
        }
      );
    }

    res.json({
      success: true,
      message: "如果信息匹配，将向邮箱发送找回说明",
    });
  } catch (err) {
    console.error("账号找回失败:", err);
    res.status(500).json({
      success: false,
      message: "服务器错误（找回账号）",
    });
  }
});

// 密码重置（找回邮件中的链接跳转后调用）
app.post("/api/users/reset-password", async (req, res) => {
  try {
    const { userId, newPassword } = req.body || {};
    if (!userId || !newPassword) {
      return res
        .status(400)
        .json({ success: false, message: "缺少必要参数" });
    }
    if (String(newPassword).length < 6) {
      return res
        .status(400)
        .json({ success: false, message: "新密码至少 6 位" });
    }

    const users = await readJson("users.json", []);
    const idx = users.findIndex((u) => String(u.id) === String(userId));
    if (idx === -1) {
      return res
        .status(404)
        .json({ success: false, message: "用户不存在" });
    }

    users[idx].password = String(newPassword);
    await writeJson("users.json", users);

    res.json({ success: true, message: "密码已重置，请使用新密码登录" });
  } catch (err) {
    console.error("重置密码失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（重置密码）" });
  }
});

// 登录 / 注册（前端 DB.login 调用，支持邮箱或用户名登录）
app.post("/api/users/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !String(username).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "用户名或邮箱不能为空" });
    }

    const input = String(username).trim();
    let users = await readJson("users.json", []);

    // 支持邮箱或用户名登录
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    let user = null;
    if (emailRegex.test(input)) {
      // 邮箱登录
      user = users.find(
        (u) => u.email && u.email.toLowerCase() === input.toLowerCase()
      );
    if (!user) {
        return res
          .status(404)
          .json({ success: false, message: "该邮箱未注册" });
      }
      // 验证密码
      if (user.password && user.password !== String(password || "")) {
        return res
          .status(401)
          .json({ success: false, message: "密码错误" });
      }
    } else {
      // 用户名登录
      user = users.find((u) => u.username === input);
      if (!user) {
        // 兼容旧版本：如果没有密码字段，自动创建用户
        if (!password) {
      user = {
        id: uid(),
            username: input,
        avatar:
          "https://api.dicebear.com/7.x/avataaars/svg?seed=" +
              encodeURIComponent(input),
        cover:
          "https://api.dicebear.com/7.x/shapes/svg?seed=" +
              encodeURIComponent(input),
        bio: "",
        tagline: "",
        joinedAt: Date.now(),
        points: 0,
        level: 1,
        stats: { posts: 0, fans: 0, likes: 0 },
            isAdmin: false,
        role: 'user', // 默认角色为普通用户
      };
      users.push(user);
      await writeJson("users.json", users);
        } else {
          return res
            .status(404)
            .json({ success: false, message: "用户名不存在" });
        }
      } else if (user.password && user.password !== String(password || "")) {
        return res
          .status(401)
          .json({ success: false, message: "密码错误" });
      }
    }

    // 确保用户有等级字段，如果没有则根据积分计算并更新
    if (!user.level) {
      user.level = calculateLevel(user.points || 0);
      let users = await readJson("users.json", []);
      const userIndex = users.findIndex((u) => String(u.id) === String(user.id));
      if (userIndex !== -1) {
        users[userIndex].level = user.level;
        await writeJson("users.json", users);
      }
    }

    const token = "uid:" + user.id;
    return res.json({
      success: true,
      token,
      user: {
        ...user,
        password: undefined, // 不返回密码
      },
    });
  } catch (err) {
    console.error("登录失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（登录）" });
  }
});

// 当前用户信息（前端 fetchCurrentUser 调用）
app.get("/api/users/me", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    res.json({ success: true, user });
  } catch (err) {
    console.error("获取当前用户失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（用户信息）" });
  }
});

// 更新用户资料（前端 updateUser 调用）
app.patch("/api/users/:id", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    const { id } = req.params;
    if (String(id) !== String(user.id)) {
      return res
        .status(403)
        .json({ success: false, message: "不能修改其他人的资料" });
    }

    const payload = req.body || {};
    
    // 验证用户名长度（与前端 PROFILE_LIMITS 保持一致）
    if (payload.username !== undefined) {
      const username = String(payload.username).trim();
      if (!username) {
        return res
          .status(400)
          .json({ success: false, message: "用户名不能为空" });
      }
      if (username.length < 2 || username.length > 20) {
        return res
          .status(400)
          .json({ success: false, message: "用户名需 2-20 个字符" });
      }
      // 检查用户名是否已被其他用户使用
      let users = await readJson("users.json", []);
      const existingUser = users.find(
        (u) => u.username === username && String(u.id) !== String(id)
      );
      if (existingUser) {
        return res
          .status(400)
          .json({ success: false, message: "用户名已被使用" });
      }
    }
    
    let users = await readJson("users.json", []);
    const idx = users.findIndex((u) => String(u.id) === String(id));
    if (idx === -1) {
      return res
        .status(404)
        .json({ success: false, message: "用户不存在" });
    }

    const allowed = [
      "username",
      "bio",
      "avatar",
      "cover",
      "tagline",
      "publicEmail",
    ];
    allowed.forEach((field) => {
      if (payload[field] !== undefined) {
        users[idx][field] =
          field === "publicEmail" ? !!payload[field] : payload[field];
      }
    });

    await writeJson("users.json", users);
    res.json({ 
      success: true, 
      user: {
        ...users[idx],
        password: undefined, // 不返回密码
      }
    });
  } catch (err) {
    console.error("更新用户失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（更新用户）" });
  }
});

// 获取用户公开资料
app.get("/api/users/:id/profile", async (req, res) => {
  try {
    const { id } = req.params;
    const viewer = await getUserFromToken(req);
    const users = await readJson("users.json", []);
    const target = users.find((u) => String(u.id) === String(id));
    if (!target) {
      return res
        .status(404)
        .json({ success: false, message: "用户不存在" });
    }
    res.json({
      success: true,
      user: summarizeUser(target, viewer),
    });
  } catch (err) {
    console.error("获取用户资料失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（用户资料）" });
  }
});

// 获取用户今日已获得积分（用于每日积分上限检查）
app.get("/api/users/me/today-points", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    
    // 从用户数据中获取今日积分记录
    // 这里简化实现：如果用户有 todayPointsGained 字段且日期匹配，则返回
    // 否则返回 0（实际生产环境应该使用更完善的积分记录系统）
    const today = new Date().toISOString().split('T')[0];
    const todayPointsGained = (user.todayPointsGained && user.todayPointsGainedDate === today) 
      ? (user.todayPointsGained || 0) 
      : 0;
    
    res.json({
      success: true,
      todayGainedPoints: todayPointsGained,
      limit: 20,
      isAdmin: !!user.isAdmin
    });
  } catch (err) {
    console.error("获取今日积分失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（今日积分）" });
  }
});

// 记录用户今日获得的积分（内部使用，由前端在增加积分时调用）
app.post("/api/users/me/record-points", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    
    const { amount } = req.body || {};
    if (typeof amount !== 'number' || amount <= 0) {
      return res
        .status(400)
        .json({ success: false, message: "积分数量无效" });
    }
    
    // 管理员不受限制
    if (user.isAdmin) {
      return res.json({ success: true, recorded: true, isAdmin: true });
    }
    
    const today = new Date().toISOString().split('T')[0];
    let users = await readJson("users.json", []);
    const idx = users.findIndex((u) => String(u.id) === String(user.id));
    if (idx === -1) {
      return res
        .status(404)
        .json({ success: false, message: "用户不存在" });
    }
    
    // 检查今日已获得积分
    const currentTodayPoints = (users[idx].todayPointsGained && users[idx].todayPointsGainedDate === today)
      ? (users[idx].todayPointsGained || 0)
      : 0;
    
    // 如果今日已达到上限，不记录
    if (currentTodayPoints >= 20) {
      return res.json({
        success: true,
        recorded: false,
        todayGainedPoints: currentTodayPoints,
        limit: 20,
        message: "今日积分已达上限"
      });
    }
    
    // 计算新的今日积分（不超过上限）
    const newTodayPoints = Math.min(currentTodayPoints + amount, 20);
    users[idx].todayPointsGained = newTodayPoints;
    users[idx].todayPointsGainedDate = today;
    
    // 更新用户总积分
    users[idx].points = (users[idx].points || 0) + (newTodayPoints - currentTodayPoints);
    users[idx].level = calculateLevel(users[idx].points || 0);
    
    await writeJson("users.json", users);
    
    res.json({
      success: true,
      recorded: true,
      todayGainedPoints: newTodayPoints,
      limit: 20,
      actualAdded: newTodayPoints - currentTodayPoints,
      totalPoints: users[idx].points
    });
  } catch (err) {
    console.error("记录积分失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（记录积分）" });
  }
});

function paginateList(list = [], page = 1, limit = 12) {
  const start = (page - 1) * limit;
  return {
    items: list.slice(start, start + limit),
    hasMore: start + limit < list.length,
  };
}

async function resolveFollowUsers(ids = [], viewer = null) {
  const users = await readJson("users.json", []);
  const byId = new Map(
    users.map((u) => [String(u.id), summarizeUser(u, viewer)])
  );
  const byName = new Map(
    users
      .filter((u) => u.username)
      .map((u) => [u.username.toLowerCase(), summarizeUser(u, viewer)])
  );
  return ids
    .map((id) => {
      const key = String(id);
      return (
        byId.get(key) ||
        byName.get(key.toLowerCase())
      );
    })
    .filter(Boolean);
}

app.get("/api/users/:id/following", async (req, res) => {
  try {
    const { id } = req.params;
    const page = Math.max(parseInt(req.query.page || "1", 10), 1);
    const limit = Math.min(Math.max(parseInt(req.query.limit || "12", 10), 1), 50);

    const follows = await readJson("follows.json", []);
    const followingIds = Array.from(
      new Set(
        follows
          .filter((key) => key.startsWith(`${id}->`))
          .map((key) => key.split("->")[1])
      )
    );
    const { items, hasMore } = paginateList(followingIds, page, limit);
    const viewer = await getUserFromToken(req);
    const list = await resolveFollowUsers(items, viewer);

    res.json({
      success: true,
      list,
      page,
      hasMore,
      total: followingIds.length,
    });
  } catch (err) {
    console.error("获取关注列表失败:", err);
    res.status(500).json({
      success: false,
      message: "服务器错误（关注列表）",
    });
  }
});

app.get("/api/users/:id/followers", async (req, res) => {
  try {
    const { id } = req.params;
    const page = Math.max(parseInt(req.query.page || "1", 10), 1);
    const limit = Math.min(Math.max(parseInt(req.query.limit || "12", 10), 1), 50);

    const follows = await readJson("follows.json", []);
    const followerIds = Array.from(
      new Set(
        follows
          .filter((key) => key.endsWith(`->${id}`))
          .map((key) => key.split("->")[0])
      )
    );
    const { items, hasMore } = paginateList(followerIds, page, limit);
    const viewer = await getUserFromToken(req);
    const list = await resolveFollowUsers(items, viewer);

    res.json({
      success: true,
      list,
      page,
      hasMore,
      total: followerIds.length,
    });
  } catch (err) {
    console.error("获取粉丝列表失败:", err);
    res.status(500).json({
      success: false,
      message: "服务器错误（粉丝列表）",
    });
  }
});

// 关注（前端 followUser 调用，先做成“写个记录”就好）
app.post("/api/users/:id/follow", async (req, res) => {
  try {
    const me = await getUserFromToken(req);
    if (!me) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    const targetIdentifier = req.params.id;
    const users = await readJson("users.json", []);
    const target =
      users.find((u) => String(u.id) === String(targetIdentifier)) ||
      users.find(
        (u) =>
          u.username &&
          u.username.toLowerCase() === targetIdentifier.toLowerCase()
      );
    if (!target) {
      return res
        .status(404)
        .json({ success: false, message: "目标用户不存在" });
    }
    if (String(target.id) === String(me.id)) {
      return res.json({ success: true, message: "不能关注自己" });
    }

    const follows = await readJson("follows.json", []);
    const key = `${me.id}->${target.id}`;
    if (!follows.includes(key)) {
      follows.push(key);
      await writeJson("follows.json", follows);
    }
    res.json({ success: true, targetId: target.id });
  } catch (err) {
    console.error("关注失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（关注）" });
  }
});

// 删除帖子（支持管理员删除）
app.delete("/api/posts/:id", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    const { id } = req.params;
    const { reason, adminId } = req.body || {};
    let posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }
    // 权限检查：普通用户可以删除自己的帖子，管理员可以删除所有帖子
    const isAuthor = String(post.authorId) === String(user.id);
    // 管理员检查：允许 isAdmin === true 或 role === 'admin'
    const isRealAdmin = user.isAdmin === true || user.role === 'admin';
    if (!isAuthor && !isRealAdmin) {
      return res
        .status(403)
        .json({ success: false, message: "无权删除此帖子" });
    }

    // 如果是管理员删除（且不是作者自己删除），尝试发送邮件通知
    let emailError = null;
    if (isRealAdmin && !isAuthor && mailTransporter) {
      const reasonProvided = reason && reason.trim(); // 检查 reason 是否有效
      const adminIdProvided = adminId && adminId.trim();
      
      if (reasonProvided && adminIdProvided) {
        try {
          // 获取帖子作者信息
          const users = await readJson("users.json", []);
          const author = users.find((u) => String(u.id) === String(post.authorId));
          
          if (author && author.email) {
            await sendTemplatedEmail(author.email, "adminAction", {
              postTitle: post.title,
              actionType: "delete",
              adminId: adminId,
              reason: reason
            });
          }
        } catch (emailErr) {
          console.error("发送管理员删除通知邮件失败:", emailErr);
          emailError = emailErr.message || "邮件发送失败";
        }
      } else {
        console.warn(`管理员 ${user.id} 删除帖子 ${id} 时缺少 reason 或 adminId，不发送邮件`);
        emailError = "缺少删除理由，未发送通知邮件"; // 可选：返回警告
      }
    }

    posts = posts.filter((p) => String(p.id) !== String(id));
    await writeJson("posts.json", posts);

    // 同时删掉本帖评论
    const comments = await readJson("comments.json", []);
    const newComments = comments.filter(
      (c) => String(c.postId) !== String(id)
    );
    await writeJson("comments.json", newComments);

    res.json({ 
      success: true,
      emailError: emailError || undefined
    });
  } catch (err) {
    console.error("删除帖子失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（删除帖子）" });
  }
});

/**********************
 * 6. 上传相关路由
 **********************/

app.post("/api/uploads", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    const payload = Array.isArray(req.body?.files)
      ? req.body.files
      : req.body?.data
      ? [req.body]
      : [];

    if (!payload.length) {
      return res
        .status(400)
        .json({ success: false, message: "缺少上传内容" });
    }

    const uploaded = [];
    for (const file of payload) {
      if (!file || !file.data) {
        continue;
      }
      const rawFilename = file.filename || `upload-${Date.now()}`;
      const filename = sanitizeFilename(rawFilename);
      const { buffer, contentType: detectedType } = decodeDataUrl(file.data);

      if (buffer.length > MAX_UPLOAD_SIZE_BYTES) {
        return res.status(413).json({
          success: false,
          message: `单个文件不能超过 ${MAX_UPLOAD_SIZE_MB}MB`,
        });
      }

      const contentType =
        file.contentType || detectedType || "application/octet-stream";
      const key = [
        "uploads",
        user.id,
        `${Date.now()}-${filename}`,
      ].join("/");

      await s3.send(
        new PutObjectCommand({
          Bucket: R2_BUCKET_NAME,
          Key: key,
          Body: buffer,
          ContentType: contentType,
          Metadata: {
            uploadedBy: String(user.id),
            kind: file.kind || "attachment",
          },
        })
      );

      const publicBase = R2_PUBLIC_BASE.replace(/\/$/, "");
      uploaded.push({
        filename,
        url: `${publicBase}/${key}`,
        key,
        size: buffer.length,
        contentType,
      });
    }

    res.json({ success: true, files: uploaded });
  } catch (err) {
    console.error("上传失败:", err);
    res.status(500).json({
      success: false,
      message: err.message || "上传失败，请稍后重试",
    });
  }
});

/**********************
 * 7. 帖子相关路由
 **********************/

// 发帖（前端 DB.createPost 调用）
app.post("/api/posts", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    const raw = req.body || {};
    const {
      title: rawTitle,
      content: rawContent,
      type = "text",
      tags = [],
      isDeepWater = false,
      zone,
      zoneTier = null,
      zoneBoard = null,
      transMode = null,
      transSubtype = null,
      originAuthor = null,
      originUrl = null,
      images = [],
      documents = [],
      seriesId = null,
      image_url = null,
      postSubtype = null,
      postStatus = null,
      hanhuaType = null, // 新增：汉化类型字段 'text' | 'comic'
    } = raw;

    const title = sanitizePostField(rawTitle);
    const content = sanitizeRichContent(rawContent);

    if (!title || !content) {
      return res
        .status(400)
        .json({ success: false, message: "标题和正文不能为空" });
    }

    const posts = await readJson("posts.json", []);
    const now = Date.now();
    const post = {
      id: uid(),
      title,
      content,
      type,
      authorId: user.id,
      authorName: user.username,
      authorAvatar: user.avatar,
      tags,
      isDeepWater: !!isDeepWater,
      zone: zone || (isDeepWater ? "deep" : "normal"),
      transMode,
      transSubtype,
      originAuthor,
      originUrl,
      images: Array.isArray(images) ? images : [],
      documents: Array.isArray(documents) ? documents : [],
      seriesId,
      zoneTier: zoneTier || (isDeepWater ? "deep" : "normal"),
      zoneBoard: zoneBoard || type,
      image_url,
      postStatus: postStatus || null,
      postSubtype: postSubtype || null,
      hanhuaType: hanhuaType || null, // 新增：汉化类型字段
      allowGuest: !isDeepWater && (req.body.allowGuest || false),
      createdAt: now,
      updatedAt: now,
      stats: { views: 0, comments: 0, likes: 0, collects: 0 },
      isPinned: false,
      is_highlighted: false,
    };

    posts.unshift(post);
    await writeJson("posts.json", posts);

    // 顺便给作者加一条作品数
    const users = await readJson("users.json", []);
    const idx = users.findIndex((u) => String(u.id) === String(user.id));
    if (idx !== -1) {
      users[idx].stats = users[idx].stats || {};
      users[idx].stats.posts = (users[idx].stats.posts || 0) + 1;
      await writeJson("users.json", users);
    }

    res.json({ success: true, post });
  } catch (err) {
    console.error("发帖失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（发帖）" });
  }
});

function sortPostCollection(list = [], sort = "published") {
  const comparatorMap = {
    published: (a, b) =>
      (b.createdAt || b.id) - (a.createdAt || a.id),
    updated: (a, b) =>
      (b.updatedAt || b.createdAt || 0) - (a.updatedAt || a.createdAt || 0),
    replies: (a, b) => {
      const repliesA =
        a.stats?.comments ??
        (Array.isArray(a.thread) ? a.thread.length : 0);
      const repliesB =
        b.stats?.comments ??
        (Array.isArray(b.thread) ? b.thread.length : 0);
      if (repliesB === repliesA) {
        return (b.createdAt || 0) - (a.createdAt || 0);
      }
      return repliesB - repliesA;
    },
  };

  if (sort === "random") {
    return list
      .map((item) => ({ item, weight: Math.random() }))
      .sort((a, b) => a.weight - b.weight)
      .map(({ item }) => item);
  }

  const comparator = comparatorMap[sort] || comparatorMap.published;
  return list.sort(comparator);
}

// 帖子列表（前端 DB.getPosts 调用）
app.get("/api/posts", async (req, res) => {
  try {
    const sort = String(req.query.sort || "published");
    const posts = await readJson("posts.json", []);
    const seriesList = await readJson("series.json", []);
    const seriesMap = new Map(
      (seriesList || []).map((s) => [String(s.id), s.name])
    );
    const withSeries = posts.map((p) => {
      const seriesName =
        p.seriesId != null
          ? seriesMap.get(String(p.seriesId)) || null
          : null;
      return { ...p, seriesName };
    });

    const pinned = withSeries.filter((p) => p.isPinned);
    const regular = withSeries.filter((p) => !p.isPinned);
    const orderedPinned = sortPostCollection(pinned, "published");
    const orderedRegular = sortPostCollection(regular, sort);
    res.json({ success: true, posts: [...orderedPinned, ...orderedRegular] });
  } catch (err) {
    console.error("获取帖子列表失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（帖子列表）" });
  }
});

// 帖子详情（前端 DB.getPost 调用）
// 获取楼层解锁设置
app.get("/api/posts/:id/floor-locks", async (req, res) => {
  try {
    const { id } = req.params;
    const floorLocks = await readJson("floor-locks.json", {});
    const locks = floorLocks[id] || {};
    
    // 转换为简单格式 { floorNumber: requiredPoints }
    const result = {};
    Object.keys(locks).forEach(floorNum => {
      if (locks[floorNum] && locks[floorNum].requiredPoints) {
        result[floorNum] = locks[floorNum].requiredPoints;
      }
    });
    
    res.json({
      success: true,
      floorUnlockSettings: result,
    });
  } catch (err) {
    console.error("获取楼层解锁设置失败:", err);
    res.status(500).json({
      success: false,
      message: "服务器错误（获取楼层解锁设置）",
    });
  }
});

app.get("/api/posts/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }

    // 加载合集名称
    if (post.seriesId != null) {
      const seriesList = await readJson("series.json", []);
      const series = (seriesList || []).find(
        (s) => String(s.id) === String(post.seriesId)
      );
      if (series) {
        post.seriesName = series.name;
      }
    }

    // 加载楼层解锁设置
    const floorLocks = await readJson("floor-locks.json", {});
    const locks = floorLocks[id] || {};
    const floorUnlockSettings = {};
    Object.keys(locks).forEach(floorNum => {
      if (locks[floorNum] && locks[floorNum].requiredPoints) {
        floorUnlockSettings[floorNum] = locks[floorNum].requiredPoints;
      }
    });
    post.floorUnlockSettings = floorUnlockSettings;

    // 浏览数 +1
    post.stats = post.stats || {};
    post.stats.views = (post.stats.views || 0) + 1;
    await writeJson("posts.json", posts);

    res.json({ success: true, post });
  } catch (err) {
    console.error("获取帖子详情失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（帖子详情）" });
  }
});

// 更新帖子
app.patch("/api/posts/:id", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    const { id } = req.params;
    const payload = req.body || {};

    const posts = await readJson("posts.json", []);
    const idx = posts.findIndex((p) => String(p.id) === String(id));
    if (idx === -1) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }

    // 作者或管理员可以编辑
    if (
      String(posts[idx].authorId) !== String(user.id) &&
      !user.isAdmin
    ) {
      return res
        .status(403)
        .json({ success: false, message: "无权修改此帖子" });
    }

    const allowed = [
      "title",
      "content",
      "tags",
      "isDeepWater",
      "zone",
      "zoneTier",
      "zoneBoard",
      "transMode",
      "transSubtype",
      "originAuthor",
      "originUrl",
      "images",
      "image_url",
      "documents",
      "seriesId",
      "postStatus",
      "postSubtype",
      "hanhuaType", // 新增：允许更新汉化类型字段
      "allowGuest",
    ];
    allowed.forEach((field) => {
      if (payload[field] !== undefined) {
        posts[idx][field] = payload[field];
      }
    });
    posts[idx].updatedAt = Date.now();

    await writeJson("posts.json", posts);
    res.json({ success: true, post: posts[idx] });
  } catch (err) {
    console.error("更新帖子失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（更新帖子）" });
  }
});

// 置顶 / 加精 等管理员操作
app.post("/api/posts/:id/moderate", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    // 权限检查：管理员（isAdmin === true 或 role === 'admin'）可以加精置顶
    const isRealAdmin = user && (user.isAdmin === true || user.role === 'admin');
    if (!user || !isRealAdmin) {
      return res
        .status(403)
        .json({ success: false, message: "仅管理员可操作" });
    }
    const { id } = req.params;
    const { action, value, reason, adminId } = req.body || {};
    const posts = await readJson("posts.json", []);
    const idx = posts.findIndex((p) => String(p.id) === String(id));
    if (idx === -1) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }

    const post = posts[idx];
    let emailError = null;

    // 执行操作
    if (action === "pin") {
      posts[idx].isPinned = !!value;
    } else if (action === "highlight") {
      posts[idx].is_highlighted = !!value;
    } else {
      return res
        .status(400)
        .json({ success: false, message: "未知操作" });
    }
    posts[idx].updatedAt = Date.now();
    await writeJson("posts.json", posts);

    // 发送邮件通知（如果提供了reason和adminId）
    if (reason && adminId && mailTransporter) {
      try {
        // 获取帖子作者信息
        const users = await readJson("users.json", []);
        const author = users.find((u) => String(u.id) === String(post.authorId));
        
        if (author && author.email) {
          const actionType = action === "pin" ? "pin" : (action === "highlight" ? "feature" : "unknown");
          await sendTemplatedEmail(author.email, "adminAction", {
            postTitle: post.title,
            actionType: actionType,
            adminId: adminId,
            reason: reason
          });
        }
      } catch (emailErr) {
        console.error("发送管理员操作通知邮件失败:", emailErr);
        emailError = emailErr.message || "邮件发送失败";
      }
    }

    res.json({ 
      success: true, 
      post: posts[idx],
      emailError: emailError || undefined
    });
  } catch (err) {
    console.error("管理员更新帖子失败:", err);
    res.status(500).json({
      success: false,
      message: "服务器错误（管理员操作）",
    });
  }
});

// 删除帖子（支持管理员删除）
app.delete("/api/posts/:id", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }
    const { id } = req.params;
    const { reason, adminId } = req.body || {};
    let posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }
    // 权限检查：普通用户可以删除自己的帖子，管理员可以删除所有帖子
    const isAuthor = String(post.authorId) === String(user.id);
    // 管理员检查：允许 isAdmin === true 或 role === 'admin'
    const isRealAdmin = user.isAdmin === true || user.role === 'admin';
    if (!isAuthor && !isRealAdmin) {
      return res
        .status(403)
        .json({ success: false, message: "无权删除此帖子" });
    }

    // 如果是管理员删除（且不是作者自己删除），需要发送邮件通知
    let emailError = null;
    if (isRealAdmin && !isAuthor && reason && adminId && mailTransporter) {
      try {
        // 获取帖子作者信息
        const users = await readJson("users.json", []);
        const author = users.find((u) => String(u.id) === String(post.authorId));
        
        if (author && author.email) {
          await sendTemplatedEmail(author.email, "adminAction", {
            postTitle: post.title,
            actionType: "delete",
            adminId: adminId,
            reason: reason
          });
        }
      } catch (emailErr) {
        console.error("发送管理员删除通知邮件失败:", emailErr);
        emailError = emailErr.message || "邮件发送失败";
      }
    }

    posts = posts.filter((p) => String(p.id) !== String(id));
    await writeJson("posts.json", posts);

    // 同时删掉本帖评论
    const comments = await readJson("comments.json", []);
    const newComments = comments.filter(
      (c) => String(c.postId) !== String(id)
    );
    await writeJson("comments.json", newComments);

    res.json({ 
      success: true,
      emailError: emailError || undefined
    });
  } catch (err) {
    console.error("删除帖子失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（删除帖子）" });
  }
});

/**********************
 * 8. 评论相关路由
 **********************/

// 获取评论（前端 DB.getComments 调用）
app.get("/api/posts/:id/comments", async (req, res) => {
  try {
    const { id } = req.params;
    const comments = await readJson("comments.json", []);
    const list = comments.filter(
      (c) => String(c.postId) === String(id)
    );
    list.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
    res.json({ success: true, comments: list });
  } catch (err) {
    console.error("获取评论失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（评论列表）" });
  }
});

// 新增评论（前端 DB.addComment 调用）
app.post("/api/posts/:id/comments", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    const { id } = req.params;
    const { parentId = null, content: rawContent } = req.body || {};
    const content = sanitizeRichContent(rawContent);
    if (!content || !String(content).trim()) {
      return res
        .status(400)
        .json({ success: false, message: "评论不能为空" });
    }

    const posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }

    const comments = await readJson("comments.json", []);
    const comment = {
      id: uid(),
      postId: post.id,
      parentId,
      authorId: user.id,
      authorName: user.username,
      avatar: user.avatar,
      content: String(content).trim(),
      createdAt: Date.now(),
      likes: 0,
    };
    comments.push(comment);
    await writeJson("comments.json", comments);

    // 更新评论数
    post.stats = post.stats || {};
    post.stats.comments = (post.stats.comments || 0) + 1;
    await writeJson("posts.json", posts);

    res.json({ success: true, comment });
  } catch (err) {
    console.error("新增评论失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（新增评论）" });
  }
});

/**********************
 * 8.2 全局合集（Series）
 **********************/

// 获取所有合集
app.get("/api/series", async (req, res) => {
  try {
    const series = await readJson("series.json", []);
    res.json({ success: true, series });
  } catch (err) {
    console.error("获取合集列表失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（合集列表）" });
  }
});

// 新建合集（需要登录）
app.post("/api/series", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    const { name, desc = "" } = req.body || {};
    const trimmedName = String(name || "").trim();
    if (!trimmedName) {
      return res
        .status(400)
        .json({ success: false, message: "合集名称不能为空" });
    }

    const series = await readJson("series.json", []);
    const exists = series.find(
      (s) =>
        String(s.name).toLowerCase() === trimmedName.toLowerCase()
    );
    if (exists) {
      return res.status(400).json({
        success: false,
        message: "已存在同名合集",
      });
    }

    const now = Date.now();
    const newSeries = {
      id: uid(),
      name: trimmedName,
      desc: String(desc || "").trim(),
      postIds: [],
      creatorId: user.id,
      createdAt: now,
      updatedAt: now,
    };

    series.push(newSeries);
    await writeJson("series.json", series);

    res.json({ success: true, series: newSeries });
  } catch (err) {
    console.error("创建合集失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（创建合集）" });
  }
});

// 搜索评论（前端 searchComments 调用）
app.get("/api/comments/search", async (req, res) => {
  try {
    const { q } = req.query || {};
    if (!q || !String(q).trim()) {
      return res.json({ success: true, comments: [] });
    }

    const keyword = String(q).trim().toLowerCase();
    const comments = await readJson("comments.json", []);
    const posts = await readJson("posts.json", []);

    // 搜索评论内容
    const matchedComments = comments
      .filter((c) => (c.content || "").toLowerCase().includes(keyword))
      .map((c) => {
        const post = posts.find((p) => String(p.id) === String(c.postId));
        return {
          ...c,
          postTitle: post ? post.title : "",
        };
      })
      .slice(0, 20); // 最多返回20条

    res.json({ success: true, comments: matchedComments });
  } catch (err) {
    console.error("搜索评论失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（搜索评论）" });
  }
});

/**********************
 * 8.1 楼层解锁相关路由
 **********************/

// 获取帖子的楼层解锁信息
app.get("/api/posts/:id/floor-locks", async (req, res) => {
  try {
    const { id } = req.params;
    const floorLocks = await readJson("floor-locks.json", {});
    const locks = floorLocks[id] || {};
    res.json({ success: true, locks });
  } catch (err) {
    console.error("获取楼层解锁信息失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（获取楼层解锁）" });
  }
});

// 设置楼层解锁（仅楼主可操作）
app.post("/api/posts/:id/floor-locks", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    const { id } = req.params;
    const { floorNumber, requiredPoints, floorUnlockSettings } = req.body || {};

    const posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }

    // 检查是否为楼主
    if (String(post.authorId) !== String(user.id) && 
        String(post.author) !== String(user.username || user.name)) {
      return res
        .status(403)
        .json({ success: false, message: "仅楼主可以设置楼层解锁" });
    }

    const floorLocks = await readJson("floor-locks.json", {});
    if (!floorLocks[id]) {
      floorLocks[id] = {};
    }

    // 支持批量设置（优先）
    if (floorUnlockSettings && typeof floorUnlockSettings === 'object') {
      // 批量更新
      Object.keys(floorUnlockSettings).forEach(floorNum => {
        const points = parseInt(floorUnlockSettings[floorNum], 10);
        if (points > 0) {
          floorLocks[id][floorNum] = { requiredPoints: points };
        } else {
          delete floorLocks[id][floorNum];
        }
      });
      
      // 同时更新帖子数据中的 floorUnlockSettings
      const postIndex = posts.findIndex((p) => String(p.id) === String(id));
      if (postIndex !== -1) {
        posts[postIndex].floorUnlockSettings = floorUnlockSettings;
        await writeJson("posts.json", posts);
      }
    } else if (typeof floorNumber === "number" && floorNumber >= 1) {
      // 单个设置（兼容旧API）
      if (typeof requiredPoints !== "number" || requiredPoints < 0) {
        return res
          .status(400)
          .json({ success: false, message: "积分要求无效" });
      }

      if (requiredPoints === 0) {
        // 取消解锁
        delete floorLocks[id][floorNumber];
      } else {
        // 设置解锁
        floorLocks[id][floorNumber] = { requiredPoints };
      }
    } else {
      return res
        .status(400)
        .json({ success: false, message: "请提供楼层解锁设置" });
    }

    await writeJson("floor-locks.json", floorLocks);
    res.json({
      success: true,
      locks: floorLocks[id],
      floorUnlockSettings: floorLocks[id],
      message: "楼层解锁设置已保存",
    });
  } catch (err) {
    console.error("设置楼层解锁失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（设置楼层解锁）" });
  }
});

/**********************
 * 9. 点赞 / 收藏
 **********************/

app.post("/api/posts/:id/like", async (req, res) => {
  try {
    const { id } = req.params;
    const posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }
    post.stats = post.stats || {};
    post.stats.likes = (post.stats.likes || 0) + 1;
    await writeJson("posts.json", posts);
    res.json({ success: true });
  } catch (err) {
    console.error("点赞失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（点赞）" });
  }
});

app.post("/api/posts/:id/collect", async (req, res) => {
  try {
    const { id } = req.params;
    const posts = await readJson("posts.json", []);
    const post = posts.find((p) => String(p.id) === String(id));
    if (!post) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }
    post.stats = post.stats || {};
    post.stats.collects = (post.stats.collects || 0) + 1;
    await writeJson("posts.json", posts);
    res.json({ success: true });
  } catch (err) {
    console.error("收藏失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（收藏）" });
  }
});

// 加精/取消加精（前端 toggleFeatured 调用）
app.post("/api/posts/:id/featured", async (req, res) => {
  try {
    const user = await getUserFromToken(req);
    if (!user) {
      return res
        .status(401)
        .json({ success: false, message: "未登录" });
    }

    // 检查是否为管理员
    if (!user.isAdmin) {
      return res
        .status(403)
        .json({ success: false, message: "仅管理员可操作" });
    }

    const { id } = req.params;
    const posts = await readJson("posts.json", []);
    const idx = posts.findIndex((p) => String(p.id) === String(id));
    if (idx === -1) {
      return res
        .status(404)
        .json({ success: false, message: "帖子不存在" });
    }

    // 切换加精状态
    posts[idx].isFeatured = !posts[idx].isFeatured;
    await writeJson("posts.json", posts);

    res.json({
      success: true,
      post: posts[idx],
      message: posts[idx].isFeatured ? "已加精" : "已取消加精",
    });
  } catch (err) {
    console.error("加精操作失败:", err);
    res
      .status(500)
      .json({ success: false, message: "服务器错误（加精）" });
  }
});

/**********************
 * 9. 健康检查（方便你浏览器测试）
 **********************/
app.get("/api/health", (req, res) => {
  res.json({ success: true, message: "OK" });
});

/**********************
 * 10. 启动服务
 **********************/
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(
    `✅ 叶流圭同人论坛 API running at http://localhost:${PORT}`
  );
});
