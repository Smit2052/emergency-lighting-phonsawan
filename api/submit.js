/**
 * Vercel Serverless Function Proxy (Write-Only & Cyber-Hardened)
 * Endpoint: POST /api/submit
 *
 * Environment Variables (ตั้งค่าใน Vercel Project Settings เท่านั้น):
 * - GAS_WEBAPP_URL   : URL ของ Google Apps Script Web App (/exec)
 * - API_SECRET_TOKEN : Secret Token ความยาว >= 32 ตัวอักษร (ตรงกับ GAS Script Properties)
 */

const ALLOWED_STATUSES = new Set(['ปกติ', 'ไม่ปกติ']);
const EVALUATION_FIELDS = [
  { key: 'wire', label: 'สายไฟ' },
  { key: 'indicator_light', label: 'สัญญาณไฟ' },
  { key: 'position', label: 'ตำแหน่งที่ตั้ง' },
  { key: 'power_switch', label: 'สวิตซ์ไฟฟ้า' },
  { key: 'test_result', label: 'ทดสอบ' }
];

const MAX_PAYLOAD_BYTES = 10 * 1024; // 10 KB
const RATE_LIMIT_WINDOW_MS = 60 * 1000; // 1 นาที
const RATE_LIMIT_MAX_REQUESTS = 15; // สูงสุด 15 ครั้ง/นาที ต่อ IP (ต่อ Warm Instance)

// Sliding-window Rate Limit store ต่อ IP ในหน่วยความจำของ instance
const ipRequestLog = new Map();

function setBaseHeaders(res) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
}

function getClientIp(req) {
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) {
    return realIp.trim();
  }
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : 'unknown';
}

function checkRateLimit(ip) {
  const now = Date.now();
  const windowStart = now - RATE_LIMIT_WINDOW_MS;

  // ล้างข้อมูล IP เก่าออกเป็นระยะเพื่อป้องกัน Memory Growth
  if (ipRequestLog.size > 1000) {
    for (const [key, timestamps] of ipRequestLog.entries()) {
      const active = timestamps.filter((t) => t > windowStart);
      if (active.length === 0) {
        ipRequestLog.delete(key);
      } else {
        ipRequestLog.set(key, active);
      }
    }
  }

  const timestamps = (ipRequestLog.get(ip) || []).filter((t) => t > windowStart);
  if (timestamps.length >= RATE_LIMIT_MAX_REQUESTS) {
    const oldest = timestamps[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + RATE_LIMIT_WINDOW_MS - now) / 1000));
    ipRequestLog.set(ip, timestamps);
    return { allowed: false, retryAfterSec };
  }

  timestamps.push(now);
  ipRequestLog.set(ip, timestamps);
  return { allowed: true, retryAfterSec: 0 };
}

function getAllowedHosts(req) {
  const hosts = new Set();
  const hostHeader = req.headers.host;
  const fwdHostHeader = req.headers['x-forwarded-host'];

  if (typeof hostHeader === 'string' && hostHeader.trim()) {
    hosts.add(hostHeader.trim().toLowerCase());
  }
  if (typeof fwdHostHeader === 'string' && fwdHostHeader.trim()) {
    fwdHostHeader
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean)
      .forEach((h) => hosts.add(h));
  }
  return hosts;
}

function validateOriginAndHost(req) {
  const allowedHosts = getAllowedHosts(req);
  if (allowedHosts.size === 0) {
    return { ok: false, reason: 'Missing Host header' };
  }

  // บล็อกคำขอข้ามไซต์ที่เบราว์เซอร์ระบุชัดเจน
  const fetchSite = req.headers['sec-fetch-site'];
  if (typeof fetchSite === 'string' && fetchSite.toLowerCase() === 'cross-site') {
    return { ok: false, reason: 'Cross-site request blocked' };
  }

  // ตรวจสอบ Origin (เบราว์เซอร์ส่งมากับ POST เสมอ)
  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.trim()) {
    try {
      const originUrl = new URL(origin);
      if (!allowedHosts.has(originUrl.host.toLowerCase())) {
        return { ok: false, reason: 'Origin mismatch' };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: 'Malformed Origin header' };
    }
  }

  // หากไม่มี Origin ให้ตรวจสอบ Referer แทน
  const referer = req.headers.referer;
  if (typeof referer === 'string' && referer.trim()) {
    try {
      const refererUrl = new URL(referer);
      if (!allowedHosts.has(refererUrl.host.toLowerCase())) {
        return { ok: false, reason: 'Referer mismatch' };
      }
      return { ok: true };
    } catch {
      return { ok: false, reason: 'Malformed Referer header' };
    }
  }

  // ปฏิเสธ POST ที่ไม่มีทั้ง Origin และ Referer เพื่อลดการยิงอัตโนมัติจากภายนอก
  return { ok: false, reason: 'Missing Origin header' };
}

function isValidIsoDate(dateStr) {
  if (typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
    return false;
  }
  const [yearStr, monthStr, dayStr] = dateStr.split('-');
  const year = Number(yearStr);
  const month = Number(monthStr);
  const day = Number(dayStr);

  if (year < 2020 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }

  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

/**
 * ตรวจสอบความยาวและป้องกัน Spreadsheet Formula Injection (=, +, -, @, \t, \r)
 */
function sanitizeTextField(rawValue, minLen, maxLen, label) {
  if (typeof rawValue !== 'string') {
    return { valid: false, error: `${label}ต้องเป็นข้อความ` };
  }

  const startsWithControl = /^[\t\r]/.test(rawValue);
  const cleaned = rawValue.replace(/\u0000/g, '');
  const trimmed = cleaned.trim();

  if (trimmed.length < minLen) {
    return { valid: false, error: `กรุณาระบุ${label}` };
  }
  if (trimmed.length > maxLen) {
    return { valid: false, error: `${label}ต้องไม่เกิน ${maxLen} ตัวอักษร` };
  }

  if (trimmed.length === 0) {
    return { valid: true, value: '' };
  }

  if (startsWithControl || /^[=+\-@\t\r]/.test(trimmed)) {
    return { valid: true, value: `'${trimmed}` };
  }

  return { valid: true, value: trimmed };
}

module.exports = async function handler(req, res) {
  setBaseHeaders(res);

  // 1. รับเฉพาะ POST เท่านั้น (Write-Only Enforcement)
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({
      ok: false,
      error: 'Method Not Allowed',
      message: 'Endpoint นี้รองรับเฉพาะคำขอแบบ POST เท่านั้น'
    });
  }

  // 2. ตรวจสอบ Environment Variables
  const gasWebAppUrl = process.env.GAS_WEBAPP_URL;
  const apiSecretToken = process.env.API_SECRET_TOKEN;
  if (!gasWebAppUrl || !apiSecretToken || apiSecretToken.length < 32) {
    console.error('Server configuration error: Missing GAS_WEBAPP_URL or valid API_SECRET_TOKEN');
    return res.status(500).json({
      ok: false,
      error: 'Server Configuration Error',
      message: 'ระบบยังไม่พร้อมใช้งาน กรุณาติดต่อผู้ดูแลระบบ'
    });
  }

  // 3. ตรวจสอบ Rate Limiting ต่อ IP
  const clientIp = getClientIp(req);
  const rateCheck = checkRateLimit(clientIp);
  if (!rateCheck.allowed) {
    res.setHeader('Retry-After', String(rateCheck.retryAfterSec));
    return res.status(429).json({
      ok: false,
      error: 'Too Many Requests',
      message: `ส่งข้อมูลถี่เกินไป กรุณารอ ${rateCheck.retryAfterSec} วินาทีแล้วลองใหม่อีกครั้ง`
    });
  }

  // 4. ตรวจสอบ Origin / Host ป้องกัน Cross-Origin Abuse
  const originCheck = validateOriginAndHost(req);
  if (!originCheck.ok) {
    return res.status(403).json({
      ok: false,
      error: 'Forbidden',
      message: 'คำขอไม่ได้มาจากแหล่งที่ได้รับอนุญาต'
    });
  }

  // 5. ตรวจสอบ Content-Type: application/json
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    return res.status(415).json({
      ok: false,
      error: 'Unsupported Media Type',
      message: 'Content-Type ต้องเป็น application/json'
    });
  }

  // 6. ตรวจสอบขนาด Payload เบื้องต้นจาก Content-Length
  const contentLength = Number(req.headers['content-length'] || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_PAYLOAD_BYTES) {
    return res.status(413).json({
      ok: false,
      error: 'Payload Too Large',
      message: 'ขนาดข้อมูลเกินกว่าที่ระบบกำหนด'
    });
  }

  // 7. อ่านและตรวจสอบโครงสร้าง JSON Body
  let body;
  try {
    const rawBody = req.body;
    if (typeof rawBody === 'string') {
      if (Buffer.byteLength(rawBody, 'utf8') > MAX_PAYLOAD_BYTES) {
        return res.status(413).json({
          ok: false,
          error: 'Payload Too Large',
          message: 'ขนาดข้อมูลเกินกว่าที่ระบบกำหนด'
        });
      }
      body = JSON.parse(rawBody);
    } else if (rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)) {
      if (Buffer.byteLength(JSON.stringify(rawBody), 'utf8') > MAX_PAYLOAD_BYTES) {
        return res.status(413).json({
          ok: false,
          error: 'Payload Too Large',
          message: 'ขนาดข้อมูลเกินกว่าที่ระบบกำหนด'
        });
      }
      body = rawBody;
    } else {
      return res.status(400).json({
        ok: false,
        error: 'Bad Request',
        message: 'ข้อมูลคำขอไม่ถูกต้อง'
      });
    }
  } catch {
    return res.status(400).json({
      ok: false,
      error: 'Invalid JSON',
      message: 'รูปแบบ JSON ไม่ถูกต้อง'
    });
  }

  // 8. ตรวจสอบ Honeypot (Anti-Spam)
  if (
    (typeof body.website_url === 'string' && body.website_url.trim().length > 0) ||
    (typeof body.honeypot === 'string' && body.honeypot.trim().length > 0)
  ) {
    return res.status(400).json({
      ok: false,
      error: 'Invalid Submission',
      message: 'ไม่สามารถดำเนินการบันทึกข้อมูลได้'
    });
  }

  // 9. Strict Input Validation & Whitelisting + Formula Injection Protection
  const errors = [];

  const inspectionDate = typeof body.inspection_date === 'string' ? body.inspection_date.trim() : '';
  if (!isValidIsoDate(inspectionDate)) {
    errors.push('รูปแบบวันที่ตรวจสอบไม่ถูกต้อง (ต้องเป็น YYYY-MM-DD)');
  }

  const inspectorCheck = sanitizeTextField(body.inspector_name, 1, 100, 'ชื่อผู้ตรวจสอบ');
  if (!inspectorCheck.valid) errors.push(inspectorCheck.error);

  const locationCheck = sanitizeTextField(body.location, 1, 150, 'จุดติดตั้งไฟฉุกเฉิน');
  if (!locationCheck.valid) errors.push(locationCheck.error);

  const remarksInput = body.remarks === undefined || body.remarks === null ? '' : body.remarks;
  const remarksCheck = sanitizeTextField(remarksInput, 0, 500, 'ความคิดเห็นเพิ่มเติม');
  if (!remarksCheck.valid) errors.push(remarksCheck.error);

  const evaluations = {};
  for (const field of EVALUATION_FIELDS) {
    const val = body[field.key];
    if (typeof val !== 'string' || !ALLOWED_STATUSES.has(val)) {
      errors.push(`กรุณาเลือกผลการตรวจ "${field.label}" เป็น "ปกติ" หรือ "ไม่ปกติ"`);
    } else {
      evaluations[field.key] = val;
    }
  }

  if (errors.length > 0) {
    return res.status(400).json({
      ok: false,
      error: 'Validation Failed',
      message: errors[0],
      details: errors
    });
  }

  // 10. ส่งต่อข้อมูลแบบ Allowlisted ไปยัง Google Apps Script พร้อมแนบ Secret Token
  const forwardPayload = {
    secret_token: apiSecretToken,
    inspection_date: inspectionDate,
    inspector_name: inspectorCheck.value,
    location: locationCheck.value,
    wire: evaluations.wire,
    indicator_light: evaluations.indicator_light,
    position: evaluations.position,
    power_switch: evaluations.power_switch,
    test_result: evaluations.test_result,
    remarks: remarksCheck.value
  };

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 20000);

  try {
    const gasResponse = await fetch(gasWebAppUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8'
      },
      body: JSON.stringify(forwardPayload),
      redirect: 'follow',
      signal: controller.signal
    });

    const responseText = await gasResponse.text();
    let gasResult;
    try {
      gasResult = JSON.parse(responseText);
    } catch {
      console.error('GAS returned non-JSON response. HTTP status:', gasResponse.status);
      return res.status(502).json({
        ok: false,
        error: 'Bad Gateway',
        message: 'ไม่สามารถประมวลผลคำตอบจากระบบจัดเก็บข้อมูลได้ กรุณาลองใหม่อีกครั้ง'
      });
    }

    if (!gasResponse.ok || !gasResult || gasResult.ok !== true) {
      const upstreamStatus = gasResult && typeof gasResult.status === 'number' ? gasResult.status : gasResponse.status;
      console.error('GAS rejected request. Upstream status:', upstreamStatus, 'Error:', gasResult && gasResult.error);

      if (upstreamStatus === 400) {
        return res.status(400).json({
          ok: false,
          error: 'Validation Failed',
          message: (gasResult && gasResult.message) || 'ข้อมูลไม่ถูกต้องตามเงื่อนไข'
        });
      }

      if (upstreamStatus === 503) {
        return res.status(503).json({
          ok: false,
          error: 'Service Busy',
          message: 'ระบบจัดเก็บข้อมูลกำลังทำงานหนัก กรุณากดบันทึกใหม่อีกครั้ง'
        });
      }

      return res.status(502).json({
        ok: false,
        error: 'Upstream Error',
        message: 'ไม่สามารถบันทึกข้อมูลไปยัง Google Sheets ได้ในขณะนี้'
      });
    }

    return res.status(200).json({
      ok: true,
      message: 'บันทึกผลการตรวจสอบสำเร็จ',
      overall_status: gasResult.overall_status,
      server_timestamp: gasResult.server_timestamp
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      console.error('GAS request timed out');
      return res.status(504).json({
        ok: false,
        error: 'Gateway Timeout',
        message: 'การเชื่อมต่อกับระบบจัดเก็บข้อมูลใช้เวลานานเกินกำหนด กรุณาลองใหม่อีกครั้ง'
      });
    }
    console.error('Proxy fetch error:', err && err.message ? err.message : err);
    return res.status(502).json({
      ok: false,
      error: 'Bad Gateway',
      message: 'เกิดข้อผิดพลาดในการเชื่อมต่อระบบจัดเก็บข้อมูล กรุณาลองใหม่อีกครั้ง'
    });
  } finally {
    clearTimeout(timeoutId);
  }
};
