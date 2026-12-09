/**
 * Google Apps Script (GAS) Web App - Write-Only & Cyber-Hardened Backend
 * ระบบบันทึกการตรวจสอบ EMERGENCY LIGHTING - โรงพยาบาลโพนสวรรค์
 *
 * การตั้งค่า Script Properties (Project Settings -> Script Properties):
 * - API_SECRET_TOKEN : สตริงสุ่มความยาว >= 32 ตัวอักษร (ต้องตรงกับ Vercel Env Var)
 */

const SHEET_NAME = 'Inspection_Logs';
const HEADERS = [
  'Timestamp (Server)',
  'วันที่ตรวจสอบ',
  'ผู้ตรวจสอบ',
  'จุดติดตั้งไฟฉุกเฉิน',
  'สายไฟ',
  'สัญญาณไฟ',
  'ตำแหน่งที่ตั้ง',
  'สวิตซ์ไฟฟ้า',
  'ทดสอบ',
  'สรุปสถานะรวม',
  'ความคิดเห็นเพิ่มเติม'
];

const ALLOWED_STATUSES = ['ปกติ', 'ไม่ปกติ'];
const EVALUATION_FIELDS = ['wire', 'indicator_light', 'position', 'power_switch', 'test_result'];

/**
 * สร้างหัวตารางมาตรฐานสำหรับแท็บ Inspection_Logs (รันครั้งแรกหรือเรียกอัตโนมัติหากยังไม่มี)
 */
function setupSheet() {
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sheet = ss.getSheetByName(SHEET_NAME);

  if (!sheet) {
    const firstSheet = ss.getSheets()[0];
    if (firstSheet && firstSheet.getLastRow() === 0 && firstSheet.getName() !== SHEET_NAME) {
      firstSheet.setName(SHEET_NAME);
      sheet = firstSheet;
    } else {
      sheet = ss.insertSheet(SHEET_NAME);
    }
  }

  const headerRange = sheet.getRange(1, 1, 1, HEADERS.length);
  headerRange.setValues([HEADERS]);
  headerRange
    .setBackground('#1e3a8a')
    .setFontColor('#ffffff')
    .setFontWeight('bold')
    .setHorizontalAlignment('center')
    .setVerticalAlignment('middle');

  sheet.setRowHeight(1, 34);
  sheet.setFrozenRows(1);

  const colWidths = [175, 130, 180, 240, 100, 100, 115, 110, 100, 145, 280];
  for (let i = 0; i < colWidths.length; i++) {
    sheet.setColumnWidth(i + 1, colWidths[i]);
  }

  return sheet;
}

/**
 * ปิดการอ่านข้อมูลทุกกรณี (Write-Only Enforcement)
 * คืนค่า 403 / Method Not Allowed โดยไม่แตะต้องข้อมูลใน Google Sheets
 */
function doGet() {
  return createJsonResponse({
    ok: false,
    status: 403,
    error: 'Method Not Allowed',
    message: 'Write-only endpoint. GET requests are forbidden.'
  });
}

/**
 * รับคำขอ POST จาก Vercel Serverless Proxy เพื่อบันทึกลง Google Sheets
 */
function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return createJsonResponse({
        ok: false,
        status: 400,
        error: 'Bad Request',
        message: 'Missing request payload.'
      });
    }

    // จำกัดขนาด Payload ฝั่ง GAS (สูงสุด 16 KB)
    if (e.postData.contents.length > 16384) {
      return createJsonResponse({
        ok: false,
        status: 413,
        error: 'Payload Too Large',
        message: 'Request payload exceeds allowed size.'
      });
    }

    let payload;
    try {
      payload = JSON.parse(e.postData.contents);
    } catch (parseErr) {
      return createJsonResponse({
        ok: false,
        status: 400,
        error: 'Invalid JSON',
        message: 'Request body must be valid JSON.'
      });
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      return createJsonResponse({
        ok: false,
        status: 400,
        error: 'Bad Request',
        message: 'Invalid payload structure.'
      });
    }

    // 1. ตรวจสอบ Secret Token จาก Script Properties (Constant-time comparison)
    const expectedToken = PropertiesService.getScriptProperties().getProperty('API_SECRET_TOKEN');
    if (!expectedToken || expectedToken.length < 32) {
      return createJsonResponse({
        ok: false,
        status: 500,
        error: 'Server Misconfiguration',
        message: 'API_SECRET_TOKEN is not configured properly.'
      });
    }

    const providedToken = typeof payload.secret_token === 'string' ? payload.secret_token : '';
    if (!timingSafeEqual(providedToken, expectedToken)) {
      return createJsonResponse({
        ok: false,
        status: 401,
        error: 'Unauthorized',
        message: 'Invalid or missing API secret token.'
      });
    }

    // 2. ตรวจสอบความถูกต้องของข้อมูลแบบเข้มงวด (Strict Validation & Whitelisting)
    const validation = validateAndSanitizePayload(payload);
    if (!validation.valid) {
      return createJsonResponse({
        ok: false,
        status: 400,
        error: 'Validation Failed',
        message: validation.errors.join(' | ')
      });
    }

    const data = validation.data;

    // 3. คำนวณสรุปสถานะรวมฝั่ง Server
    const hasAbnormal = EVALUATION_FIELDS.some(function (field) {
      return data[field] === 'ไม่ปกติ';
    });
    const overallStatus = hasAbnormal ? 'พบความผิดปกติ' : 'ปกติทั้งหมด';

    // 4. สร้าง Server Timestamp ตามเวลาประเทศไทย (Asia/Bangkok)
    const serverTimestamp = Utilities.formatDate(
      new Date(),
      'Asia/Bangkok',
      'yyyy-MM-dd HH:mm:ss'
    );

    // 5. ใช้ Concurrency Lock ป้องกันข้อมูลทับซ้อนเมื่อส่งพร้อมกัน
    const lock = LockService.getScriptLock();
    const lockAcquired = lock.tryLock(15000);
    if (!lockAcquired) {
      return createJsonResponse({
        ok: false,
        status: 503,
        error: 'Service Unavailable',
        message: 'ระบบกำลังบันทึกข้อมูลอื่นอยู่ กรุณาลองใหม่อีกครั้ง'
      });
    }

    try {
      const ss = SpreadsheetApp.getActiveSpreadsheet();
      let sheet = ss.getSheetByName(SHEET_NAME);
      if (!sheet) {
        sheet = setupSheet();
      } else if (sheet.getLastRow() === 0) {
        setupSheet();
      }

      const rowValues = [
        serverTimestamp,
        data.inspection_date,
        data.inspector_name,
        data.location,
        data.wire,
        data.indicator_light,
        data.position,
        data.power_switch,
        data.test_result,
        overallStatus,
        data.remarks
      ];

      // กำหนดรูปแบบเป็น Plain Text (@) ก่อนเขียน เพื่อป้องกันการตีความเป็นสูตรหรือแปลงวันที่ผิดพลาด
      const nextRow = sheet.getLastRow() + 1;
      const targetRange = sheet.getRange(nextRow, 1, 1, rowValues.length);
      targetRange.setNumberFormat('@');
      targetRange.setValues([rowValues]);

      // จัดตำแหน่งคอลัมน์สถานะให้อ่านง่าย
      sheet.getRange(nextRow, 1, 1, 2).setHorizontalAlignment('center');
      sheet.getRange(nextRow, 5, 1, 6).setHorizontalAlignment('center');

      SpreadsheetApp.flush();
    } finally {
      lock.releaseLock();
    }

    return createJsonResponse({
      ok: true,
      status: 200,
      message: 'บันทึกผลการตรวจสอบลง Google Sheets สำเร็จ',
      overall_status: overallStatus,
      server_timestamp: serverTimestamp
    });
  } catch (err) {
    console.error('GAS doPost Error:', err && err.message ? err.message : err);
    return createJsonResponse({
      ok: false,
      status: 500,
      error: 'Internal Server Error',
      message: 'เกิดข้อผิดพลาดในการบันทึกข้อมูลฝั่งเซิร์ฟเวอร์'
    });
  }
}

/**
 * ตรวจสอบความถูกต้องและป้องกัน Formula Injection
 */
function validateAndSanitizePayload(payload) {
  const errors = [];

  // ตรวจสอบวันที่ตรวจสอบ (YYYY-MM-DD และต้องเป็นวันที่มีอยู่จริง)
  const rawDate = typeof payload.inspection_date === 'string' ? payload.inspection_date.trim() : '';
  if (!isValidIsoDate(rawDate)) {
    errors.push('รูปแบบวันที่ตรวจสอบไม่ถูกต้อง (ต้องเป็น YYYY-MM-DD)');
  }

  // ตรวจสอบผู้ตรวจสอบ (<= 100 ตัวอักษร)
  const inspectorResult = sanitizeTextField(payload.inspector_name, 1, 100, 'ชื่อผู้ตรวจสอบ');
  if (!inspectorResult.valid) errors.push(inspectorResult.error);

  // ตรวจสอบจุดติดตั้งไฟฉุกเฉิน (<= 150 ตัวอักษร)
  const locationResult = sanitizeTextField(payload.location, 1, 150, 'จุดติดตั้งไฟฉุกเฉิน');
  if (!locationResult.valid) errors.push(locationResult.error);

  // ตรวจสอบความคิดเห็นเพิ่มเติม (Optional, <= 500 ตัวอักษร)
  const remarksInput = payload.remarks === undefined || payload.remarks === null ? '' : payload.remarks;
  const remarksResult = sanitizeTextField(remarksInput, 0, 500, 'ความคิดเห็นเพิ่มเติม');
  if (!remarksResult.valid) errors.push(remarksResult.error);

  // ตรวจสอบรายการประเมินทั้ง 5 ข้อ (Whitelist เฉพาะ "ปกติ" หรือ "ไม่ปกติ")
  const evalValues = {};
  for (let i = 0; i < EVALUATION_FIELDS.length; i++) {
    const field = EVALUATION_FIELDS[i];
    const val = payload[field];
    if (typeof val !== 'string' || ALLOWED_STATUSES.indexOf(val) === -1) {
      errors.push('ค่าการประเมิน ' + field + ' ไม่ถูกต้อง');
    } else {
      evalValues[field] = val;
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors: errors };
  }

  return {
    valid: true,
    data: {
      inspection_date: rawDate,
      inspector_name: inspectorResult.value,
      location: locationResult.value,
      wire: evalValues.wire,
      indicator_light: evalValues.indicator_light,
      position: evalValues.position,
      power_switch: evalValues.power_switch,
      test_result: evalValues.test_result,
      remarks: remarksResult.value
    }
  };
}

/**
 * ตรวจสอบความยาวข้อความและป้องกัน Spreadsheet Formula Injection (=, +, -, @, \t, \r)
 */
function sanitizeTextField(rawValue, minLen, maxLen, label) {
  if (typeof rawValue !== 'string') {
    return { valid: false, error: label + ' ต้องเป็นข้อความ' };
  }

  // เช็กอักขระควบคุมนำหน้าก่อน trim เพื่อดัก \t และ \r
  const startsWithControl = /^[\t\r]/.test(rawValue);
  // ลบอักขระ Null Byte
  const cleaned = rawValue.replace(/\u0000/g, '');
  const trimmed = cleaned.trim();

  // นับความยาวจริง (ไม่รวม single quote ที่อาจถูกเติมมาจาก Proxy)
  const logicalLength = trimmed.startsWith("'") && trimmed.length > 1 && /^[=+\-@\t\r]/.test(trimmed.charAt(1))
    ? trimmed.length - 1
    : trimmed.length;

  if (logicalLength < minLen) {
    return { valid: false, error: 'กรุณาระบุ ' + label };
  }
  if (logicalLength > maxLen) {
    return { valid: false, error: label + ' ต้องไม่เกิน ' + maxLen + ' ตัวอักษร' };
  }

  if (trimmed.length === 0) {
    return { valid: true, value: '' };
  }

  // ป้องกัน Spreadsheet Formula Injection: หากขึ้นต้นด้วย =, +, -, @, \t, \r ให้เติม ' นำหน้า
  if (startsWithControl || /^[=+\-@\t\r]/.test(trimmed)) {
    const safeValue = trimmed.startsWith("'") ? trimmed : "'" + trimmed;
    return { valid: true, value: safeValue };
  }

  return { valid: true, value: trimmed };
}

/**
 * ตรวจสอบวันที่รูปแบบ YYYY-MM-DD ที่ถูกต้องตามปฏิทินจริง
 */
function isValidIsoDate(dateStr) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return false;
  const parts = dateStr.split('-');
  const year = Number(parts[0]);
  const month = Number(parts[1]);
  const day = Number(parts[2]);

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
 * เปรียบเทียบ Secret Token แบบ Constant-Time ป้องกัน Timing Attack
 */
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

/**
 * สร้าง JSON Response มาตรฐานของ GAS Web App
 */
function createJsonResponse(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
