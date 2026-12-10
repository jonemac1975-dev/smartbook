
/* =========================================================
   SMARTBOOK - ENCRYPTED STORAGE V2

   Mã hóa dữ liệu trước khi lưu lên máy chủ.

   Nguyên tắc:
   - Mỗi đối tượng có một DEK ngẫu nhiên riêng.
   - DEK mã hóa nội dung bằng AES-256-GCM.
   - Master Key chỉ dùng làm khóa gốc HKDF.
   - Khóa bọc DEK được dẫn xuất qua HKDF-SHA-256.
   - Mỗi đối tượng có salt HKDF riêng.
   - Mỗi lần mã hóa dùng IV mới.
   - AAD ràng buộc UID, Vault ID, Object ID và loại dữ liệu.
   - Không gửi khóa rõ lên Worker hoặc Firebase.
   ========================================================= */

import {
  generateDataKey,
  generateRandomBytes,
  importAesKey,
  encryptBytes,
  decryptBytes,
  wrapRawKey,
  unwrapRawKey,
  bytesToBase64,
  base64ToBytes,
  clearKeyBytes
} from "./crypto-service.js";

import {
  deriveMasterWrappingKey
} from "./key-manager.js";

/* Phiên bản định dạng dữ liệu mã hóa. */
const STORAGE_VERSION = 2;

/* Salt HKDF 128-bit cho mỗi đối tượng. */
const HKDF_SALT_LENGTH = 16;

/* Giới hạn độ dài định danh. */
const MAX_ID_LENGTH = 256;

/* Thông tin nhận dạng thuật toán. */
const STORAGE_ALGORITHM = "AES-256-GCM";
const WRAPPING_KDF = "HKDF-SHA-256";

/* =========================================================
   KIỂM TRA ĐẦU VÀO
   ========================================================= */

/* Kiểm tra thông tin định danh của đối tượng. */
function validateContext({ uid, vaultId, objectId, dataType }) {
  const fields = { uid, vaultId, objectId, dataType };

  for (const [name, value] of Object.entries(fields)) {
    if (
      typeof value !== "string" ||
      !value.trim() ||
      value.length > MAX_ID_LENGTH
    ) {
      throw new Error(`${name} không hợp lệ.`);
    }
  }
}

/* Kiểm tra Master Key có đúng loại HKDF không. */
function validateMasterKey(masterKey) {
  if (
    !masterKey ||
    masterKey.type !== "secret" ||
    masterKey.algorithm?.name !== "HKDF" ||
    masterKey.extractable !== false ||
    !masterKey.usages.includes("deriveKey")
  ) {
    throw new Error("Master Key HKDF không hợp lệ.");
  }
}

/* Tạo chuỗi info riêng cho từng DEK. */
function createDekKdfInfo(context) {
  validateContext(context);

  return JSON.stringify([
    "SMARTBOOK-ENCRYPTED-STORAGE",
    STORAGE_VERSION,
    context.uid,
    context.vaultId,
    context.objectId,
    context.dataType,
    "DEK-WRAPPING-KEY"
  ]);
}

/* Tạo AAD riêng cho việc bọc DEK. */
function createDekAad(context) {
  validateContext(context);

  return JSON.stringify([
    "SMARTBOOK-ENCRYPTED-STORAGE",
    STORAGE_VERSION,
    context.uid,
    context.vaultId,
    context.objectId,
    context.dataType,
    "WRAPPED-DEK"
  ]);
}

/* Tạo AAD riêng cho nội dung được mã hóa. */
function createPayloadAad(context) {
  validateContext(context);

  return JSON.stringify([
    "SMARTBOOK-ENCRYPTED-STORAGE",
    STORAGE_VERSION,
    context.uid,
    context.vaultId,
    context.objectId,
    context.dataType,
    "PAYLOAD"
  ]);
}

/* =========================================================
   KIỂM TRA BẢN GHI
   ========================================================= */

/* Kiểm tra cấu trúc bản ghi trước khi giải mã. */
function validateEncryptedRecord(record, context) {
  if (
    !record ||
    typeof record !== "object" ||
    record.version !== STORAGE_VERSION ||
    record.algorithm !== STORAGE_ALGORITHM ||
    record.kdf !== WRAPPING_KDF ||
    record.uid !== context.uid ||
    record.vaultId !== context.vaultId ||
    record.objectId !== context.objectId ||
    record.dataType !== context.dataType ||
    !record.wrappedDek ||
    !record.payload
  ) {
    throw new Error("Bản ghi mã hóa không hợp lệ hoặc không được hỗ trợ.");
  }

  const wrappedDek = record.wrappedDek;

  if (
    wrappedDek.algorithm !== STORAGE_ALGORITHM ||
    wrappedDek.kdf !== WRAPPING_KDF ||
    typeof wrappedDek.salt !== "string" ||
    typeof wrappedDek.iv !== "string" ||
    typeof wrappedDek.ciphertext !== "string" ||
    record.payload.algorithm !== STORAGE_ALGORITHM ||
    typeof record.payload.iv !== "string" ||
    typeof record.payload.ciphertext !== "string"
  ) {
    throw new Error("Cấu trúc khóa bọc hoặc payload không hợp lệ.");
  }

  const salt = base64ToBytes(wrappedDek.salt);

  if (salt.length !== HKDF_SALT_LENGTH) {
    clearKeyBytes(salt);
    throw new Error("Salt HKDF của DEK không hợp lệ.");
  }

  clearKeyBytes(salt);
}

/* =========================================================
   DẪN XUẤT KHÓA BỌC DEK
   ========================================================= */

/* Dẫn xuất khóa AES riêng từ Master Key cho từng đối tượng. */
async function createObjectWrappingKey(masterKey, context, salt) {
  validateMasterKey(masterKey);

  return deriveMasterWrappingKey({
    masterKey,
    salt,
    info: createDekKdfInfo(context)
  });
}

/* =========================================================
   MÃ HÓA ĐỐI TƯỢNG
   ========================================================= */

/* Sinh DEK, mã hóa nội dung và bọc DEK bằng khóa HKDF. */
async function encryptObjectBytes({
  uid,
  vaultId,
  objectId,
  dataType,
  masterKey,
  plaintext
}) {
  const context = { uid, vaultId, objectId, dataType };

  validateContext(context);
  validateMasterKey(masterKey);

  if (!(plaintext instanceof Uint8Array) &&
      !(plaintext instanceof ArrayBuffer)) {
    throw new TypeError("Dữ liệu cần mã hóa phải là byte.");
  }

  let dekBytes = null;
  let wrappingSalt = null;

  try {
    // Sinh DEK ngẫu nhiên độc lập cho đối tượng.
    const dek = await generateDataKey();
    dekBytes = dek.keyBytes;

    // Mã hóa nội dung bằng DEK.
    const payload = await encryptBytes(
      plaintext,
      dek.cryptoKey,
      createPayloadAad(context)
    );

    // Tạo salt HKDF riêng cho DEK.
    wrappingSalt = generateRandomBytes(HKDF_SALT_LENGTH);

    // Dẫn xuất khóa AES từ Master Key.
    const wrappingKey = await createObjectWrappingKey(
      masterKey,
      context,
      wrappingSalt
    );

    // Bọc DEK bằng khóa AES vừa dẫn xuất.
    const wrapped = await wrapRawKey(
      dekBytes,
      wrappingKey,
      createDekAad(context)
    );

    // Lưu salt cùng thông tin bọc DEK.
    const wrappedDek = {
      algorithm: STORAGE_ALGORITHM,
      kdf: WRAPPING_KDF,
      salt: bytesToBase64(wrappingSalt),
      iv: wrapped.iv,
      ciphertext: wrapped.ciphertext
    };

    // Chỉ trả ciphertext và metadata, không trả khóa rõ.
    return {
      version: STORAGE_VERSION,
      algorithm: STORAGE_ALGORITHM,
      kdf: WRAPPING_KDF,
      uid,
      vaultId,
      objectId,
      dataType,
      wrappedDek,
      payload,
      createdAt: new Date().toISOString()
    };
  } finally {
    // Xóa bản sao byte của DEK và salt.
    clearKeyBytes(dekBytes);
    clearKeyBytes(wrappingSalt);
  }
}

/* =========================================================
   GIẢI MÃ ĐỐI TƯỢNG
   ========================================================= */

/* Mở DEK bằng khóa HKDF và giải mã nội dung. */
async function decryptObjectBytes({
  uid,
  vaultId,
  objectId,
  dataType,
  masterKey,
  record
}) {
  const context = { uid, vaultId, objectId, dataType };

  validateContext(context);
  validateMasterKey(masterKey);
  validateEncryptedRecord(record, context);

  let dekBytes = null;
  let wrappingSalt = null;

  try {
    // Lấy lại salt đã lưu cùng bản ghi.
    wrappingSalt = base64ToBytes(record.wrappedDek.salt);

    // Dẫn xuất lại đúng khóa AES đã dùng khi mã hóa.
    const wrappingKey = await createObjectWrappingKey(
      masterKey,
      context,
      wrappingSalt
    );

    // Mở DEK bằng khóa dẫn xuất và AAD chính xác.
    dekBytes = await unwrapRawKey(
      record.wrappedDek,
      wrappingKey,
      createDekAad(context)
    );

    if (dekBytes.length !== 32) {
      throw new Error("DEK không có độ dài AES-256 hợp lệ.");
    }

    // Nhập DEK thành CryptoKey không thể export.
    const cryptoKey = await importAesKey(
      dekBytes,
      ["encrypt", "decrypt"]
    );

    // Giải mã và xác thực ciphertext.
    return await decryptBytes(
      record.payload,
      cryptoKey,
      createPayloadAad(context)
    );
  } finally {
    clearKeyBytes(dekBytes);
    clearKeyBytes(wrappingSalt);
  }
}

/* =========================================================
   JSON STORAGE
   ========================================================= */

/* Mã hóa đối tượng JSON để lưu trữ. */
export async function encryptJsonRecord({
  uid,
  vaultId,
  objectId,
  dataType = "json",
  masterKey,
  value
}) {
  const json = JSON.stringify(value);

  if (json === undefined) {
    throw new Error("Dữ liệu không thể chuyển thành JSON.");
  }

  return encryptObjectBytes({
    uid,
    vaultId,
    objectId,
    dataType,
    masterKey,
    plaintext: new TextEncoder().encode(json)
  });
}

/* Giải mã bản ghi JSON. */
export async function decryptJsonRecord({
  uid,
  vaultId,
  objectId,
  dataType = "json",
  masterKey,
  record
}) {
  const bytes = await decryptObjectBytes({
    uid,
    vaultId,
    objectId,
    dataType,
    masterKey,
    record
  });

  try {
    const json = new TextDecoder("utf-8", {
      fatal: true
    }).decode(bytes);

    return JSON.parse(json);
  } catch {
    throw new Error("Dữ liệu JSON sau giải mã không hợp lệ.");
  } finally {
    clearKeyBytes(bytes);
  }
}

/* =========================================================
   BINARY STORAGE
   ========================================================= */

/* Mã hóa dữ liệu nhị phân, ví dụ nội dung file. */
export async function encryptBinaryRecord({
  uid,
  vaultId,
  objectId,
  dataType = "file",
  masterKey,
  data
}) {
  if (!(data instanceof Uint8Array) &&
      !(data instanceof ArrayBuffer)) {
    throw new TypeError(
      "Dữ liệu file phải là Uint8Array hoặc ArrayBuffer."
    );
  }

  return encryptObjectBytes({
    uid,
    vaultId,
    objectId,
    dataType,
    masterKey,
    plaintext: data
  });
}

/* Giải mã dữ liệu nhị phân. */
export async function decryptBinaryRecord({
  uid,
  vaultId,
  objectId,
  dataType = "file",
  masterKey,
  record
}) {
  return decryptObjectBytes({
    uid,
    vaultId,
    objectId,
    dataType,
    masterKey,
    record
  });
}
