/* =========================================================
   SMARTBOOK - CRYPTO SERVICE
   Dịch vụ mã hóa nền tảng cho Smartbook.

   Chức năng:
   - Sinh dữ liệu ngẫu nhiên an toàn.
   - Sinh và nhập AES-256-GCM key.
   - Mã hóa / giải mã dữ liệu và văn bản.
   - Bọc / mở khóa dữ liệu bằng AES-GCM.
   - Dẫn xuất khóa bằng HKDF-SHA-256.

   Quy tắc:
   - AES-256-GCM sử dụng khóa 32 byte.
   - IV mới 12 byte cho mỗi lần mã hóa.
   - Authentication tag dài 128 bit.
   - CryptoKey mặc định không thể export.
   - Dữ liệu mã hóa được trả về dạng Base64 để lưu JSON.
   ========================================================= */

const AES_KEY_LENGTH = 32;
const AES_IV_LENGTH = 12;
const AES_TAG_LENGTH = 128;
const HKDF_SALT_MIN_LENGTH = 16;

/* Lấy Web Crypto API và kiểm tra môi trường. */
function getCrypto() {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new Error("Trình duyệt không hỗ trợ Web Crypto API hoặc không ở secure context.");
  }

  return globalThis.crypto;
}

/* Chuẩn hóa dữ liệu thành Uint8Array. */
function toUint8Array(value, name = "Dữ liệu") {
  if (value instanceof Uint8Array) {
    return value;
  }

  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }

  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(
      value.buffer,
      value.byteOffset,
      value.byteLength
    );
  }

  throw new TypeError(`${name} phải là Uint8Array hoặc ArrayBuffer.`);
}

/* Chuyển Uint8Array thành Base64. */
export function bytesToBase64(value) {
  const bytes = toUint8Array(value);
  let binary = "";

  const chunkSize = 0x8000;

  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }

  return btoa(binary);
}

/* Chuyển Base64 thành Uint8Array. */
export function base64ToBytes(base64) {
  if (
    typeof base64 !== "string" ||
    !base64.length ||
    base64.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64)
  ) {
    throw new Error("Chuỗi Base64 không hợp lệ.");
  }

  let binary;

  try {
    binary = atob(base64);
  } catch {
    throw new Error("Không thể giải mã Base64.");
  }

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

/* Sinh dữ liệu ngẫu nhiên bằng CSPRNG của trình duyệt. */
export function generateRandomBytes(length = 32) {
  if (
    !Number.isSafeInteger(length) ||
    length < 1 ||
    length > 1024 * 1024
  ) {
    throw new RangeError("Độ dài dữ liệu ngẫu nhiên không hợp lệ.");
  }

  const cryptoApi = getCrypto();
  const result = new Uint8Array(length);

  // getRandomValues giới hạn tối đa 65.536 byte mỗi lần gọi.
  for (let offset = 0; offset < length; offset += 65536) {
    const end = Math.min(offset + 65536, length);

    cryptoApi.getRandomValues(
      result.subarray(offset, end)
    );
  }

  return result;
}

/* Sinh Master Key dạng 256-bit. */
export function generateAesKeyBytes() {
  return generateRandomBytes(AES_KEY_LENGTH);
}

/* Nhập khóa AES-256 thành CryptoKey không thể export. */
export async function importAesKey(
  rawKey,
  usages = ["encrypt", "decrypt"]
) {
  const bytes = toUint8Array(rawKey, "AES key");

  if (bytes.length !== AES_KEY_LENGTH) {
    throw new Error("AES-256 key phải có đúng 32 byte.");
  }

  if (
    !Array.isArray(usages) ||
    usages.length === 0 ||
    usages.some(
      usage => !["encrypt", "decrypt", "wrapKey", "unwrapKey"].includes(usage)
    )
  ) {
    throw new Error("Quyền sử dụng AES key không hợp lệ.");
  }

  return getCrypto().subtle.importKey(
    "raw",
    bytes,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    [...new Set(usages)]
  );
}

/* Sinh đồng thời dữ liệu khóa và CryptoKey. */
export async function generateAesKey() {
  const keyBytes = generateAesKeyBytes();

  try {
    const cryptoKey = await importAesKey(keyBytes);

    return {
      keyBytes,
      cryptoKey
    };
  } catch (error) {
    clearKeyBytes(keyBytes);
    throw error;
  }
}

/* Chuẩn hóa Additional Authenticated Data. */
function normalizeAad(aad) {
  if (aad === null || aad === undefined) {
    return undefined;
  }

  if (typeof aad === "string") {
    return new TextEncoder().encode(aad);
  }

  return toUint8Array(aad, "AAD");
}

/* Mã hóa dữ liệu bằng AES-256-GCM.
   Kết quả Base64 có thể lưu trực tiếp dưới dạng JSON. */
export async function encryptBytes(
  plainBytes,
  cryptoKey,
  aad = null
) {
  const plaintext = toUint8Array(plainBytes, "Plaintext");

  if (
    !cryptoKey ||
    cryptoKey.type !== "secret" ||
    cryptoKey.algorithm?.name !== "AES-GCM" ||
    cryptoKey.algorithm?.length !== 256 ||
    !cryptoKey.usages.includes("encrypt")
  ) {
    throw new Error("AES-256-GCM encryption key không hợp lệ.");
  }

  const iv = generateRandomBytes(AES_IV_LENGTH);
  const additionalData = normalizeAad(aad);

  const encrypted = await getCrypto().subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      tagLength: AES_TAG_LENGTH,
      ...(additionalData ? { additionalData } : {})
    },
    cryptoKey,
    plaintext
  );

  return {
    algorithm: "AES-256-GCM",
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(encrypted)
  };
}

/* Giải mã và xác thực dữ liệu AES-256-GCM. */
export async function decryptBytes(
  encryptedData,
  cryptoKey,
  aad = null
) {
  if (
    !encryptedData ||
    encryptedData.algorithm !== "AES-256-GCM" ||
    typeof encryptedData.iv !== "string" ||
    typeof encryptedData.ciphertext !== "string"
  ) {
    throw new Error("Dữ liệu mã hóa không hợp lệ.");
  }

  if (
    !cryptoKey ||
    cryptoKey.type !== "secret" ||
    cryptoKey.algorithm?.name !== "AES-GCM" ||
    cryptoKey.algorithm?.length !== 256 ||
    !cryptoKey.usages.includes("decrypt")
  ) {
    throw new Error("AES-256-GCM decryption key không hợp lệ.");
  }

  const iv = base64ToBytes(encryptedData.iv);
  const ciphertext = base64ToBytes(encryptedData.ciphertext);

  if (iv.length !== AES_IV_LENGTH) {
    throw new Error("AES-GCM IV phải có đúng 12 byte.");
  }

  // GCM tag dài 128 bit = 16 byte.
  if (ciphertext.length < 16) {
    throw new Error("Ciphertext quá ngắn hoặc thiếu authentication tag.");
  }

  const additionalData = normalizeAad(aad);

  try {
    const decrypted = await getCrypto().subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        tagLength: AES_TAG_LENGTH,
        ...(additionalData ? { additionalData } : {})
      },
      cryptoKey,
      ciphertext
    );

    return new Uint8Array(decrypted);
  } catch {
    throw new Error(
      "Không thể giải mã: khóa sai, dữ liệu bị thay đổi hoặc AAD không khớp."
    );
  }
}

/* Mã hóa văn bản UTF-8. */
export async function encryptText(text, cryptoKey, aad = null) {
  if (typeof text !== "string") {
    throw new TypeError("Nội dung cần mã hóa phải là chuỗi.");
  }

  return encryptBytes(
    new TextEncoder().encode(text),
    cryptoKey,
    aad
  );
}

/* Giải mã văn bản UTF-8. */
export async function decryptText(
  encryptedData,
  cryptoKey,
  aad = null
) {
  const bytes = await decryptBytes(
    encryptedData,
    cryptoKey,
    aad
  );

  return new TextDecoder("utf-8", {
    fatal: true
  }).decode(bytes);
}

/* Mã hóa đối tượng JSON. */
export async function encryptJson(value, cryptoKey, aad = null) {
  const json = JSON.stringify(value);

  if (json === undefined) {
    throw new Error("Dữ liệu không thể chuyển thành JSON.");
  }

  return encryptText(json, cryptoKey, aad);
}

/* Giải mã đối tượng JSON. */
export async function decryptJson(
  encryptedData,
  cryptoKey,
  aad = null
) {
  const json = await decryptText(
    encryptedData,
    cryptoKey,
    aad
  );

  try {
    return JSON.parse(json);
  } catch {
    throw new Error("Dữ liệu sau giải mã không phải JSON hợp lệ.");
  }
}

/* Bọc một raw key bằng một AES CryptoKey. */
export async function wrapRawKey(
  rawKey,
  wrappingKey,
  aad = null
) {
  const bytes = toUint8Array(rawKey, "Raw key");

  return encryptBytes(bytes, wrappingKey, aad);
}

/* Mở một raw key đã được bọc. */
export async function unwrapRawKey(
  wrappedKey,
  wrappingKey,
  aad = null
) {
  return decryptBytes(wrappedKey, wrappingKey, aad);
}

/* Dẫn xuất AES-256-GCM key bằng HKDF-SHA-256. */
export async function deriveHkdfKey(
  inputKeyMaterial,
  salt,
  info,
  usages = ["encrypt", "decrypt"]
) {
  const inputBytes = toUint8Array(
    inputKeyMaterial,
    "HKDF input key material"
  );

  const saltBytes = toUint8Array(salt, "HKDF salt");

  if (saltBytes.length < HKDF_SALT_MIN_LENGTH) {
    throw new Error("HKDF salt phải có ít nhất 16 byte.");
  }

  let infoBytes;

  if (typeof info === "string") {
    infoBytes = new TextEncoder().encode(info);
  } else {
    infoBytes = toUint8Array(info, "HKDF info");
  }

  if (infoBytes.length === 0) {
    throw new Error("HKDF info không được để trống.");
  }

  const cryptoApi = getCrypto();

  const hkdfKey = await cryptoApi.subtle.importKey(
    "raw",
    inputBytes,
    "HKDF",
    false,
    ["deriveKey"]
  );

  return cryptoApi.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: saltBytes,
      info: infoBytes
    },
    hkdfKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    usages
  );
}

/* Sinh Data Encryption Key (DEK). */
export async function generateDataKey() {
  return generateAesKey();
}

/* Xóa dữ liệu khóa dạng byte khỏi vùng nhớ có thể ghi. */
export function clearKeyBytes(keyBytes) {
  if (
    keyBytes instanceof Uint8Array ||
    keyBytes instanceof Uint8ClampedArray
  ) {
    keyBytes.fill(0);
  }
}