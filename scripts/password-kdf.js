/* =========================================================
   SMARTBOOK - PASSWORD KDF
   Dẫn xuất khóa bảo vệ két bằng Argon2id.

   Đầu vào:
   - Mật khẩu két.
   - Salt ngẫu nhiên 16 byte.
   - Bộ tham số Argon2id.

   Đầu ra:
   - CryptoKey AES-256-GCM không thể export.

   Thư viện:
   - hash-wasm 4.12.0
   - globalThis.hashwasm.argon2id

   Lưu ý:
   - Không dùng SHA-256 thông thường để thay Argon2id.
   - Không gửi mật khẩu hoặc kết quả dẫn xuất lên máy chủ.
   ========================================================= */

import {
  importAesKey,
  clearKeyBytes
} from "./crypto-service.js";

/* Bộ tham số mặc định cho két mới. */
const DEFAULT_ARGON2_PARAMS = Object.freeze({
  algorithm: "Argon2id",
  version: 19,
  memorySize: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32
});

/* Trả về bản sao tham số mặc định. */
export function getDefaultArgon2Params() {
  return {
    ...DEFAULT_ARGON2_PARAMS
  };
}

/* Kiểm tra mật khẩu và chuẩn hóa Unicode. */
function normalizePassword(password) {
  if (
    typeof password !== "string" ||
    password.length < 12 ||
    password.length > 1024
  ) {
    throw new Error("Mật khẩu két phải dài từ 12 đến 1024 ký tự.");
  }

  const normalized = password.normalize("NFKC");

  if (!normalized.length) {
    throw new Error("Mật khẩu két không hợp lệ.");
  }

  return normalized;
}

/* Kiểm tra salt Argon2id. */
function validateSalt(salt) {
  if (!(salt instanceof Uint8Array) || salt.length !== 16) {
    throw new Error("Argon2id salt phải là Uint8Array dài 16 byte.");
  }
}

/* Kiểm tra tham số Argon2id.
   Giới hạn trên giúp tránh dữ liệu envelope độc hại
   yêu cầu trình duyệt cấp phát bộ nhớ quá lớn. */
function validateArgon2Params(params) {
  if (
    !params ||
    typeof params !== "object" ||
    Array.isArray(params)
  ) {
    throw new Error("Tham số Argon2id không hợp lệ.");
  }

  if (
    params.algorithm !== "Argon2id" ||
    params.version !== 19 ||
    !Number.isInteger(params.memorySize) ||
    params.memorySize < 19456 ||
    params.memorySize > 262144 ||
    !Number.isInteger(params.iterations) ||
    params.iterations < 2 ||
    params.iterations > 10 ||
    !Number.isInteger(params.parallelism) ||
    params.parallelism < 1 ||
    params.parallelism > 4 ||
    params.memorySize < 8 * params.parallelism ||
    params.hashLength !== 32
  ) {
    throw new Error("Bộ tham số Argon2id không được hỗ trợ.");
  }

  return {
    algorithm: "Argon2id",
    version: 19,
    memorySize: params.memorySize,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: 32
  };
}

/* Kiểm tra thư viện Argon2 đã được nạp. */
function getArgon2Function() {
  const argon2id = globalThis.hashwasm?.argon2id;

  if (typeof argon2id !== "function") {
    throw new Error(
      "Chưa tải được thư viện Argon2id. Kiểm tra scripts/argon2.umd.min.js."
    );
  }

  return argon2id;
}

/* Dẫn xuất AES-256-GCM key từ mật khẩu bằng Argon2id. */
export async function derivePasswordKey(
  password,
  salt,
  params = getDefaultArgon2Params()
) {
  const normalizedPassword = normalizePassword(password);

  validateSalt(salt);

  const safeParams = validateArgon2Params(params);
  const argon2id = getArgon2Function();

  let derivedBytes = null;

  try {
    derivedBytes = await argon2id({
      password: normalizedPassword,
      salt,
      memorySize: safeParams.memorySize,
      iterations: safeParams.iterations,
      parallelism: safeParams.parallelism,
      hashLength: safeParams.hashLength,
      outputType: "binary"
    });

    if (!(derivedBytes instanceof Uint8Array)) {
      throw new Error("Argon2id không trả về Uint8Array hợp lệ.");
    }

    if (derivedBytes.length !== 32) {
      throw new Error("Kết quả Argon2id phải có đúng 32 byte.");
    }

    return await importAesKey(derivedBytes);
  } finally {
    if (derivedBytes instanceof Uint8Array) {
      clearKeyBytes(derivedBytes);
    }
  }
}