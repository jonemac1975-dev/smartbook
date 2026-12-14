
/* =========================================================
   SMARTBOOK - KEY MANAGER
   Quản lý vòng đời Master Key và hai phương thức khôi phục.

   Bảo vệ Master Key bằng:
   1. Mật khẩu két: Argon2id -> AES-256-GCM.
   2. Recovery Key: HKDF-SHA-256 -> AES-256-GCM.

   Master Key:
   - Sinh ngẫu nhiên 256-bit.
   - Sau khi mở khóa, được nhập thành HKDF CryptoKey.
   - Không thể export hoặc đọc lại khóa gốc.
   - Dùng làm khóa gốc dẫn xuất khóa bọc DEK.

   Nguyên tắc:
   - Không gửi Master Key hoặc Recovery Key lên máy chủ.
   - Không lưu khóa rõ vào localStorage.
   - Mỗi envelope có salt và IV riêng.
   - AAD ràng buộc UID, Vault ID và loại envelope.
   ========================================================= */

import { generateRandomBytes, generateAesKeyBytes, deriveHkdfKey, encryptBytes, decryptBytes, bytesToBase64, base64ToBytes, clearKeyBytes} from "./crypto-service.js";
import { derivePasswordKey, getDefaultArgon2Params} from "./password-kdf.js";

/* Phiên bản định dạng két bảo mật. */
const VAULT_VERSION = 1;

/* Độ dài salt cho HKDF và Argon2id. */
const SALT_LENGTH = 16;

/* Độ dài Recovery Key: 256-bit. */
const RECOVERY_KEY_LENGTH = 32;

/* Thuật toán dẫn xuất khóa gốc. */
const MASTER_KEY_ALGORITHM = "HKDF";

/* Kiểm tra UID và Vault ID. */
function validateContext(uid, vaultId) {
  if (
    typeof uid !== "string" ||
    !uid.trim() ||
    typeof vaultId !== "string" ||
    !vaultId.trim()
  ) {
    throw new Error("UID hoặc Vault ID không hợp lệ.");
  }
}

/* Kiểm tra và chuẩn hóa mật khẩu két. */
function validatePassword(password) {
  if (
    typeof password !== "string" ||
    password.length > 1024
  ) {
    throw new Error("Mật khẩu két không hợp lệ.");
  }

  const normalized = password.normalize("NFKC");

  if (normalized.length < 12 || normalized.length > 1024) {
    throw new Error("Mật khẩu két phải dài từ 12 đến 1024 ký tự.");
  }

  return normalized;
}

/* Tạo Vault ID ngẫu nhiên. */
function createVaultId() {
  return bytesToBase64(generateRandomBytes(16))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

/* Tạo AAD cố định cho từng loại envelope. */
function createEnvelopeAad(uid, vaultId, type) {
  validateContext(uid, vaultId);

  if (!["password", "recovery"].includes(type)) {
    throw new Error("Loại envelope không hợp lệ.");
  }

  return JSON.stringify([
    "SMARTBOOK-VAULT",
    VAULT_VERSION,
    uid,
    vaultId,
    "MASTER-KEY",
    type
  ]);
}

/* Kiểm tra CryptoKey AES-GCM dùng bảo vệ envelope. */
function validateWrappingKey(key) {
  if (
    !key ||
    key.type !== "secret" ||
    key.algorithm?.name !== "AES-GCM" ||
    key.algorithm?.length !== 256
  ) {
    throw new Error("Wrapping key AES-256-GCM không hợp lệ.");
  }
}

/* Kiểm tra cấu trúc envelope trước khi giải mã. */
function validateEnvelope(envelope, type, expectedKdf) {
  if (
    !envelope ||
    typeof envelope !== "object" ||
    envelope.version !== VAULT_VERSION ||
    envelope.type !== type ||
    envelope.kdf !== expectedKdf ||
    typeof envelope.salt !== "string" ||
    !envelope.wrappedMasterKey ||
    envelope.wrappedMasterKey.algorithm !== "AES-256-GCM" ||
    typeof envelope.wrappedMasterKey.iv !== "string" ||
    typeof envelope.wrappedMasterKey.ciphertext !== "string"
  ) {
    throw new Error("Envelope không hợp lệ hoặc không được hỗ trợ.");
  }

  const salt = base64ToBytes(envelope.salt);

  if (salt.length !== SALT_LENGTH) {
    clearKeyBytes(salt);
    throw new Error("Salt của envelope không hợp lệ.");
  }

  return salt;
}

/* =========================================================
   MASTER KEY - HKDF CRYPTO KEY

   Nhập Master Key 256-bit thành HKDF CryptoKey:
   - Không thể export.
   - Chỉ được sử dụng để deriveKey.
   - Không dùng trực tiếp để mã hóa dữ liệu.
   ========================================================= */

async function importMasterKey(masterKeyBytes) {
  if (
    !(masterKeyBytes instanceof Uint8Array) ||
    masterKeyBytes.length !== 32
  ) {
    throw new Error("Master Key phải có đúng 32 byte.");
  }

  return await crypto.subtle.importKey(
    "raw",
    masterKeyBytes,
    {
      name: MASTER_KEY_ALGORITHM
    },
    false,
    ["deriveKey"]
  );
}

/* Kiểm tra Master Key HKDF. */
function validateMasterKey(masterKey) {
  if (
    !masterKey ||
    masterKey.type !== "secret" ||
    masterKey.algorithm?.name !== MASTER_KEY_ALGORITHM ||
    masterKey.extractable !== false ||
    !masterKey.usages.includes("deriveKey")
  ) {
    throw new Error("Master Key HKDF không hợp lệ.");
  }
}

/* =========================================================
   DẪN XUẤT KHÓA BỌC DEK

   Mỗi đối tượng sử dụng:
   - Salt ngẫu nhiên riêng.
   - Info riêng theo UID, Vault ID, Object ID.
   - Khóa AES-256-GCM riêng được dẫn xuất từ Master Key.

   Không trả về Master Key gốc.
   ========================================================= */

export async function deriveMasterWrappingKey({
  masterKey,
  salt,
  info
}) {
  validateMasterKey(masterKey);

  if (
    !(salt instanceof Uint8Array) ||
    salt.length < 16
  ) {
    throw new Error("Salt HKDF không hợp lệ.");
  }

  if (
    typeof info !== "string" ||
    !info.trim() ||
    info.length > 2048
  ) {
    throw new Error("Thông tin dẫn xuất khóa không hợp lệ.");
  }

  const encodedInfo = new TextEncoder().encode(info);

  return await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encodedInfo
    },
    masterKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

/* =========================================================
   PASSWORD ENVELOPE
   ========================================================= */

/* Tạo envelope bảo vệ Master Key bằng mật khẩu. */
async function createPasswordEnvelope({
  uid,
  vaultId,
  masterKeyBytes,
  password,
  argon2Params
}) {
  const normalizedPassword = validatePassword(password);

  const salt = generateRandomBytes(SALT_LENGTH);

  const wrappingKey = await derivePasswordKey(
    normalizedPassword,
    salt,
    argon2Params
  );

  validateWrappingKey(wrappingKey);

  const wrappedMasterKey = await encryptBytes(
    masterKeyBytes,
    wrappingKey,
    createEnvelopeAad(uid, vaultId, "password")
  );

  return {
    version: VAULT_VERSION,
    type: "password",
    kdf: "Argon2id",
    salt: bytesToBase64(salt),
    params: { ...argon2Params },
    wrappedMasterKey
  };
}

/* =========================================================
   RECOVERY ENVELOPE
   ========================================================= */

/* Tạo envelope bảo vệ Master Key bằng Recovery Key. */
async function createRecoveryEnvelope({
  uid,
  vaultId,
  masterKeyBytes,
  recoveryKeyBytes
}) {
  const salt = generateRandomBytes(SALT_LENGTH);

  const wrappingKey = await deriveHkdfKey(
    recoveryKeyBytes,
    salt,
    `Smartbook|${uid}|${vaultId}|Recovery|v${VAULT_VERSION}`
  );

  const wrappedMasterKey = await encryptBytes(
    masterKeyBytes,
    wrappingKey,
    createEnvelopeAad(uid, vaultId, "recovery")
  );

  return {
    version: VAULT_VERSION,
    type: "recovery",
    kdf: "HKDF-SHA-256",
    salt: bytesToBase64(salt),
    wrappedMasterKey
  };
}

/* =========================================================
   TẠO KÉT MỚI
   ========================================================= */

/* Tạo Master Key và Recovery Key ngẫu nhiên.

   Trả về:
   - masterKey: HKDF CryptoKey không thể export.
   - recoveryKey: chuỗi bí mật hiển thị một lần.
   - envelopes: dữ liệu đã bọc để lưu phía máy chủ.

   Tuyệt đối không gửi masterKey hoặc recoveryKey lên Worker.
*/
export async function createVault({
  uid,
  password
}) {
  if (typeof uid !== "string" || !uid.trim()) {
    throw new Error("UID không hợp lệ.");
  }

  const normalizedPassword = validatePassword(password);
  const argon2Params = getDefaultArgon2Params();

  const vaultId = createVaultId();

  let masterKeyBytes = null;
  let recoveryKeyBytes = null;

  try {
    masterKeyBytes = generateAesKeyBytes();

    recoveryKeyBytes = generateRandomBytes(
      RECOVERY_KEY_LENGTH
    );

    /* Tạo hai envelope từ Master Key gốc. */
    const passwordEnvelope = await createPasswordEnvelope({
      uid,
      vaultId,
      masterKeyBytes,
      password: normalizedPassword,
      argon2Params
    });

    const recoveryEnvelope = await createRecoveryEnvelope({
      uid,
      vaultId,
      masterKeyBytes,
      recoveryKeyBytes
    });

    /* Nhập Master Key dưới dạng HKDF CryptoKey. */
    const masterKey = await importMasterKey(masterKeyBytes);

    validateMasterKey(masterKey);

    return {
      version: VAULT_VERSION,
      vaultId,
      masterKey,

      // Chỉ hiển thị cho người dùng một lần khi tạo két.
      recoveryKey: bytesToBase64(recoveryKeyBytes),

      envelopes: {
        password: passwordEnvelope,
        recovery: recoveryEnvelope
      },

      createdAt: new Date().toISOString()
    };
  } finally {
    clearKeyBytes(masterKeyBytes);
    clearKeyBytes(recoveryKeyBytes);
  }
}

/* =========================================================
   MỞ KÉT BẰNG MẬT KHẨU
   ========================================================= */

export async function unlockVaultWithPassword({
  uid,
  vaultId,
  password,
  envelope
}) {
  validateContext(uid, vaultId);

  const normalizedPassword = validatePassword(password);

  const salt = validateEnvelope(
    envelope,
    "password",
    "Argon2id"
  );

  let masterKeyBytes = null;

  try {
    const wrappingKey = await derivePasswordKey(
      normalizedPassword,
      salt,
      envelope.params
    );

    validateWrappingKey(wrappingKey);

    masterKeyBytes = await decryptBytes(
      envelope.wrappedMasterKey,
      wrappingKey,
      createEnvelopeAad(uid, vaultId, "password")
    );

    /* Sau khi giải mã, nhập thành HKDF CryptoKey. */
    const masterKey = await importMasterKey(masterKeyBytes);

    validateMasterKey(masterKey);

    return masterKey;
  } finally {
    clearKeyBytes(salt);
    clearKeyBytes(masterKeyBytes);
  }
}

/* =========================================================
   MỞ KÉT BẰNG RECOVERY KEY
   ========================================================= */

export async function unlockVaultWithRecoveryKey({
  uid,
  vaultId,
  recoveryKey,
  envelope
}) {
  validateContext(uid, vaultId);

  if (typeof recoveryKey !== "string") {
    throw new Error("Recovery Key không hợp lệ.");
  }

  const salt = validateEnvelope(
    envelope,
    "recovery",
    "HKDF-SHA-256"
  );

  let recoveryKeyBytes = null;
  let masterKeyBytes = null;

  try {
    recoveryKeyBytes = base64ToBytes(recoveryKey);

    if (recoveryKeyBytes.length !== RECOVERY_KEY_LENGTH) {
      throw new Error("Recovery Key phải có đúng 32 byte.");
    }

    const wrappingKey = await deriveHkdfKey(
      recoveryKeyBytes,
      salt,
      `Smartbook|${uid}|${vaultId}|Recovery|v${VAULT_VERSION}`
    );

    masterKeyBytes = await decryptBytes(
      envelope.wrappedMasterKey,
      wrappingKey,
      createEnvelopeAad(uid, vaultId, "recovery")
    );

    /* Sau khi giải mã, nhập thành HKDF CryptoKey. */
    const masterKey = await importMasterKey(masterKeyBytes);

    validateMasterKey(masterKey);

    return masterKey;
  } finally {
    clearKeyBytes(salt);
    clearKeyBytes(recoveryKeyBytes);
    clearKeyBytes(masterKeyBytes);
  }
}


/* =========================================================
   9. ĐẶT LẠI MẬT KHẨU KÉT BẰNG RECOVERY KEY

   Quy trình:
   1. Dùng Recovery Key giải mã Master Key.
   2. Tạo Password Envelope mới bằng mật khẩu mới.
   3. Nhập Master Key thành HKDF CryptoKey không export.
   4. Xóa Master Key dạng byte khỏi bộ nhớ.

   Không thay đổi:
   - Master Key.
   - Recovery Envelope.
   - Vault ID.
   - Dữ liệu đã mã hóa.

   Hàm chỉ tạo dữ liệu mới trên thiết bị.
   Việc cập nhật Firestore do vault-storage.js đảm nhiệm.
   ========================================================= */

export async function resetVaultPasswordWithRecoveryKey({
  uid,
  vaultId,
  recoveryKey,
  newPassword,
  recoveryEnvelope
}) {
  validateContext(uid, vaultId);

  // Kiểm tra mật khẩu mới trước khi xử lý khóa.
  const normalizedPassword = validatePassword(newPassword);

  if (
    typeof recoveryKey !== "string" ||
    !recoveryKey.trim()
  ) {
    throw new Error("Recovery Key không hợp lệ.");
  }

  // Kiểm tra cấu trúc Recovery Envelope.
  const salt = validateEnvelope(
    recoveryEnvelope,
    "recovery",
    "HKDF-SHA-256"
  );

  let recoveryKeyBytes = null;
  let masterKeyBytes = null;

  try {
    // Chuyển Recovery Key từ Base64 thành byte.
    recoveryKeyBytes = base64ToBytes(
      recoveryKey.trim()
    );

    if (
      recoveryKeyBytes.length !== RECOVERY_KEY_LENGTH
    ) {
      throw new Error(
        "Recovery Key phải có đúng 32 byte."
      );
    }

    // Dẫn xuất khóa giải mã Recovery Envelope.
    const recoveryWrappingKey = await deriveHkdfKey(
      recoveryKeyBytes,
      salt,
      `Smartbook|${uid}|${vaultId}|Recovery|v${VAULT_VERSION}`
    );

    // Giải mã Master Key gốc trên thiết bị.
    masterKeyBytes = await decryptBytes(
      recoveryEnvelope.wrappedMasterKey,
      recoveryWrappingKey,
      createEnvelopeAad(uid, vaultId, "recovery")
    );

    if (
      !(masterKeyBytes instanceof Uint8Array) ||
      masterKeyBytes.length !== 32
    ) {
      throw new Error(
        "Master Key khôi phục không hợp lệ."
      );
    }

    // Tạo Password Envelope mới.
    // Master Key vẫn là khóa gốc cũ.
    const argon2Params = getDefaultArgon2Params();

    const passwordEnvelope = await createPasswordEnvelope({
      uid,
      vaultId,
      masterKeyBytes,
      password: normalizedPassword,
      argon2Params
    });

    // Nhập lại Master Key dưới dạng CryptoKey
    // không thể export và chỉ dùng deriveKey.
    const masterKey = await importMasterKey(
      masterKeyBytes
    );

    validateMasterKey(masterKey);

    return {
      success: true,
      masterKey,
      passwordEnvelope,
      message: "Tạo Password Envelope mới thành công."
    };

  } finally {
    // Xóa các vùng byte nhạy cảm khỏi bộ nhớ.
    clearKeyBytes(salt);
    clearKeyBytes(recoveryKeyBytes);
    clearKeyBytes(masterKeyBytes);
  }
}

/* =========================================================
   THAY RECOVERY KEY KHI NGƯỜI DÙNG CÒN MẬT KHẨU
   - Xác minh mật khẩu bằng Password Envelope hiện tại.
   - Giải mã Master Key chỉ trên thiết bị.
   - Sinh Recovery Key mới và Recovery Envelope mới.
   - Không thay Master Key, Password Envelope hoặc Vault ID.
   ========================================================= */

export async function createReplacementRecoveryEnvelope({
  uid,
  vaultId,
  password,
  passwordEnvelope
}) {
  validateContext(uid, vaultId);
  const normalizedPassword = validatePassword(password);
  const salt = validateEnvelope(
    passwordEnvelope,
    "password",
    "Argon2id"
  );

  let masterKeyBytes = null;
  let recoveryKeyBytes = null;

  try {
    const passwordWrappingKey = await derivePasswordKey(
      normalizedPassword,
      salt,
      passwordEnvelope.params
    );
    validateWrappingKey(passwordWrappingKey);

    masterKeyBytes = await decryptBytes(
      passwordEnvelope.wrappedMasterKey,
      passwordWrappingKey,
      createEnvelopeAad(uid, vaultId, "password")
    );

    if (!(masterKeyBytes instanceof Uint8Array) || masterKeyBytes.length !== 32) {
      throw new Error("Master Key xác minh không hợp lệ.");
    }

    recoveryKeyBytes = generateRandomBytes(RECOVERY_KEY_LENGTH);
    const recoveryEnvelope = await createRecoveryEnvelope({
      uid,
      vaultId,
      masterKeyBytes,
      recoveryKeyBytes
    });

    return {
      recoveryKey: bytesToBase64(recoveryKeyBytes),
      recoveryEnvelope
    };
  } finally {
    clearKeyBytes(salt);
    clearKeyBytes(masterKeyBytes);
    clearKeyBytes(recoveryKeyBytes);
  }
}

