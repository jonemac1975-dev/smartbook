
/* =========================================================
   SMARTBOOK - VAULT KEY EXCHANGE
   PHIÊN BẢN 1.0

   Chức năng:
   1. Tạo một cặp khóa trao đổi ECDH P-256.
   2. Xuất khóa công khai để chia sẻ.
   3. Mã hóa khóa riêng bằng khóa dẫn xuất từ Master Key.
   4. Khôi phục khóa riêng khi mở Vault.
   5. Import khóa riêng dưới dạng non-extractable.
   6. Import khóa công khai của thành viên khác.
   7. Tạo ECDH Shared Secret.

   Thuật toán:
   - Key exchange: ECDH P-256
   - Key derivation: HKDF-SHA-256
   - Private key encryption: AES-256-GCM

   BẢO MẬT:
   - Master Key không export.
   - Private Key không lưu plaintext lên Firestore.
   - PKCS8 plaintext chỉ tồn tại tạm thời trong bộ nhớ.
   - Private Key sau khi khôi phục không thể export.
   - Không thay đổi Vault V1.
   ========================================================= */

const EXCHANGE_VERSION = 1;
const EXCHANGE_ALGORITHM = "ECDH-P256";
const WRAP_ALGORITHM = "AES-256-GCM";
const KEY_DERIVATION = "HKDF-SHA-256";

const encoder = new TextEncoder();

/* =========================================================
   1. BASE64 UTILITIES
   ========================================================= */

// Chuyển Uint8Array thành Base64.
function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;

  for (
    let offset = 0;
    offset < bytes.length;
    offset += chunkSize
  ) {
    binary += String.fromCharCode(
      ...bytes.subarray(
        offset,
        Math.min(offset + chunkSize, bytes.length)
      )
    );
  }

  return btoa(binary);
}

// Chuyển Base64 thành Uint8Array.
function base64ToBytes(value) {
  if (
    typeof value !== "string" ||
    !value
  ) {
    throw new Error("KEY_EXCHANGE_BASE64_INVALID");
  }

  let binary;

  try {
    binary = atob(value);
  } catch {
    throw new Error("KEY_EXCHANGE_BASE64_INVALID");
  }

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

/* =========================================================
   2. VALIDATION
   ========================================================= */

// Kiểm tra Master Key của Vault.
function validateMasterKey(masterKey) {
  if (
    !masterKey ||
    !(masterKey instanceof CryptoKey) ||
    masterKey.type !== "secret" ||
    masterKey.algorithm?.name !== "HKDF" ||
    !masterKey.usages.includes("deriveKey")
  ) {
    throw new Error("VAULT_MASTER_KEY_INVALID");
  }
}

// Kiểm tra UID và Vault ID.
function validateIdentity(uid, vaultId) {
  if (
    typeof uid !== "string" ||
    !uid.trim() ||
    typeof vaultId !== "string" ||
    !vaultId.trim()
  ) {
    throw new Error("KEY_EXCHANGE_IDENTITY_INVALID");
  }
}

// Kiểm tra định dạng khóa công khai P-256.
function validatePublicKeyBytes(bytes) {
  if (
    !(bytes instanceof Uint8Array) ||
    bytes.length !== 65 ||
    bytes[0] !== 0x04
  ) {
    throw new Error("KEY_EXCHANGE_PUBLIC_KEY_INVALID");
  }
}

/* =========================================================
   3. HKDF - PRIVATE KEY WRAPPING KEY
   ========================================================= */

// Dẫn xuất khóa AES-256-GCM từ Master Key.
// Không export hoặc thay đổi Master Key gốc.
async function derivePrivateKeyWrappingKey({
  masterKey,
  uid,
  vaultId,
  salt
}) {
  validateMasterKey(masterKey);
  validateIdentity(uid, vaultId);

  if (
    !(salt instanceof Uint8Array) ||
    salt.length !== 32
  ) {
    throw new Error("KEY_EXCHANGE_SALT_INVALID");
  }

  const info = encoder.encode(
    `SMARTBOOK|VAULT|KEY-EXCHANGE|${EXCHANGE_VERSION}|${uid}|${vaultId}`
  );

  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info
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
   4. AES-GCM AUTHENTICATED DATA
   ========================================================= */

// Ràng buộc Envelope với tài khoản và Vault cụ thể.
function createPrivateKeyAAD(uid, vaultId) {
  return encoder.encode(
    JSON.stringify({
      app: "SMARTBOOK",
      purpose: "VAULT-KEY-EXCHANGE",
      version: EXCHANGE_VERSION,
      algorithm: EXCHANGE_ALGORITHM,
      uid,
      vaultId
    })
  );
}

/* =========================================================
   5. TẠO CẶP KHÓA VÀ MÃ HÓA PRIVATE KEY
   ========================================================= */

// Tạo đúng một cặp ECDH.
// Khóa riêng được export tạm thời từ chính cặp này,
// sau đó mã hóa bằng khóa dẫn xuất từ Master Key.
//
// Không tạo cặp khóa thứ hai.
// Không trả Private Key plaintext ra ngoài.

/* =========================================================
   TẠO CẶP KHÓA ECDH VÀ ĐÓNG GÓI PRIVATE KEY

   Kết quả:
   - record: dữ liệu an toàn để lưu Firestore.
   - privateKey: CryptoKey non-extractable để giữ trong phiên.

   Chỉ tạo một cặp ECDH duy nhất.
   Public Key và Private Key luôn thuộc cùng một cặp.
   ========================================================= */

export async function createVaultKeyExchange({
  uid,
  vaultId,
  masterKey
}) {
  validateIdentity(uid, vaultId);
  validateMasterKey(masterKey);

  // Tạo duy nhất một cặp khóa ECDH P-256.
  const keyPair = await crypto.subtle.generateKey(
    {
      name: "ECDH",
      namedCurve: "P-256"
    },
    true,
    ["deriveBits"]
  );

  let publicKeyRaw;
  let privateKeyBytes;
  let salt;
  let iv;
  let ciphertextBytes;

  try {
    // Xuất Public Key từ cặp khóa vừa tạo.
    publicKeyRaw = new Uint8Array(
      await crypto.subtle.exportKey(
        "raw",
        keyPair.publicKey
      )
    );

    validatePublicKeyBytes(publicKeyRaw);

    // Xuất Private Key PKCS8 tạm thời.
    privateKeyBytes = new Uint8Array(
      await crypto.subtle.exportKey(
        "pkcs8",
        keyPair.privateKey
      )
    );

    if (!privateKeyBytes.length) {
      throw new Error("KEY_EXCHANGE_PRIVATE_KEY_INVALID");
    }

    // Import lại chính Private Key này thành non-extractable.
    // Đây là khóa sẽ được giữ trong bộ nhớ phiên Vault.
    const sessionPrivateKey = await crypto.subtle.importKey(
      "pkcs8",
      privateKeyBytes,
      {
        name: "ECDH",
        namedCurve: "P-256"
      },
      false,
      ["deriveBits"]
    );

    // Kiểm tra khóa phiên vừa import.
    if (
      sessionPrivateKey.type !== "private" ||
      sessionPrivateKey.extractable !== false ||
      sessionPrivateKey.algorithm?.name !== "ECDH" ||
      sessionPrivateKey.algorithm?.namedCurve !== "P-256"
    ) {
      throw new Error("KEY_EXCHANGE_PRIVATE_KEY_INVALID");
    }

    // Sinh salt và IV riêng cho Private Key Envelope.
    salt = crypto.getRandomValues(
      new Uint8Array(32)
    );

    iv = crypto.getRandomValues(
      new Uint8Array(12)
    );

    // Dẫn xuất AES-256-GCM key từ Master Key.
    const wrappingKey = await derivePrivateKeyWrappingKey({
      masterKey,
      uid,
      vaultId,
      salt
    });

    // Mã hóa Private Key PKCS8.
    const ciphertext = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: createPrivateKeyAAD(uid, vaultId),
        tagLength: 128
      },
      wrappingKey,
      privateKeyBytes
    );

    ciphertextBytes = new Uint8Array(ciphertext);

    // Bản ghi an toàn được phép lưu lên Firestore.
    const record = {
      version: EXCHANGE_VERSION,
      algorithm: EXCHANGE_ALGORITHM,

      publicKey: {
        format: "raw",
        curve: "P-256",
        data: bytesToBase64(publicKeyRaw)
      },

      privateKeyEnvelope: {
        version: EXCHANGE_VERSION,
        algorithm: WRAP_ALGORITHM,
        keyDerivation: KEY_DERIVATION,
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        ciphertext: bytesToBase64(ciphertextBytes)
      }
    };

    // Private Key phiên không được đưa vào record.
    return {
      record,
      privateKey: sessionPrivateKey
    };

  } finally {
    // Xóa các buffer nhạy cảm tạm thời.
    publicKeyRaw?.fill(0);
    privateKeyBytes?.fill(0);
    salt?.fill(0);
    iv?.fill(0);
    ciphertextBytes?.fill(0);
  }
}


/* =========================================================
   6. KHÔI PHỤC PRIVATE KEY
   ========================================================= */

// Giải mã Private Key Envelope bằng Master Key.
// Sau đó import Private Key dưới dạng non-extractable.
export async function unlockVaultKeyExchange({
  uid,
  vaultId,
  masterKey,
  keyExchange
}) {
  validateIdentity(uid, vaultId);
  validateMasterKey(masterKey);

  if (
    !keyExchange ||
    keyExchange.version !== EXCHANGE_VERSION ||
    keyExchange.algorithm !== EXCHANGE_ALGORITHM ||
    !keyExchange.publicKey ||
    keyExchange.publicKey.format !== "raw" ||
    keyExchange.publicKey.curve !== "P-256"
  ) {
    throw new Error("KEY_EXCHANGE_RECORD_INVALID");
  }

  const envelope = keyExchange.privateKeyEnvelope;

  if (
    !envelope ||
    envelope.version !== EXCHANGE_VERSION ||
    envelope.algorithm !== WRAP_ALGORITHM ||
    envelope.keyDerivation !== KEY_DERIVATION
  ) {
    throw new Error("KEY_EXCHANGE_ENVELOPE_INVALID");
  }

  let salt;
  let iv;
  let ciphertext;
  let privateKeyBytes;

  try {
    salt = base64ToBytes(envelope.salt);
    iv = base64ToBytes(envelope.iv);
    ciphertext = base64ToBytes(envelope.ciphertext);

    if (
      salt.length !== 32 ||
      iv.length !== 12 ||
      ciphertext.length < 32
    ) {
      throw new Error("KEY_EXCHANGE_ENVELOPE_INVALID");
    }

    // Kiểm tra khóa công khai lưu cùng Envelope.
    const publicKeyBytes = base64ToBytes(
      keyExchange.publicKey.data
    );

    try {
      validatePublicKeyBytes(publicKeyBytes);
    } finally {
      publicKeyBytes.fill(0);
    }

    const wrappingKey = await derivePrivateKeyWrappingKey({
      masterKey,
      uid,
      vaultId,
      salt
    });

    // Xác thực AES-GCM và giải mã Private Key.
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: createPrivateKeyAAD(uid, vaultId),
        tagLength: 128
      },
      wrappingKey,
      ciphertext
    );

    privateKeyBytes = new Uint8Array(plaintext);

    // Import khóa riêng không cho phép export.
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      privateKeyBytes,
      {
        name: "ECDH",
        namedCurve: "P-256"
      },
      false,
      ["deriveBits"]
    );

    return privateKey;

  } catch (error) {
    console.error(
      "[Smartbook Vault] Không thể khôi phục khóa ECDH:",
      error
    );

    if (error.message === "KEY_EXCHANGE_RECORD_INVALID") {
      throw error;
    }

    if (error.message === "KEY_EXCHANGE_ENVELOPE_INVALID") {
      throw error;
    }

    throw new Error("KEY_EXCHANGE_UNLOCK_FAILED");

  } finally {
    privateKeyBytes?.fill(0);
    salt?.fill(0);
    iv?.fill(0);
    ciphertext?.fill(0);
  }
}

/* =========================================================
   7. IMPORT PUBLIC KEY CỦA THÀNH VIÊN
   ========================================================= */

// Import khóa công khai của tài khoản khác.
// Public Key không phải dữ liệu bí mật.
export async function importVaultExchangePublicKey(
  publicKeyRecord
) {
  if (
    !publicKeyRecord ||
    publicKeyRecord.format !== "raw" ||
    publicKeyRecord.curve !== "P-256" ||
    typeof publicKeyRecord.data !== "string"
  ) {
    throw new Error("KEY_EXCHANGE_PUBLIC_KEY_INVALID");
  }

  const rawKey = base64ToBytes(publicKeyRecord.data);

  try {
    validatePublicKeyBytes(rawKey);

    return await crypto.subtle.importKey(
      "raw",
      rawKey,
      {
        name: "ECDH",
        namedCurve: "P-256"
      },
      true,
      []
    );

  } finally {
    rawKey.fill(0);
  }
}

/* =========================================================
   8. TẠO ECDH SHARED SECRET
   ========================================================= */

// Kết hợp Private Key của tài khoản hiện tại
// với Public Key của thành viên nhận.
export async function deriveVaultSharedSecret({
  privateKey,
  publicKey
}) {
  if (
    !privateKey ||
    privateKey.type !== "private" ||
    privateKey.algorithm?.name !== "ECDH" ||
    privateKey.algorithm?.namedCurve !== "P-256" ||
    privateKey.extractable !== false ||
    !privateKey.usages.includes("deriveBits")
  ) {
    throw new Error("KEY_EXCHANGE_PRIVATE_KEY_INVALID");
  }

  if (
    !publicKey ||
    publicKey.type !== "public" ||
    publicKey.algorithm?.name !== "ECDH" ||
    publicKey.algorithm?.namedCurve !== "P-256"
  ) {
    throw new Error("KEY_EXCHANGE_PUBLIC_KEY_INVALID");
  }

  const sharedSecret = await crypto.subtle.deriveBits(
    {
      name: "ECDH",
      public: publicKey
    },
    privateKey,
    256
  );

  return new Uint8Array(sharedSecret);
}
