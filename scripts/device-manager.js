
/* =========================================================
   SMARTBOOK - DEVICE MANAGER
   Quản lý danh tính mật mã riêng cho từng tài khoản.

   Chức năng:
   1. Tạo Device ID riêng theo Firebase UID.
   2. Tạo cặp khóa ECDH P-256.
   3. Tạo cặp khóa ECDSA P-256.
   4. Lưu khóa riêng không thể export trong IndexedDB.
   5. Xuất khóa công khai để đăng ký với Worker.
   6. Ký và xác minh dữ liệu.
   7. Trao đổi khóa ECDH + HKDF.

   Nguyên tắc:
   - Mỗi UID có một danh tính thiết bị riêng.
   - Không dùng chung Private Key giữa các tài khoản.
   - Private Key không gửi lên máy chủ.
   - Không lưu Master Key, mật khẩu hoặc Recovery Key.
   - Worker tự xác định UID từ Firebase ID Token.
   ========================================================= */

import {
  generateRandomBytes,
  bytesToBase64,
  base64ToBytes,
  deriveHkdfKey,
  clearKeyBytes
} from "./crypto-service.js";


/* ---------------------------------------------------------
   1. CẤU HÌNH
   --------------------------------------------------------- */

const DB_NAME = "smartbook-device-vault";
const DB_VERSION = 1;
const STORE_NAME = "devices";

const DEVICE_VERSION = 2;

const ECDH_ALGORITHM = {
  name: "ECDH",
  namedCurve: "P-256"
};

const ECDSA_ALGORITHM = {
  name: "ECDSA",
  namedCurve: "P-256"
};


/* ---------------------------------------------------------
   2. KIỂM TRA MÔI TRƯỜNG VÀ UID
   --------------------------------------------------------- */

function checkEnvironment() {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Trình duyệt không hỗ trợ Web Crypto API.");
  }

  if (!globalThis.indexedDB) {
    throw new Error("Trình duyệt không hỗ trợ IndexedDB.");
  }

  if (!globalThis.isSecureContext) {
    throw new Error(
      "Smartbook cần chạy trong HTTPS hoặc localhost."
    );
  }
}

// UID phải được lấy từ Firebase Auth đã xác thực.
// Không sử dụng UID do người dùng tự nhập.
function validateUid(uid) {
  if (
    typeof uid !== "string" ||
    !uid.trim() ||
    uid !== uid.trim() ||
    uid.length > 128
  ) {
    throw new TypeError("Firebase UID không hợp lệ.");
  }

  return uid;
}

// Tạo khóa IndexedDB riêng cho từng tài khoản.
function getAccountRecordId(uid) {
  return `account:${validateUid(uid)}`;
}


/* ---------------------------------------------------------
   3. TIỆN ÍCH CHUYỂN ĐỔI DỮ LIỆU
   --------------------------------------------------------- */

function toBytes(data) {
  if (typeof data === "string") {
    return new TextEncoder().encode(data);
  }

  if (data instanceof Uint8Array) {
    return data;
  }

  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }

  throw new TypeError(
    "Dữ liệu phải là string, Uint8Array hoặc ArrayBuffer."
  );
}

function generateDeviceId() {
  const randomBytes = generateRandomBytes(18);

  try {
    return bytesToBase64(randomBytes)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  } finally {
    clearKeyBytes(randomBytes);
  }
}


/* ---------------------------------------------------------
   4. KẾT NỐI INDEXEDDB
   --------------------------------------------------------- */

let databasePromise = null;

function openDeviceDatabase() {
  checkEnvironment();

  if (databasePromise) {
    return databasePromise;
  }

  databasePromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const database = request.result;

      if (!database.objectStoreNames.contains(STORE_NAME)) {
        database.createObjectStore(STORE_NAME, {
          keyPath: "id"
        });
      }
    };

    request.onsuccess = () => {
      const database = request.result;

      database.onversionchange = () => {
        database.close();
        databasePromise = null;
      };

      resolve(database);
    };

    request.onerror = () => {
      reject(
        request.error ||
        new Error("Không thể mở cơ sở dữ liệu thiết bị.")
      );
    };

    request.onblocked = () => {
      console.warn(
        "IndexedDB đang bị chặn bởi một kết nối khác."
      );
    };
  });

  databasePromise.catch(() => {
    databasePromise = null;
  });

  return databasePromise;
}


/* ---------------------------------------------------------
   5. ĐỌC VÀ GHI BẢN GHI THEO UID
   --------------------------------------------------------- */

async function readDeviceRecord(uid) {
  const recordId = getAccountRecordId(uid);
  const database = await openDeviceDatabase();

  return new Promise((resolve, reject) => {
    const transaction = database.transaction(
      STORE_NAME,
      "readonly"
    );

    const store = transaction.objectStore(STORE_NAME);
    const request = store.get(recordId);

    request.onsuccess = () => {
      const record = request.result || null;

      // Kiểm tra lại UID để tránh sử dụng nhầm bản ghi.
      if (record && record.uid !== uid) {
        reject(
          new Error("Danh tính thiết bị không khớp tài khoản.")
        );
        return;
      }

      resolve(record);
    };

    request.onerror = () => {
      reject(
        request.error ||
        new Error("Không thể đọc thông tin thiết bị.")
      );
    };
  });
}

async function addDeviceRecord(record) {
  const database = await openDeviceDatabase();

  return new Promise((resolve, reject) => {
    const transaction = database.transaction(
      STORE_NAME,
      "readwrite"
    );

    const store = transaction.objectStore(STORE_NAME);

    store.add(record);

    transaction.oncomplete = () => {
      resolve(true);
    };

    transaction.onerror = () => {
      reject(
        transaction.error ||
        new Error("Không thể lưu khóa thiết bị.")
      );
    };

    transaction.onabort = () => {
      reject(
        transaction.error ||
        new Error("Giao dịch lưu thiết bị bị hủy.")
      );
    };
  });
}


/* ---------------------------------------------------------
   6. TẠO CẶP KHÓA THIẾT BỊ
   --------------------------------------------------------- */

// Private Key được tạo với extractable = false.
async function generateDeviceKeys() {
  const ecdhKeys = await crypto.subtle.generateKey(
    ECDH_ALGORITHM,
    false,
    ["deriveBits"]
  );

  const ecdsaKeys = await crypto.subtle.generateKey(
    ECDSA_ALGORITHM,
    false,
    ["sign", "verify"]
  );

  return {
    ecdhPrivateKey: ecdhKeys.privateKey,
    ecdhPublicKey: ecdhKeys.publicKey,

    ecdsaPrivateKey: ecdsaKeys.privateKey,
    ecdsaPublicKey: ecdsaKeys.publicKey
  };
}


/* ---------------------------------------------------------
   7. XUẤT KHÓA CÔNG KHAI
   --------------------------------------------------------- */

async function exportPublicKeys(keys) {
  const ecdhPublicBytes = await crypto.subtle.exportKey(
    "raw",
    keys.ecdhPublicKey
  );

  const ecdsaPublicBytes = await crypto.subtle.exportKey(
    "raw",
    keys.ecdsaPublicKey
  );

  return {
    ecdhPublicKey: bytesToBase64(
      new Uint8Array(ecdhPublicBytes)
    ),

    ecdsaPublicKey: bytesToBase64(
      new Uint8Array(ecdsaPublicBytes)
    )
  };
}


/* ---------------------------------------------------------
   8. KHỞI TẠO DANH TÍNH THIẾT BỊ
   --------------------------------------------------------- */

// Mỗi Firebase UID có một bộ khóa riêng.
//
// Cách gọi:
// initializeDevice({
//   uid: auth.currentUser.uid,
//   deviceName: "Máy tính cá nhân"
// })
//
// Nếu tài khoản đã có thiết bị trên trình duyệt,
// sử dụng lại danh tính và khóa cũ.
export async function initializeDevice(options = {}) {
  checkEnvironment();

  const uid = validateUid(options.uid);

  const existing = await readDeviceRecord(uid);

  if (existing) {
    return getDevicePublicBundle(uid);
  }

  const deviceName =
    typeof options.deviceName === "string"
      ? options.deviceName.trim().slice(0, 64)
      : "Thiết bị Smartbook";

  const keys = await generateDeviceKeys();
  const publicKeys = await exportPublicKeys(keys);

  const record = {
    // Khóa bản ghi riêng theo Firebase UID.
    id: getAccountRecordId(uid),

    // UID dùng để kiểm tra quyền sở hữu bản ghi.
    uid,

    version: DEVICE_VERSION,

    deviceId: generateDeviceId(),

    deviceName: deviceName || "Thiết bị Smartbook",

    createdAt: new Date().toISOString(),

    algorithms: {
      exchange: "ECDH-P256",
      signature: "ECDSA-P256",
      derivation: "HKDF-SHA-256"
    },

    // CryptoKey không thể export.
    ecdhPrivateKey: keys.ecdhPrivateKey,
    ecdsaPrivateKey: keys.ecdsaPrivateKey,

    // Chỉ Public Key được phép gửi lên Worker.
    ecdhPublicKey: publicKeys.ecdhPublicKey,
    ecdsaPublicKey: publicKeys.ecdsaPublicKey
  };

  try {
    await addDeviceRecord(record);
  } catch (error) {
    // Xử lý trường hợp nhiều tab cùng khởi tạo một UID.
    const latest = await readDeviceRecord(uid);

    if (!latest) {
      throw error;
    }
  }

  return getDevicePublicBundle(uid);
}


/* ---------------------------------------------------------
   9. LẤY DANH TÍNH THIẾT BỊ
   --------------------------------------------------------- */

// Không trả về Private Key.
export async function getDeviceIdentity(uid) {
  const record = await readDeviceRecord(uid);

  if (!record) {
    return null;
  }

  return {
    version: record.version,
    deviceId: record.deviceId,
    deviceName: record.deviceName,
    createdAt: record.createdAt,
    algorithms: record.algorithms
  };
}


/* ---------------------------------------------------------
   10. LẤY GÓI KHÓA CÔNG KHAI
   --------------------------------------------------------- */

// Gói này được sử dụng khi đăng ký thiết bị với Worker.
export async function getDevicePublicBundle(uid) {
  const record = await readDeviceRecord(uid);

  if (!record) {
    throw new Error("Thiết bị chưa được khởi tạo cho tài khoản này.");
  }

  return {
    version: record.version,

    deviceId: record.deviceId,

    deviceName: record.deviceName,

    createdAt: record.createdAt,

    algorithms: record.algorithms,

    ecdhPublicKey: record.ecdhPublicKey,

    ecdsaPublicKey: record.ecdsaPublicKey
  };
}


/* ---------------------------------------------------------
   11. KÝ DỮ LIỆU BẰNG ECDSA
   --------------------------------------------------------- */

// Ký dữ liệu bằng Private Key của đúng tài khoản.
//
// Cách gọi:
// signDeviceData(data, auth.currentUser.uid)
export async function signDeviceData(data, uid) {
  const record = await readDeviceRecord(uid);

  if (!record) {
    throw new Error(
      "Không tìm thấy danh tính thiết bị của tài khoản."
    );
  }

  const dataBytes = toBytes(data);

  const signature = await crypto.subtle.sign(
    {
      name: "ECDSA",
      hash: "SHA-256"
    },
    record.ecdsaPrivateKey,
    dataBytes
  );

  return bytesToBase64(
    new Uint8Array(signature)
  );
}


/* ---------------------------------------------------------
   12. XÁC MINH CHỮ KÝ ECDSA
   --------------------------------------------------------- */

// Xác minh chữ ký bằng Public Key.
export async function verifyDeviceSignature({
  publicKey,
  data,
  signature
}) {
  if (
    typeof publicKey !== "string" ||
    !publicKey ||
    typeof signature !== "string" ||
    !signature
  ) {
    throw new TypeError(
      "Thiếu khóa công khai hoặc chữ ký."
    );
  }

  const publicKeyBytes = base64ToBytes(publicKey);
  const signatureBytes = base64ToBytes(signature);

  const importedPublicKey = await crypto.subtle.importKey(
    "raw",
    publicKeyBytes,
    ECDSA_ALGORITHM,
    true,
    ["verify"]
  );

  return crypto.subtle.verify(
    {
      name: "ECDSA",
      hash: "SHA-256"
    },
    importedPublicKey,
    signatureBytes,
    toBytes(data)
  );
}


/* ---------------------------------------------------------
   13. TRAO ĐỔI KHÓA ECDH + HKDF
   --------------------------------------------------------- */

// Tạo AES Key dùng chung giữa hai thiết bị.
//
// remotePublicKey: ECDH Public Key của thiết bị đối tác.
// salt: Uint8Array tối thiểu 16 byte.
// info: ngữ cảnh dẫn xuất khóa.
//
// Hai phía phải sử dụng cùng salt và info.
//
// Cách gọi:
// deriveDeviceSharedKey({
//   uid: auth.currentUser.uid,
//   remotePublicKey,
//   salt,
//   info
// })
export async function deriveDeviceSharedKey({
  uid,
  remotePublicKey,
  salt,
  info = "SMARTBOOK-DEVICE-KEY-EXCHANGE-V1"
}) {
  if (
    typeof remotePublicKey !== "string" ||
    !remotePublicKey
  ) {
    throw new TypeError(
      "Khóa công khai thiết bị đối tác không hợp lệ."
    );
  }

  if (
    !(salt instanceof Uint8Array) ||
    salt.length < 16
  ) {
    throw new Error(
      "Salt phải là Uint8Array có ít nhất 16 byte."
    );
  }

  if (typeof info !== "string" || !info.trim()) {
    throw new Error(
      "Thông tin HKDF không hợp lệ."
    );
  }

  const record = await readDeviceRecord(uid);

  if (!record) {
    throw new Error(
      "Thiết bị chưa được khởi tạo cho tài khoản này."
    );
  }

  const remotePublicBytes = base64ToBytes(remotePublicKey);

  const remoteKey = await crypto.subtle.importKey(
    "raw",
    remotePublicBytes,
    ECDH_ALGORITHM,
    false,
    []
  );

  // Tính bí mật chung bằng ECDH.
  const sharedSecretBuffer = await crypto.subtle.deriveBits(
    {
      name: "ECDH",
      public: remoteKey
    },
    record.ecdhPrivateKey,
    256
  );

  const sharedSecret = new Uint8Array(sharedSecretBuffer);

  try {
    // Không dùng trực tiếp ECDH secret làm AES Key.
    return await deriveHkdfKey(
      sharedSecret,
      salt,
      info,
      ["encrypt", "decrypt"]
    );
  } finally {
    clearKeyBytes(sharedSecret);
  }
}


/* ---------------------------------------------------------
   14. KIỂM TRA THIẾT BỊ
   --------------------------------------------------------- */

// Kiểm tra tài khoản đã có danh tính thiết bị chưa.
export async function isDeviceInitialized(uid) {
  const record = await readDeviceRecord(uid);

  return !!record;
}


/* ---------------------------------------------------------
   15. KIỂM TRA KHẢ NĂNG BẢO VỆ PRIVATE KEY
   --------------------------------------------------------- */

// Kiểm tra Private Key của đúng tài khoản.
export async function verifyDeviceKeyProtection(uid) {
  const record = await readDeviceRecord(uid);

  if (!record) {
    throw new Error(
      "Thiết bị chưa được khởi tạo cho tài khoản này."
    );
  }

  return {
    ecdhPrivateKeyNonExtractable:
      record.ecdhPrivateKey.extractable === false,

    ecdsaPrivateKeyNonExtractable:
      record.ecdsaPrivateKey.extractable === false,

    ecdhAlgorithm:
      record.ecdhPrivateKey.algorithm.name,

    ecdsaAlgorithm:
      record.ecdsaPrivateKey.algorithm.name,

    storage: "IndexedDB",

    accountScoped: true
  };
}
