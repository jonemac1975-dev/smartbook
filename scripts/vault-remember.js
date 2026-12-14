
/* =========================================================
   SMARTBOOK - REMEMBER VAULT PASSWORD
   Ghi nhớ mật khẩu Vault riêng trên từng thiết bị.

   - Không lưu mật khẩu dạng văn bản thuần.
   - Mã hóa AES-GCM trước khi lưu.
   - CryptoKey không cho phép export.
   - Lưu trong IndexedDB của trình duyệt.
   - Có thể xóa thông tin ghi nhớ bất cứ lúc nào.
   ========================================================= */

const DB_NAME = "smartbook-vault-device";
const STORE_NAME = "remembered-passwords";
const DB_VERSION = 1;

function openRememberDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;

      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, {
          keyPath: "uid"
        });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function readRecord(uid) {
  const db = await openRememberDB();

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const request = tx.objectStore(STORE_NAME).get(uid);

    request.onsuccess = () => {
      resolve(request.result || null);
    };

    request.onerror = () => reject(request.error);

    tx.oncomplete = () => db.close();
  });
}

async function writeRecord(record) {
  const db = await openRememberDB();

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");

    tx.objectStore(STORE_NAME).put(record);

    tx.oncomplete = () => {
      db.close();
      resolve(true);
    };

    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
  });
}

async function deleteRecord(uid) {
  const db = await openRememberDB();

  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");

    tx.objectStore(STORE_NAME).delete(uid);

    tx.oncomplete = () => {
      db.close();
      resolve(true);
    };

    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
  });
}

// Ghi nhớ mật khẩu.
export async function rememberVaultPassword(uid, password) {
  if (!uid || typeof password !== "string" || !password) {
    throw new Error("Thông tin ghi nhớ không hợp lệ.");
  }

  if (!crypto?.subtle || !indexedDB) {
    throw new Error("Thiết bị không hỗ trợ lưu trữ bảo mật.");
  }

  const key = await crypto.subtle.generateKey(
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encodedPassword = new TextEncoder().encode(password);

  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv
    },
    key,
    encodedPassword
  );

  await writeRecord({
    uid,
    key,
    iv: Array.from(iv),
    encrypted: Array.from(new Uint8Array(encrypted)),
    savedAt: Date.now()
  });

  return true;
}

// Đọc và giải mã mật khẩu đã ghi nhớ.
export async function getRememberedVaultPassword(uid) {
  if (!uid) return null;

  const record = await readRecord(uid);

  if (!record || !record.key || !record.encrypted) {
    return null;
  }

  try {
    const decrypted = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(record.iv)
      },
      record.key,
      new Uint8Array(record.encrypted)
    );

    return new TextDecoder().decode(decrypted);

  } catch (error) {
    console.error("Không thể đọc mật khẩu đã ghi nhớ:", error);

    await deleteRecord(uid);

    return null;
  }
}

// Kiểm tra đã ghi nhớ hay chưa.
export async function hasRememberedVaultPassword(uid) {
  if (!uid) return false;

  const record = await readRecord(uid);

  return Boolean(record?.key && record?.encrypted);
}

// Hủy ghi nhớ trên thiết bị hiện tại.
export async function forgetVaultPassword(uid) {
  if (!uid) return false;

  await deleteRecord(uid);

  return true;
}
