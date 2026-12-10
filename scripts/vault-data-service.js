
/* =========================================================
   SMARTBOOK - VAULT DATA SERVICE
   ---------------------------------------------------------
   Nhiệm vụ:
   1. Xác thực người dùng Firebase.
   2. Kiểm tra két main đang hoạt động.
   3. Chỉ cho phép thao tác khi Vault Session đang mở.
   4. Mã hóa trước khi ghi Firestore.
   5. Đọc ciphertext rồi mới giải mã trên thiết bị.
   6. Không lưu Master Key hoặc Recovery Key lên Firestore.

   Firestore:
   users/{uid}/vault/main/records/{objectId}
   ========================================================= */

import { auth, db } from "../js/firebase-config.js";

import {
  doc,
  getDoc,
  getDocs,
  collection,
  query,
  orderBy,
  limit,
  setDoc,
  serverTimestamp
} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-firestore.js";

import {
  getVaultKey
} from "./vault-session.js";

import {
  encryptJsonRecord,
  decryptJsonRecord,
  encryptBinaryRecord,
  decryptBinaryRecord
} from "./encrypted-storage.js";

/* ---------------------------------------------------------
   1. HẰNG SỐ VÀ KIỂM TRA ĐẦU VÀO
   --------------------------------------------------------- */

const VAULT_COLLECTION = "vault";
const VAULT_DOCUMENT_ID = "main";
const RECORDS_COLLECTION = "records";

const MAX_LIST_LIMIT = 100;

// Kiểm tra chuỗi định danh.
function validateId(value, name, maxLength = 256) {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > maxLength ||
    value.includes("/")
  ) {
    throw new Error(`${name} không hợp lệ.`);
  }

  return value;
}

// Kiểm tra dataType.
function validateDataType(dataType) {
  if (
    typeof dataType !== "string" ||
    !/^[a-zA-Z0-9_-]{1,80}$/.test(dataType)
  ) {
    throw new Error("Data Type không hợp lệ.");
  }

  return dataType;
}

// Xác thực UID phải trùng tài khoản Firebase đang đăng nhập.
function validateCurrentUser(uid) {
  validateId(uid, "UID");

  const currentUid = auth.currentUser?.uid;

  if (!currentUid || currentUid !== uid) {
    throw new Error("Tài khoản Firebase không hợp lệ hoặc đã đăng xuất.");
  }
}

/* ---------------------------------------------------------
   2. TẠO FIRESTORE REFERENCE
   --------------------------------------------------------- */

// Tham chiếu đến tài liệu cấu hình két main.
function getVaultRef(uid) {
  return doc(
    db,
    "users",
    uid,
    VAULT_COLLECTION,
    VAULT_DOCUMENT_ID
  );
}

// Tham chiếu đến collection records của két main.
function getRecordsCollectionRef(uid) {
  return collection(
    db,
    "users",
    uid,
    VAULT_COLLECTION,
    VAULT_DOCUMENT_ID,
    RECORDS_COLLECTION
  );
}

// Tham chiếu đến một bản ghi cụ thể.
function getRecordRef(uid, objectId) {
  return doc(
    db,
    "users",
    uid,
    VAULT_COLLECTION,
    VAULT_DOCUMENT_ID,
    RECORDS_COLLECTION,
    objectId
  );
}

/* ---------------------------------------------------------
   3. KIỂM TRA KÉT VÀ PHIÊN MỞ KHÓA
   --------------------------------------------------------- */

// Chỉ trả về Master Key khi tài khoản đúng, két hoạt động và phiên đã mở.
async function getActiveVaultContext(uid) {
  validateCurrentUser(uid);

  const masterKey = getVaultKey();

  if (!masterKey) {
    throw new Error("Két đang khóa. Hãy mở khóa trước khi thao tác.");
  }

  const vaultSnapshot = await getDoc(getVaultRef(uid));

  if (!vaultSnapshot.exists()) {
    throw new Error("Không tìm thấy két bảo mật.");
  }

  const vault = vaultSnapshot.data();

  if (
    vault.ownerUid !== uid ||
    vault.status !== "active" ||
    typeof vault.vaultId !== "string" ||
    !vault.vaultId
  ) {
    throw new Error("Két không hợp lệ hoặc không còn hoạt động.");
  }

  return {
    uid,
    vaultId: vault.vaultId,
    masterKey
  };
}

/* ---------------------------------------------------------
   4. KIỂM TRA BẢN GHI CŨ
   --------------------------------------------------------- */

// Không cho phép một objectId bị đổi loại dữ liệu tùy tiện.
async function validateExistingRecord(ref, context) {
  const snapshot = await getDoc(ref);

  if (!snapshot.exists()) {
    return {
      exists: false,
      createdAt: null
    };
  }

  const existing = snapshot.data();

  if (
    existing.uid !== context.uid ||
    existing.vaultId !== context.vaultId ||
    existing.objectId !== ref.id
  ) {
    throw new Error("Bản ghi hiện có không khớp chủ sở hữu hoặc két.");
  }

  return {
    exists: true,
    dataType: existing.dataType,
    createdAt: existing.createdAt || null
  };
}

/* ---------------------------------------------------------
   5. LƯU JSON ĐÃ MÃ HÓA
   --------------------------------------------------------- */

// Mã hóa JSON trên thiết bị rồi mới ghi ciphertext lên Firestore.
// Nếu objectId đã tồn tại, cập nhật nội dung nhưng giữ createdAt.
export async function saveVaultJson({
  uid,
  objectId,
  dataType = "json",
  value
}) {
  validateId(objectId, "Object ID");
  validateDataType(dataType);

  const context = await getActiveVaultContext(uid);
  const ref = getRecordRef(uid, objectId);

  const existing = await validateExistingRecord(ref, context);

  if (existing.exists && existing.dataType !== dataType) {
    throw new Error("Không thể đổi Data Type của bản ghi đã tồn tại.");
  }

  const encryptedRecord = await encryptJsonRecord({
    uid,
    vaultId: context.vaultId,
    objectId,
    dataType,
    masterKey: context.masterKey,
    value
  });

  // Kiểm tra tài khoản và phiên két vẫn hợp lệ trước khi ghi.
  const latestContext = await getActiveVaultContext(uid);

  if (latestContext.vaultId !== context.vaultId) {
    throw new Error("Két đã thay đổi trong quá trình lưu dữ liệu.");
  }

  await setDoc(ref, {
    ...encryptedRecord,
    createdAt: existing.createdAt || serverTimestamp(),
    updatedAt: serverTimestamp()
  });

  return {
    success: true,
    objectId,
    vaultId: context.vaultId,
    message: "Đã mã hóa và lưu dữ liệu lên Firestore."
  };
}

/* ---------------------------------------------------------
   6. ĐỌC VÀ GIẢI MÃ JSON
   --------------------------------------------------------- */

// Chỉ giải mã sau khi kiểm tra phiên két và metadata bản ghi.
export async function getVaultJson({
  uid,
  objectId,
  dataType = "json"
}) {
  validateId(objectId, "Object ID");
  validateDataType(dataType);

  const context = await getActiveVaultContext(uid);
  const ref = getRecordRef(uid, objectId);

  const snapshot = await getDoc(ref);

  if (!snapshot.exists()) {
    throw new Error("Không tìm thấy dữ liệu trong két.");
  }

  const record = snapshot.data();

  if (
    record.uid !== uid ||
    record.vaultId !== context.vaultId ||
    record.objectId !== objectId ||
    record.dataType !== dataType
  ) {
    throw new Error("Bản ghi không thuộc két hoặc không đúng loại dữ liệu.");
  }

  const value = await decryptJsonRecord({
    uid,
    vaultId: context.vaultId,
    objectId,
    dataType,
    masterKey: context.masterKey,
    record
  });

  return {
    success: true,
    objectId,
    vaultId: context.vaultId,
    value
  };
}

/* ---------------------------------------------------------
   7. LƯU DỮ LIỆU NHỊ PHÂN ĐÃ MÃ HÓA
   --------------------------------------------------------- */

// Mã hóa tệp/dữ liệu nhị phân trước khi ghi Firestore.
export async function saveVaultBinary({
  uid,
  objectId,
  dataType = "file",
  data
}) {
  validateId(objectId, "Object ID");
  validateDataType(dataType);

  const context = await getActiveVaultContext(uid);
  const ref = getRecordRef(uid, objectId);

  const existing = await validateExistingRecord(ref, context);

  if (existing.exists && existing.dataType !== dataType) {
    throw new Error("Không thể đổi Data Type của bản ghi đã tồn tại.");
  }

  const encryptedRecord = await encryptBinaryRecord({
    uid,
    vaultId: context.vaultId,
    objectId,
    dataType,
    masterKey: context.masterKey,
    data
  });

  // Kiểm tra lại trước khi ghi.
  const latestContext = await getActiveVaultContext(uid);

  if (latestContext.vaultId !== context.vaultId) {
    throw new Error("Két đã thay đổi trong quá trình lưu dữ liệu.");
  }

  await setDoc(ref, {
    ...encryptedRecord,
    createdAt: existing.createdAt || serverTimestamp(),
    updatedAt: serverTimestamp()
  });

  return {
    success: true,
    objectId,
    vaultId: context.vaultId,
    message: "Đã mã hóa và lưu dữ liệu nhị phân lên Firestore."
  };
}

/* ---------------------------------------------------------
   8. ĐỌC VÀ GIẢI MÃ DỮ LIỆU NHỊ PHÂN
   --------------------------------------------------------- */

// Trả về Uint8Array sau khi giải mã.
export async function getVaultBinary({
  uid,
  objectId,
  dataType = "file"
}) {
  validateId(objectId, "Object ID");
  validateDataType(dataType);

  const context = await getActiveVaultContext(uid);
  const ref = getRecordRef(uid, objectId);

  const snapshot = await getDoc(ref);

  if (!snapshot.exists()) {
    throw new Error("Không tìm thấy tệp trong két.");
  }

  const record = snapshot.data();

  if (
    record.uid !== uid ||
    record.vaultId !== context.vaultId ||
    record.objectId !== objectId ||
    record.dataType !== dataType
  ) {
    throw new Error("Bản ghi không thuộc két hoặc không đúng loại dữ liệu.");
  }

  const data = await decryptBinaryRecord({
    uid,
    vaultId: context.vaultId,
    objectId,
    dataType,
    masterKey: context.masterKey,
    record
  });

  return {
    success: true,
    objectId,
    vaultId: context.vaultId,
    data
  };
}

/* ---------------------------------------------------------
   9. LIỆT KÊ METADATA BẢN GHI
   --------------------------------------------------------- */

// Chỉ trả metadata, không trả ciphertext hoặc nội dung rõ.
export async function listVaultData({
  uid,
  pageSize = 50
}) {
  if (
    !Number.isInteger(pageSize) ||
    pageSize < 1 ||
    pageSize > MAX_LIST_LIMIT
  ) {
    throw new Error(`pageSize phải từ 1 đến ${MAX_LIST_LIMIT}.`);
  }

  const context = await getActiveVaultContext(uid);

  const recordsQuery = query(
    getRecordsCollectionRef(uid),
    orderBy("updatedAt", "desc"),
    limit(pageSize)
  );

  const snapshot = await getDocs(recordsQuery);

  const items = snapshot.docs.map((item) => {
    const record = item.data();

    // Chỉ hiển thị bản ghi thuộc đúng UID và Vault ID.
    if (
      record.uid !== uid ||
      record.vaultId !== context.vaultId ||
      record.objectId !== item.id
    ) {
      return null;
    }

    return {
      objectId: item.id,
      dataType: record.dataType,
      version: record.version,
      algorithm: record.algorithm,
      createdAt: record.createdAt || null,
      updatedAt: record.updatedAt || null
    };
  }).filter(Boolean);

  return {
    success: true,
    vaultId: context.vaultId,
    count: items.length,
    items
  };
}
