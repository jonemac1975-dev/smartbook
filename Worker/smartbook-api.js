
const APP_NAME = "Smartbook API";
const APP_VERSION = "1.0.0";

// =========================================================
// FIREBASE AUTH - PUBLIC KEY CACHE
// =========================================================
let firebaseJwksCache = null;
let firebaseJwksExpiresAt = 0;

const FIREBASE_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";


function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store"
    }
  });
}


// =========================================================
// CORS - CHO PHÉP SMARTBOOK GỌI WORKER TỪ TRÌNH DUYỆT
// =========================================================

const ALLOWED_ORIGINS = new Set([
  "https://smartbook-dl0.pages.dev",
  "http://127.0.0.1:5500",
  "http://localhost:5500"
]);

function getCorsHeaders(request) {
  const origin = request.headers.get("Origin") || "";

  const headers = new Headers({
    "Vary": "Origin",

    // GET: lấy avatar chia sẻ.
    // POST: đăng và thu hồi avatar.
    // OPTIONS: trình duyệt kiểm tra CORS.
    "Access-Control-Allow-Methods": "GET, POST,PUT, PATCH, DELETE, OPTIONS",

    "Access-Control-Allow-Headers":
      "Authorization, Content-Type, X-Admin-Bootstrap-Key",

    // Cho phép JavaScript đọc tên thành viên từ response.
    "Access-Control-Expose-Headers": "X-Map-Display-Name",

    "Access-Control-Max-Age": "86400"
  });

  if (ALLOWED_ORIGINS.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
  }

  return headers;
}


function addCorsHeaders(response, request) {
  const origin = request.headers.get("Origin") || "";

  if (!ALLOWED_ORIGINS.has(origin)) {
    return response;
  }

  const headers = new Headers(response.headers);

  for (const [key, value] of getCorsHeaders(request)) {
    headers.set(key, value);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

// =========================================================
// FIREBASE AUTH - JWT HELPERS
// =========================================================

function base64UrlEncode(data) {
  let binary = "";

  for (const byte of data) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function encodeJwtPart(value) {
  return base64UrlEncode(
    new TextEncoder().encode(JSON.stringify(value))
  );
}


// =========================================================
// JAAS - TẠO JWT CHO CUỘC HỌP SMARTBOOK
// =========================================================

async function getJaasPrivateKey(env) {
  const value = env.JAAS_PRIVATE_KEY;

  // Runtime Secret
  if (typeof value === "string" && value.trim()) {
    return value;
  }

  // Hỗ trợ cả Secrets Store binding
  if (value && typeof value.get === "function") {
    return await value.get();
  }

  return "";
}

async function createJaasMeetingToken({
  appId,
  apiKeyId,
  privateKeyPem,
  uid,
  email,
  displayName,
  roomName
}) {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT",
    kid: apiKeyId
  };

  const payload = {
    aud: "jitsi",
    iss: "chat",
    sub: appId,
    room: roomName,
    iat: now,
    nbf: now - 10,
    exp: now + 600,

    context: {
      user: {
        id: uid,
        name: displayName || email || "Smartbook User",
        email: email || ""
      }
    }
  };

  const unsignedToken =
    `${encodeJwtPart(header)}.${encodeJwtPart(payload)}`;

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKeyPem),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(unsignedToken)
  );

  return `${unsignedToken}.${base64UrlEncode(
    new Uint8Array(signature)
  )}`;
}

function pemToArrayBuffer(pem) {
  const normalizedPem = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s/g, "");

  const binary = atob(normalizedPem);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}

async function createFirebaseJwt(
  clientEmail,
  privateKey,
  scope = "https://www.googleapis.com/auth/cloud-platform"
) {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "RS256",
    typ: "JWT"
  };

  const payload = {
    iss: clientEmail,
    scope: scope,
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  };

  const unsignedJwt =
    `${encodeJwtPart(header)}.${encodeJwtPart(payload)}`;

  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(privateKey),
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(unsignedJwt)
  );

  return `${unsignedJwt}.${base64UrlEncode(new Uint8Array(signature))}`;
}


// =========================================================
// FIREBASE ADMIN - ACCESS TOKEN DÙNG CHUNG
// =========================================================

async function getFirebaseAccessToken(
  env,
  scopes = [
    "https://www.googleapis.com/auth/cloud-platform"
  ]
) {
  const projectId = await env.FIREBASE_PROJECT_ID.get();
  const clientEmail = await env.FIREBASE_CLIENT_EMAIL.get();
  const privateKey = await env.FIREBASE_PRIVATE_KEY.get();

  if (!projectId || !clientEmail || !privateKey) {
    throw new Error("FIREBASE_SERVICE_ACCOUNT_MISSING");
  }

  const normalizedScopes = Array.isArray(scopes)
    ? scopes.slice().sort()
    : [String(scopes)];

  const scopeKey = normalizedScopes.join(" ");

  // Cache riêng theo project, service account và scopes.
  const cacheKey = [
    projectId,
    clientEmail,
    scopeKey
  ].join("|");

  // Cache được giữ trong Worker isolate.
  if (!(getFirebaseAccessToken._cache instanceof Map)) {
    getFirebaseAccessToken._cache = new Map();
  }

  const cache = getFirebaseAccessToken._cache;
  const now = Date.now();

  const cached = cache.get(cacheKey);

  // Dùng lại token nếu còn thời hạn an toàn.
  if (
    cached &&
    cached.expiresAt > now &&
    cached.promise
  ) {
    return await cached.promise;
  }

  // Xóa cache hết hạn.
  if (cached) {
    cache.delete(cacheKey);
  }

  // Tạo promise ngay để các request đồng thời
  // trong cùng isolate không cùng xin token mới.
  const tokenPromise = (async () => {
    const assertion = await createFirebaseJwt(
      clientEmail,
      privateKey,
      scopeKey
    );

    const response = await fetch(
      "https://oauth2.googleapis.com/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          grant_type:
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
          assertion
        })
      }
    );

    const result = await response.json();

    if (!response.ok || !result.access_token) {
      console.error(
        "Firebase OAuth failed:",
        response.status,
        result.error || ""
      );

      throw new Error("FIREBASE_OAUTH_FAILED");
    }

    const expiresIn = Math.max(
      Number(result.expires_in) || 3600,
      60
    );

    return {
      accessToken: result.access_token,
      expiresIn,
      projectId
    };
  })();

  // Trừ trước 5 phút để tránh dùng token sát thời điểm hết hạn.
  // Với token có thời hạn ngắn, vẫn giữ tối thiểu 30 giây.
  const safeLifetime = Math.max(
    30000,
    ((3600 - 300) / 3600) * 0 +
      ((Number(3600) || 3600) * 0)
  );

  // Thời hạn cache sẽ được cập nhật sau khi lấy token thành công.
  const cacheEntry = {
    promise: tokenPromise,
    expiresAt: now + 30000
  };

  cache.set(cacheKey, cacheEntry);

  try {
    const auth = await tokenPromise;

    cacheEntry.expiresAt =
      Date.now() +
      Math.max(
        30000,
        (auth.expiresIn - Math.min(300, auth.expiresIn * 0.1)) *
          1000
      );

    return auth;

  } catch (error) {
    // Không giữ cache nếu OAuth thất bại.
    if (cache.get(cacheKey) === cacheEntry) {
      cache.delete(cacheKey);
    }

    throw error;
  }
}



// =========================================================
// FIREBASE ADMIN - REST API CLIENT DÙNG CHUNG
// =========================================================



async function firebaseRequest(
  env,
  service,
  path,
  options = {}
) {
  const scopes = service === "rtdb"
    ? [
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/firebase.database"
      ]
    : [
        "https://www.googleapis.com/auth/cloud-platform"
      ];

  try {
    // Lấy Firebase Admin Access Token.
    const auth = await getFirebaseAccessToken(env, scopes);

    let endpoint = "";
    let requestBody = options.body;
    let isFirestoreBatchGet = false;

    // =====================================================
    // FIRESTORE
    // =====================================================

    if (service === "firestore") {
      const firestoreBase =
        `https://firestore.googleapis.com/v1/projects/` +
        `${encodeURIComponent(auth.projectId)}` +
        `/databases/(default)`;

      // Truy vấn Firestore.
      if (path.endsWith(":runQuery")) {
        endpoint = `${firestoreBase}/documents:runQuery`;
      }

      // Đọc nhiều tài liệu trong một request.
      else if (path === ":batchGet") {
        endpoint = `${firestoreBase}/documents:batchGet`;
        isFirestoreBatchGet = true;

        const documents = Array.isArray(options.body?.documents)
          ? options.body.documents
          : [];

        if (documents.length === 0) {
          throw new Error("FIRESTORE_BATCH_GET_DOCUMENTS_EMPTY");
        }

        requestBody = {
          documents: documents.map(documentPath => {
            const value = String(documentPath || "").trim();

            if (!value) {
              throw new Error(
                "FIRESTORE_BATCH_GET_DOCUMENT_PATH_INVALID"
              );
            }

            // Đã là đường dẫn đầy đủ.
            if (value.startsWith("projects/")) {
              return value;
            }

            // Chuyển đường dẫn tương đối thành resource name.
            return (
              `projects/${auth.projectId}` +
              `/databases/(default)/documents/` +
              value.replace(/^\/+/, "")
            );
          })
        };
      }

      // Đọc hoặc ghi một tài liệu thông thường.
      else {
        endpoint = `${firestoreBase}/documents/${path}`;
      }
    }

    // =====================================================
    // REALTIME DATABASE
    // =====================================================

    else if (service === "rtdb") {
      const databaseUrl =
        `https://${auth.projectId}-default-rtdb.asia-southeast1.firebasedatabase.app`;

      endpoint =
        `${databaseUrl}/${path.replace(/^\/+/, "")}`;

      if (!endpoint.endsWith(".json")) {
        endpoint += ".json";
      }
    }

    else {
      throw new Error("FIREBASE_SERVICE_NOT_SUPPORTED");
    }

    // =====================================================
    // GỬI REQUEST ĐẾN FIREBASE
    // =====================================================

    const response = await fetch(endpoint, {
      method:
        options.method ||
        (isFirestoreBatchGet ? "POST" : "GET"),

      headers: {
        "Authorization": `Bearer ${auth.accessToken}`,

        ...(requestBody !== undefined
          ? {
              "Content-Type": "application/json"
            }
          : {}),

        ...(options.headers || {})
      },

      ...(requestBody !== undefined
        ? {
            body:
              typeof requestBody === "string"
                ? requestBody
                : JSON.stringify(requestBody)
          }
        : {})
    });

    const responseText = await response.text();

    let data = null;

    // =====================================================
    // PHÂN TÍCH RESPONSE
    // =====================================================

    if (responseText) {
      try {
        data = JSON.parse(responseText);
      } catch {
        // Firestore batchGet có thể trả về NDJSON:
        // Mỗi tài liệu là một JSON object trên một dòng.
        if (isFirestoreBatchGet) {
          data = responseText
            .split(/\r?\n/)
            .map(line => line.trim())
            .filter(Boolean)
            .map(line => JSON.parse(line));
        } else {
          data = responseText;
        }
      }
    }

    // batchGet luôn trả về mảng để phía gọi xử lý thống nhất.
    // Trường hợp chỉ có một tài liệu, JSON.parse trả về object.
    if (
      isFirestoreBatchGet &&
      response.ok &&
      data !== null &&
      !Array.isArray(data)
    ) {
      data = [data];
    }

    // =====================================================
    // GHI NHẬN LỖI FIREBASE
    // =====================================================

    if (
      !response.ok &&
      !(options.allowNotFound === true && response.status === 404)
    ) {
      console.error(
        "[Smartbook Firebase] API request failed:",
        JSON.stringify({
          service,
          path,
          status: response.status,
          errorStatus: data?.error?.status || null,
          errorMessage: data?.error?.message || null
        })
      );
    }

    return {
      success: response.ok,
      status: response.status,
      data,
      etag: response.headers.get("ETag") || null
    };

  } catch (error) {
    console.error(
      "[Smartbook Firebase] Request exception:",
      error?.stack || error?.message || String(error)
    );

    throw error;
  }
}




// =========================================================
// SMARTBOOK - ĐỒNG BỘ QUYỀN USER SANG REALTIME DATABASE
// =========================================================

/* =========================================================
   SMARTBOOK - ĐỒNG BỘ QUYỀN USER SANG REALTIME DATABASE
========================================================= */
async function syncUserAccess(
  env,
  uid,
  status,
  permissions = {},
  role = "user"
) {
  if (!uid) {
    throw new Error("ACCESS_SYNC_UID_MISSING");
  }

  if (
    !permissions ||
    typeof permissions !== "object" ||
    Array.isArray(permissions)
  ) {
    throw new Error("ACCESS_SYNC_PERMISSIONS_INVALID");
  }

  const dynamicPermissions = {};

  for (const [key, value] of Object.entries(permissions)) {
    if (
      !/^[a-z][a-z0-9_-]{0,63}$/i.test(key) ||
      ["__proto__", "prototype", "constructor"].includes(key) ||
      typeof value !== "boolean"
    ) {
      throw new Error("ACCESS_SYNC_PERMISSION_INVALID");
    }

    dynamicPermissions[key] =
      status === "approved" && value === true;
  }

  const accessData = {
  status,
  role: role === "admin" ? "admin" : "user",
  permissions: dynamicPermissions,
  updatedAt: new Date().toISOString()
};

  const result = await firebaseRequest(
    env,
    "rtdb",
    `access/${encodeURIComponent(uid)}`,
    {
      method: "PUT",
      body: accessData
    }
  );

  if (!result.success) {
    console.error("[ACCESS SYNC] RTDB update failed:", {
      uid,
      status: result.status,
      data: result.data
    });

    throw new Error("RTDB_ACCESS_SYNC_FAILED");
  }

  console.log("[ACCESS SYNC] Updated:", {
    uid,
    status,
    permissions: dynamicPermissions
  });

  return {
    success: true,
    uid,
    status,
    permissions: dynamicPermissions
  };
}

// =====================================================
// SMARTBOOK CHAT - ĐỒNG BỘ DANH SÁCH THÀNH VIÊN
// Node: chatMembers/{uid}
// Chỉ lưu UID, nickname và avatarUrl.
// =====================================================

async function syncChatMember(
  env,
  uid,
  status,
  permissions = {},
  role = "user"
) {
  if (!uid) {
    throw new Error("CHAT_MEMBER_UID_MISSING");
  }

  const memberPath =
    `chatMembers/${encodeURIComponent(uid)}`;

  const canChat =
    status === "approved" &&
    (
      role === "admin" ||
      permissions.chat === true
    );

  // Không còn quyền Chat: xóa khỏi danh sách.
  if (!canChat) {
    const deleteResult = await firebaseRequest(
      env,
      "rtdb",
      memberPath,
      { method: "DELETE" }
    );

    if (!deleteResult.success) {
      throw new Error("CHAT_MEMBER_DELETE_FAILED");
    }

    return { success: true, action: "deleted", uid };
  }

  // Đọc hồ sơ Chat hiện tại.
  const profileResult = await firebaseRequest(
    env,
    "rtdb",
    `chatProfiles/${encodeURIComponent(uid)}`,
    { method: "GET" }
  );

  if (!profileResult.success) {
    throw new Error("CHAT_PROFILE_READ_FAILED");
  }

  const profile =
    profileResult.data &&
    typeof profileResult.data === "object"
      ? profileResult.data
      : {};

  // Chỉ công khai những trường cần thiết cho danh sách Chat.
  const memberData = {
    uid,
    nickname:
      typeof profile.nickname === "string"
        ? profile.nickname.trim().slice(0, 40)
        : "",
    avatarUrl:
      typeof profile.avatarUrl === "string"
        ? profile.avatarUrl
        : "",
    updatedAt: Date.now()
  };

  const writeResult = await firebaseRequest(
    env,
    "rtdb",
    memberPath,
    {
      method: "PUT",
      body: memberData
    }
  );

  if (!writeResult.success) {
    throw new Error("CHAT_MEMBER_WRITE_FAILED");
  }

  return { success: true, action: "updated", uid };
}

/* =====================================================
   SMARTBOOK - XÁC MINH ADMIN GỐC
===================================================== */

const ROOT_ADMIN_UID = "RNDw6EjxJWWruUSWYspzO4AVRG62";

async function requireRootAdmin(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        message: "Thiếu Firebase ID Token."
      }, 401)
    };
  }

  let user;
  let projectId;

  try {
    projectId = await env.FIREBASE_PROJECT_ID.get();

    user = await verifyFirebaseIdToken(
      match[1].trim(),
      projectId
    );
  } catch (error) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        message: "Firebase ID Token không hợp lệ hoặc đã hết hạn."
      }, 401)
    };
  }

  // Chỉ chấp nhận UID Admin gốc đã xác định.
  if (user.uid !== ROOT_ADMIN_UID) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        message: "Bạn không có quyền quản trị Smartbook."
      }, 403)
    };
  }

  // Kiểm tra trạng thái và vai trò trong Firestore.
  const profilePath =
    `users/${encodeURIComponent(user.uid)}`;

  const result = await firebaseRequest(
    env,
    "firestore",
    profilePath,
    { method: "GET" }
  );

  if (!result.success) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        message: "Không thể xác minh hồ sơ Admin gốc."
      }, result.status === 404 ? 403 : 502)
    };
  }

  const fields = result.data?.fields || {};

  const role = fields.role?.stringValue || "";
  const status = fields.status?.stringValue || "";

  if (role !== "admin" || status !== "approved") {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        message: "Tài khoản không đủ điều kiện quản trị."
      }, 403)
    };
  }

  return {
    ok: true,
    user
  };
}


// =========================================================
// FIREBASE AUTH - JWT DECODER
// =========================================================
function decodeFirebaseJwtPart(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = base64.padEnd(
    Math.ceil(base64.length / 4) * 4,
    "="
  );

  const binary = atob(padded);
  const bytes = Uint8Array.from(
    binary,
    char => char.charCodeAt(0)
  );

  return JSON.parse(
    new TextDecoder().decode(bytes)
  );
}

function decodeFirebaseJwtSignature(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = base64.padEnd(
    Math.ceil(base64.length / 4) * 4,
    "="
  );

  const binary = atob(padded);

  return Uint8Array.from(
    binary,
    char => char.charCodeAt(0)
  );
}

// =========================================================
// FIREBASE AUTH - GET GOOGLE PUBLIC KEYS
// =========================================================
async function getFirebasePublicKeys(forceRefresh = false) {
  const now = Date.now();

  if (
    !forceRefresh &&
    firebaseJwksCache &&
    now < firebaseJwksExpiresAt
  ) {
    return firebaseJwksCache;
  }

  const response = await fetch(FIREBASE_JWKS_URL);

  if (!response.ok) {
    throw new Error("FIREBASE_JWKS_FETCH_FAILED");
  }

  const jwks = await response.json();

  if (!Array.isArray(jwks.keys)) {
    throw new Error("FIREBASE_JWKS_INVALID");
  }

  const cacheControl =
    response.headers.get("Cache-Control") || "";

  const maxAgeMatch =
    cacheControl.match(/max-age=(\d+)/i);

  const maxAge = maxAgeMatch
    ? Number(maxAgeMatch[1])
    : 300;

  firebaseJwksCache = jwks;
  firebaseJwksExpiresAt =
    Date.now() + maxAge * 1000;

  return jwks;
}

// =========================================================
// FIREBASE AUTH - VERIFY ID TOKEN
// =========================================================
async function verifyFirebaseIdToken(
  idToken,
  projectId
) {
  if (
    typeof idToken !== "string" ||
    !idToken.trim() ||
    !projectId
  ) {
    throw new Error("FIREBASE_TOKEN_MISSING");
  }

  const parts = idToken.split(".");

  if (parts.length !== 3) {
    throw new Error("FIREBASE_TOKEN_INVALID");
  }

  const [encodedHeader, encodedPayload, encodedSignature] =
    parts;

  const header = decodeFirebaseJwtPart(encodedHeader);
  const payload = decodeFirebaseJwtPart(encodedPayload);

  if (
    header.alg !== "RS256" ||
    !header.kid
  ) {
    throw new Error("FIREBASE_TOKEN_HEADER_INVALID");
  }

  // Lấy khóa Google, tự làm mới nếu kid chưa có.
  let jwks = await getFirebasePublicKeys();

  let publicJwk = jwks.keys.find(
    key => key.kid === header.kid
  );

  if (!publicJwk) {
    jwks = await getFirebasePublicKeys(true);

    publicJwk = jwks.keys.find(
      key => key.kid === header.kid
    );
  }

  if (
    !publicJwk ||
    publicJwk.kty !== "RSA" ||
    publicJwk.alg !== "RS256"
  ) {
    throw new Error("FIREBASE_PUBLIC_KEY_NOT_FOUND");
  }

  const cryptoKey = await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const signature =
    decodeFirebaseJwtSignature(encodedSignature);

  const signedContent =
    new TextEncoder().encode(
      `${encodedHeader}.${encodedPayload}`
    );

  const signatureValid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    signature,
    signedContent
  );

  if (!signatureValid) {
    throw new Error("FIREBASE_SIGNATURE_INVALID");
  }

  // Kiểm tra các JWT claims.
  const now = Math.floor(Date.now() / 1000);

  if (
    payload.aud !== projectId ||
    payload.iss !==
      `https://securetoken.google.com/${projectId}` ||
    typeof payload.sub !== "string" ||
    !payload.sub ||
    payload.sub.length > 128 ||
    !Number.isFinite(payload.exp) ||
    !Number.isFinite(payload.iat) ||
    !Number.isFinite(payload.auth_time) ||
    payload.exp <= now ||
    payload.iat > now + 60 ||
    payload.auth_time > now + 60 ||
    payload.auth_time > payload.iat
  ) {
    throw new Error("FIREBASE_CLAIMS_INVALID");
  }

  return {
    uid: payload.sub,
    email: payload.email || null,
    emailVerified: payload.email_verified === true,
    authTime: payload.auth_time,
    issuedAt: payload.iat,
    expiresAt: payload.exp
  };
}


// =========================================================
// SMARTBOOK - XÁC THỰC THÀNH VIÊN VÀ QUYỀN TRUY CẬP TRANG
// =========================================================

async function requireApprovedUser(request, env, requiredPageId = null) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "AUTH_REQUIRED",
        message: "Vui lòng đăng nhập."
      }, 401)
    };
  }

  const projectId = await env.FIREBASE_PROJECT_ID.get();

  const user = await verifyFirebaseIdToken(
    match[1].trim(),
    projectId
  );

  const profileResult = await firebaseRequest(
    env,
    "firestore",
    `users/${encodeURIComponent(user.uid)}`
  );

  if (!profileResult.success || !profileResult.data?.fields) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "PROFILE_NOT_FOUND",
        message: "Không tìm thấy hồ sơ Smartbook."
      }, 403)
    };
  }

  const fields = profileResult.data.fields;

  const status = fields.status?.stringValue || "pending";
  const role = fields.role?.stringValue || "user";

  const ROOT_ADMIN_UID = "RNDw6EjxJWWruUSWYspzO4AVRG62";
  const isRootAdmin = user.uid === ROOT_ADMIN_UID;

  // Chỉ tài khoản Root Admin cố định mới được giữ vai trò admin.
  if (!isRootAdmin && role === "admin") {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "ADMIN_ROLE_NOT_ALLOWED",
        message: "Tài khoản không có quyền Admin."
      }, 403)
    };
  }

  if (isRootAdmin && role !== "admin") {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "ROOT_ADMIN_PROFILE_INVALID",
        message: "Hồ sơ Root Admin chưa đúng cấu hình."
      }, 403)
    };
  }

  if (!isRootAdmin && status !== "approved") {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "ACCOUNT_NOT_APPROVED",
        status,
        message: "Tài khoản chưa được Admin phê duyệt."
      }, 403)
    };
  }

  const permissionFields =
    fields.permissions?.mapValue?.fields || {};

  const permissions = {};

  for (const [key, value] of Object.entries(permissionFields)) {
    permissions[key] = value.booleanValue === true;
  }

  if (
    requiredPageId &&
    !isRootAdmin &&
    permissions[requiredPageId] !== true
  ) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "PAGE_PERMISSION_DENIED",
        page: requiredPageId,
        message: "Tài khoản chưa được cấp quyền sử dụng trang này."
      }, 403)
    };
  }

  return {
    ok: true,
    user,
    uid: user.uid,
    role: isRootAdmin ? "admin" : "user",
    status,
    permissions
  };
}


// =========================================================
// SMARTBOOK - CLOUDINARY SIGNATURE
// =========================================================

async function createCloudinarySignature(params, apiSecret) {
  const entries = Object.entries(params)
    .filter(([, value]) =>
      value !== undefined &&
      value !== null &&
      value !== ""
    )
    .sort(([a], [b]) => a.localeCompare(b));

  const signatureBase =
    entries.map(([key, value]) => `${key}=${value}`).join("&") +
    apiSecret;

  const digest = await crypto.subtle.digest(
    "SHA-1",
    new TextEncoder().encode(signatureBase)
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}



// =========================================================
// SMARTBOOK - XÁC MINH MEDIA TRÊN CLOUDINARY
// Hỗ trợ media cũ và media mã hóa.
// =========================================================

async function verifySmartbookCloudinaryAsset({
  publicId,
  secureUrl,
  category,
  page,
  uid,
  encrypted = false,
  env
}) {
  const categoryConfig = {
    avatar: {
      folder: "avatar",
      resourceType: "image"
    },
    image: {
      folder: "images",
      resourceType: "image"
    },
    video: {
      folder: "clip",
      resourceType: "video"
    },
    file: {
      folder: "file",
      resourceType: "raw"
    }
  };

  const config = categoryConfig[category];

  if (!config) {
    throw new Error("MEDIA_CATEGORY_INVALID");
  }

  // Media mã hóa luôn được lưu bằng Cloudinary RAW.
  const resourceType = encrypted === true
    ? "raw"
    : config.resourceType;

  const expectedFolder =
    `smartbook/${config.folder}/${uid}`;

  if (
    typeof publicId !== "string" ||
    !publicId.trim() ||
    publicId.length > 500 ||
    publicId.includes("..") ||
    !publicId.startsWith(expectedFolder + "/")
  ) {
    throw new Error("MEDIA_PUBLIC_ID_INVALID");
  }

  // Kiểm tra phần mở rộng dành cho media mã hóa.
  if (
    encrypted === true &&
    !publicId.endsWith(".sbenc")
  ) {
    throw new Error("MEDIA_PUBLIC_ID_INVALID");
  }

  if (
    typeof secureUrl !== "string" ||
    secureUrl.length > 2048
  ) {
    throw new Error("MEDIA_URL_INVALID");
  }

  let parsedUrl;

  try {
    parsedUrl = new URL(secureUrl);
  } catch {
    throw new Error("MEDIA_URL_INVALID");
  }

  const cloudName =
    await env.CLOUDINARY_CLOUD_NAME.get();

  const apiKey =
    await env.CLOUDINARY_API_KEY.get();

  const apiSecret =
    await env.CLOUDINARY_API_SECRET.get();

  if (!cloudName || !apiKey || !apiSecret) {
    throw new Error("CLOUDINARY_CONFIG_MISSING");
  }

  if (
    parsedUrl.protocol !== "https:" ||
    parsedUrl.hostname !== "res.cloudinary.com" ||
    !parsedUrl.pathname.startsWith(
      `/${cloudName}/${resourceType}/upload/`
    )
  ) {
    throw new Error("MEDIA_URL_INVALID");
  }

  const credentials = btoa(`${apiKey}:${apiSecret}`);

  const endpoint =
    `https://api.cloudinary.com/v1_1/${cloudName}` +
    `/resources/${resourceType}/upload/` +
    encodeURIComponent(publicId);

  const response = await fetch(endpoint, {
    headers: {
      Authorization: `Basic ${credentials}`
    }
  });

  if (response.status === 404) {
    throw new Error("MEDIA_NOT_FOUND");
  }

  const asset = await response.json();

  if (!response.ok) {
    console.error(
      "Smartbook Cloudinary verify error:",
      response.status,
      asset
    );

    throw new Error("MEDIA_VERIFY_FAILED");
  }

  const customContext =
    asset.context?.custom || {};

  if (
    asset.public_id !== publicId ||
    asset.resource_type !== resourceType ||
    asset.asset_folder !== expectedFolder ||
    asset.secure_url !== secureUrl ||
    customContext.owner_uid !== uid ||
    customContext.page !== page ||
    customContext.category !== category
  ) {
    throw new Error("MEDIA_OWNERSHIP_INVALID");
  }

  // Xác minh trạng thái mã hóa từ metadata đã ký khi upload.
  if (
    encrypted === true &&
    customContext.encrypted !== "true"
  ) {
    throw new Error("MEDIA_OWNERSHIP_INVALID");
  }

  if (
    encrypted !== true &&
    customContext.encrypted === "true"
  ) {
    throw new Error("MEDIA_OWNERSHIP_INVALID");
  }

  return {
    success: true,
    publicId: asset.public_id,
    secureUrl: asset.secure_url,
    resourceType: asset.resource_type,
    encrypted: encrypted === true,
    format: asset.format || "",
    bytes: asset.bytes || 0,
    width: asset.width || null,
    height: asset.height || null,
    createdAt: asset.created_at
  };
}



// =========================================================
// SMARTBOOK - XÓA MEDIA TRÊN CLOUDINARY
// Hỗ trợ media cũ và media mã hóa.
// =========================================================

async function deleteSmartbookCloudinaryAsset({
  publicId,
  secureUrl,
  category,
  page,
  uid,
  encrypted = false,
  env
}) {
  // 1. Xác minh tệp và quyền sở hữu trước khi xóa.
  await verifySmartbookCloudinaryAsset({
    publicId,
    secureUrl,
    category,
    page,
    uid,
    encrypted,
    env
  });

  const categoryConfig = {
    avatar: "image",
    image: "image",
    video: "video",
    file: "raw"
  };

  const originalResourceType = categoryConfig[category];

  if (!originalResourceType) {
    throw new Error("MEDIA_CATEGORY_INVALID");
  }

  // Media mã hóa được lưu dưới dạng RAW.
  const resourceType = encrypted === true
    ? "raw"
    : originalResourceType;

  // 2. Kiểm tra cấu hình Cloudinary.
  const cloudName = await env.CLOUDINARY_CLOUD_NAME.get();
  const apiKey = await env.CLOUDINARY_API_KEY.get();
  const apiSecret = await env.CLOUDINARY_API_SECRET.get();

  if (!cloudName || !apiKey || !apiSecret) {
    throw new Error("CLOUDINARY_CONFIG_MISSING");
  }

  // 3. Tạo chữ ký xóa bằng API Secret phía Worker.
  const timestamp = Math.floor(Date.now() / 1000);

  const signature = await createCloudinarySignature(
    {
      public_id: publicId,
      timestamp: String(timestamp),
      invalidate: "true"
    },
    apiSecret
  );

  // 4. Gửi yêu cầu xóa đến Cloudinary.
  const form = new URLSearchParams({
    public_id: publicId,
    timestamp: String(timestamp),
    invalidate: "true",
    api_key: apiKey,
    signature
  });

  const response = await fetch(
    `https://api.cloudinary.com/v1_1/${cloudName}/${resourceType}/destroy`,
    {
      method: "POST",
      body: form
    }
  );

  const result = await response.json();

  if (!response.ok || result.result !== "ok") {
    console.error(
      "Smartbook Cloudinary delete error:",
      response.status,
      result
    );

    throw new Error("MEDIA_DELETE_FAILED");
  }

  return {
    success: true,
    deleted: true,
    publicId,
    resourceType,
    encrypted: encrypted === true
  };
}


/* =========================================================
   MAP - UPLOAD ẢNH ĐẠI DIỆN CHIA SẺ LÊN CLOUDINARY
   - Tải ảnh thumbnail đã giải mã từ trình duyệt lên.
   - Lưu ảnh ở chế độ authenticated, không công khai URL.
   - Worker tự tạo public_id theo UID.
   ========================================================= */

async function uploadMapSharedAvatar({
  cloudName,
  apiKey,
  apiSecret,
  uid,
  fileBytes,
  contentType
}) {
  // Kiểm tra thông tin Cloudinary và dữ liệu đầu vào.
  if (!cloudName || !apiKey || !apiSecret || !uid) {
    throw new Error("Thiếu cấu hình Cloudinary hoặc UID.");
  }

  const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  if (!allowedTypes.includes(contentType)) {
    throw new Error("Định dạng ảnh đại diện không được hỗ trợ.");
  }

  if (!fileBytes || fileBytes.byteLength === 0) {
    throw new Error("Ảnh đại diện không có dữ liệu.");
  }

  if (fileBytes.byteLength > 150 * 1024) {
    throw new Error("Ảnh đại diện vượt quá giới hạn 150 KB.");
  }

  // Worker tự tạo mã tài nguyên, không dùng public_id từ trình duyệt.
  const publicId =
    `smartbook/map-avatars/${uid}/avatar-${crypto.randomUUID()}`;

  const timestamp = Math.floor(Date.now() / 1000);

  // Metadata phục vụ xác minh quyền sở hữu về sau.
  const context =
    `owner_uid=${uid}|page=map|category=map-avatar|encrypted=false`;

  // Tạo chữ ký upload bằng API Secret phía Worker.
  const signature = await createCloudinarySignature({
  context,
  public_id: publicId,
  timestamp,
  type: "authenticated"
}, apiSecret);

  // Tạo multipart request gửi ảnh lên Cloudinary.
  const formData = new FormData();

  formData.append("file", new Blob(
    [fileBytes],
    { type: contentType }
  ));

  formData.append("api_key", apiKey);
  formData.append("timestamp", String(timestamp));
  formData.append("public_id", publicId);
  formData.append("context", context);
  formData.append("signature", signature);
  formData.append("type", "authenticated");
  
  // Upload ở chế độ authenticated.
  const uploadUrl =
  `https://api.cloudinary.com/v1_1/${cloudName}/image/upload`;

  const response = await fetch(uploadUrl, {
    method: "POST",
    body: formData
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok || !result.asset_id) {
    console.error("Cloudinary map avatar upload failed:", result);
    throw new Error("Không thể tải ảnh đại diện lên Cloudinary.");
  }

  // Chỉ trả metadata cần thiết cho Worker xử lý tiếp.
  return {
    success: true,
    assetId: result.asset_id,
    publicId: result.public_id,
    format: result.format,
    bytes: result.bytes
  };
}


/* =========================================================
   MAP - TẢI ẢNH ĐẠI DIỆN TỪ CLOUDINARY
   - Tải ảnh authenticated bằng asset_id.
   - Chữ ký được tạo hoàn toàn phía Worker.
   - Không trả URL hoặc thông tin bí mật Cloudinary.
   ========================================================= */

async function downloadMapSharedAvatar({
  cloudName,
  apiKey,
  apiSecret,
  assetId
}) {
  // Kiểm tra thông tin cấu hình và asset ID.
  if (!cloudName || !apiKey || !apiSecret || !assetId) {
    throw new Error("Thiếu thông tin tải ảnh đại diện.");
  }

  // Tạo timestamp và chữ ký xác thực.
  const timestamp = Math.floor(Date.now() / 1000);

  const signature = await createCloudinarySignature({
    asset_id: assetId,
    timestamp
  }, apiSecret);

  // Tạo URL tải ảnh theo asset_id.
  const downloadUrl = new URL(
    `https://api.cloudinary.com/v1_1/${cloudName}/asset/download`
  );

  downloadUrl.searchParams.set("asset_id", assetId);
  downloadUrl.searchParams.set("timestamp", String(timestamp));
  downloadUrl.searchParams.set("api_key", apiKey);
  downloadUrl.searchParams.set("signature", signature);

  // Gửi yêu cầu tải ảnh từ Cloudinary.
  const response = await fetch(downloadUrl.toString(), {
    method: "GET"
  });

  if (!response.ok) {
    console.error(
      "Cloudinary avatar download failed:",
      response.status
    );

    throw new Error("Không thể tải ảnh đại diện.");
  }

  // Chỉ chấp nhận các định dạng ảnh được hỗ trợ.
  const contentType =
    response.headers.get("Content-Type")?.split(";")[0] || "";

  const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
  ];

  if (!allowedTypes.includes(contentType)) {
    throw new Error("Dữ liệu tải về không phải ảnh hợp lệ.");
  }

  // Kiểm tra kích thước ảnh trước khi trả dữ liệu.
  const fileBytes = await response.arrayBuffer();

  if (fileBytes.byteLength === 0 ||
      fileBytes.byteLength > 150 * 1024) {
    throw new Error("Kích thước ảnh đại diện không hợp lệ.");
  }

  return {
    success: true,
    fileBytes,
    contentType
  };
}


/* =========================================================
   MAP - XÓA ẢNH ĐẠI DIỆN CHIA SẺ
   - Xóa ảnh authenticated bằng asset_id.
   - Chỉ gọi sau khi đã xác minh UID sở hữu ảnh.
   - Không nhận public_id tùy ý từ trình duyệt.
   ========================================================= */

async function deleteMapSharedAvatar({
  cloudName,
  apiKey,
  apiSecret,
  assetId
}) {
  // Kiểm tra thông tin cần thiết.
  if (!cloudName || !apiKey || !apiSecret || !assetId) {
    throw new Error("Thiếu thông tin xóa ảnh đại diện.");
  }

  // Tạo timestamp và chữ ký cho yêu cầu xóa.
  const timestamp = Math.floor(Date.now() / 1000);

  const signature = await createCloudinarySignature({
    asset_id: assetId,
    timestamp
  }, apiSecret);

  // Gửi yêu cầu xóa tài nguyên theo asset_id.
  const formData = new FormData();

  formData.append("asset_id", assetId);
  formData.append("timestamp", String(timestamp));
  formData.append("api_key", apiKey);
  formData.append("signature", signature);

  const response = await fetch(
  `https://api.cloudinary.com/v1_1/${cloudName}/destroy`,
  {
    method: "POST",
    body: formData
  }
);

  const result = await response.json().catch(() => ({}));

  if (!response.ok || result.result !== "ok") {
    console.error("Cloudinary avatar deletion failed:", result);
    throw new Error("Không thể xóa ảnh đại diện trên Cloudinary.");
  }

  return {
    success: true,
    result: "ok"
  };
}


/* =========================================================
   MAP - ĐỌC THÔNG TIN AVATAR CHIA SẺ TỪ RTDB
   - Đọc metadata theo UID.
   - Không lưu hoặc trả URL Cloudinary công khai.
   ========================================================= */

async function getMapSharedAvatar(env, uid) {
  if (!uid) {
    throw new Error("MAP_AVATAR_UID_REQUIRED");
  }

  const result = await firebaseRequest(
    env,
    "rtdb",
    `mapSharedAvatars/${encodeURIComponent(uid)}`,
    {
      method: "GET"
    }
  );

  if (!result.success) {
    throw new Error("MAP_AVATAR_DATABASE_READ_FAILED");
  }

  if (!result.data) {
    return null;
  }

  return {
    uid,
    assetId: result.data.assetId || "",
    displayName: result.data.displayName || "",
    updatedAt: result.data.updatedAt || null
  };
}


/* =========================================================
   MAP - LƯU THÔNG TIN AVATAR CHIA SẺ VÀO RTDB
   - Lưu theo UID của thành viên.
   - Chỉ lưu assetId, displayName và updatedAt.
   - Không lưu URL Cloudinary.
   ========================================================= */

async function saveMapSharedAvatar(env, uid, {
  assetId,
  displayName
}) {
  // Kiểm tra dữ liệu đầu vào.
  if (
    !uid ||
    typeof assetId !== "string" ||
    !assetId.trim() ||
    typeof displayName !== "string"
  ) {
    throw new Error("MAP_AVATAR_DATA_INVALID");
  }

  const safeName = displayName.trim().slice(0, 100);

  if (!safeName) {
    throw new Error("MAP_AVATAR_NAME_REQUIRED");
  }

  // Chuẩn bị metadata tối thiểu.
  const data = {
    assetId: assetId.trim(),
    displayName: safeName,
    updatedAt: new Date().toISOString()
  };

  // Ghi dữ liệu vào RTDB theo UID.
  const result = await firebaseRequest(
    env,
    "rtdb",
    `mapSharedAvatars/${encodeURIComponent(uid)}`,
    {
      method: "PUT",
      body: data
    }
  );

  if (!result.success) {
    throw new Error("MAP_AVATAR_DATABASE_WRITE_FAILED");
  }

  return {
    success: true,
    uid,
    displayName: safeName,
    updatedAt: data.updatedAt
  };
}


/* =========================================================
   MAP - XÓA THÔNG TIN AVATAR CHIA SẺ KHỎI RTDB
   - Đọc assetId trước khi xóa.
   - Xóa đúng dữ liệu của UID được xác thực.
   - Trả assetId để xử lý ảnh trên Cloudinary.
   ========================================================= */

async function removeMapSharedAvatar(env, uid) {
  if (!uid) {
    throw new Error("MAP_AVATAR_UID_REQUIRED");
  }

  // Đọc metadata hiện tại để lấy assetId.
  const current = await getMapSharedAvatar(env, uid);

  if (!current) {
    return {
      success: true,
      existed: false,
      assetId: null
    };
  }

  // Xóa metadata khỏi RTDB.
  const result = await firebaseRequest(
    env,
    "rtdb",
    `mapSharedAvatars/${encodeURIComponent(uid)}`,
    {
      method: "DELETE"
    }
  );

  if (!result.success) {
    throw new Error("MAP_AVATAR_DATABASE_DELETE_FAILED");
  }

  return {
    success: true,
    existed: true,
    assetId: current.assetId
  };
}


/* =========================================================
   SMARTBOOK AUTH - ĐỌC HỒ SƠ VÀ QUYỀN NGƯỜI DÙNG
   Chỉ đọc hồ sơ của UID lấy từ Firebase ID Token hợp lệ.
   ========================================================= */

async function handleAuthProfile(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return jsonResponse({
      success: false,
      authenticated: false,
      message: "Thiếu Firebase ID Token."
    }, 401);
  }

  try {
    const projectId = await env.FIREBASE_PROJECT_ID.get();

    // Xác minh Token trước khi sử dụng UID.
    const user = await verifyFirebaseIdToken(
      match[1].trim(),
      projectId
    );

    // Chỉ đọc hồ sơ của chính UID đã xác minh.
    const result = await firebaseRequest(
      env,
      "firestore",
      `users/${encodeURIComponent(user.uid)}`
    );

    if (!result.success) {
      if (result.status === 404) {
        return jsonResponse({
          success: true,
          authenticated: true,
          profileExists: false,
          approved: false,
          role: "member",
          canChat: false,
          isAdmin: false,
          message: "Chưa tìm thấy hồ sơ thành viên."
        });
      }

      console.error(
        "[Smartbook API] Đọc hồ sơ thất bại:",
        result.status
      );

      return jsonResponse({
        success: false,
        message: "Không thể đọc hồ sơ thành viên."
      }, 502);
    }

    const fields = result.data?.fields || {};

    const status = fields.status?.stringValue || "pending";
    const role = fields.role?.stringValue || "member";

    const permissions =
      fields.permissions?.mapValue?.fields || {};

    const isAdmin = role.toLowerCase() === "admin";
    const approved = status.toLowerCase() === "approved";

    const chatPermission =
      permissions.chat?.booleanValue === true;

    const canChat =
      approved && (isAdmin || chatPermission);

    return jsonResponse({
      success: true,
      authenticated: true,
      profileExists: true,
      uid: user.uid,
      status,
      approved,
      role,
      isAdmin,
      permissions: {
        chat: chatPermission
      },
      canChat,
      message: canChat
        ? "Tài khoản được phép sử dụng Chat."
        : "Tài khoản chưa được cấp quyền Chat."
    });

  } catch (error) {
    console.error(
      "[Smartbook API] Auth profile error:",
      error.message
    );

    return jsonResponse({
      success: false,
      authenticated: false,
      message: "Không thể xác minh hoặc đọc hồ sơ."
    }, 401);
  }
}


// =========================================================
// SMARTBOOK CHAT - FIRESTORE VALUE HELPERS
// Chuyển đổi dữ liệu giữa JavaScript và Firestore REST API.
// =========================================================

function chatDecodeFirestoreValue(value) {
  if (!value) return null;

  if ("stringValue" in value) return value.stringValue;
  if ("booleanValue" in value) return value.booleanValue;
  if ("integerValue" in value) return Number(value.integerValue);
  if ("doubleValue" in value) return value.doubleValue;
  if ("nullValue" in value) return null;
  if ("timestampValue" in value) return value.timestampValue;

  if ("mapValue" in value) {
    const fields = value.mapValue?.fields || {};

    return Object.fromEntries(
      Object.entries(fields).map(([key, item]) => [
        key,
        chatDecodeFirestoreValue(item)
      ])
    );
  }

  if ("arrayValue" in value) {
    return (value.arrayValue?.values || []).map(
      chatDecodeFirestoreValue
    );
  }

  return null;
}

function chatEncodeFirestoreValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { integerValue: String(value) }
      : { doubleValue: value };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(chatEncodeFirestoreValue)
      }
    };
  }

  if (typeof value === "object") {
    return {
      mapValue: {
        fields: Object.fromEntries(
          Object.entries(value).map(([key, item]) => [
            key,
            chatEncodeFirestoreValue(item)
          ])
        )
      }
    };
  }

  throw new Error("CHAT_FIRESTORE_VALUE_INVALID");
}

// =========================================================
// SMARTBOOK CHAT - VERIFY USER AND LOAD PROFILE
// Không nhận UID hoặc quyền từ trình duyệt.
// =========================================================

async function getChatVerifiedUser(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return {
      success: false,
      status: 401,
      message: "Thiếu Firebase ID Token."
    };
  }

  let user;
  let projectId;

  try {
    projectId = await env.FIREBASE_PROJECT_ID.get();

    user = await verifyFirebaseIdToken(
      match[1].trim(),
      projectId
    );
  } catch (error) {
    return {
      success: false,
      status: 401,
      message: "Firebase ID Token không hợp lệ."
    };
  }

  try {
    const result = await firebaseRequest(
      env,
      "firestore",
      `users/${encodeURIComponent(user.uid)}`,
      { method: "GET" }
    );

    if (!result.success) {
      return {
        success: false,
        status: result.status === 404 ? 403 : 502,
        message: "Không thể xác minh hồ sơ thành viên."
      };
    }

    const fields = result.data?.fields || {};

    const profile = Object.fromEntries(
      Object.entries(fields).map(([key, value]) => [
        key,
        chatDecodeFirestoreValue(value)
      ])
    );

    const role = String(profile.role || "user").toLowerCase();
    const isAdmin = role === "admin";

    if (profile.status !== "approved") {
      return {
        success: false,
        status: 403,
        message: "Tài khoản chưa được duyệt."
      };
    }

    if (!isAdmin && profile.permissions?.chat !== true) {
      return {
        success: false,
        status: 403,
        message: "Tài khoản chưa được cấp quyền Chat."
      };
    }

    return {
      success: true,
      user: {
        uid: user.uid,
        email: user.email || profile.email || "",
        role,
        isAdmin,
        profile
      }
    };

  } catch (error) {
    return {
      success: false,
      status: 500,
      message: "Lỗi xác minh quyền Chat."
    };
  }
}

// =========================================================
// SMARTBOOK CHAT - VERIFY PRIVATE ROOM MEMBERSHIP
// Room ID theo quy ước UID nhỏ hơn_UID lớn hơn.
// =========================================================

async function verifyChatPrivateRoom(env, uid, roomId) {
  if (
    typeof roomId !== "string" ||
    !roomId ||
    roomId.length > 300
  ) {
    return {
      success: false,
      message: "Mã phòng riêng không hợp lệ."
    };
  }

  let otherUid = null;

  if (roomId.startsWith(`${uid}_`)) {
    otherUid = roomId.slice(uid.length + 1);
  } else if (roomId.endsWith(`_${uid}`)) {
    otherUid = roomId.slice(0, -(uid.length + 1));
  }

  if (!otherUid || otherUid === uid || otherUid.includes("_")) {
    return {
      success: false,
      message: "Không thuộc phòng trò chuyện này."
    };
  }

  const result = await firebaseRequest(
    env,
    "firestore",
    `users/${encodeURIComponent(otherUid)}`,
    { method: "GET" }
  );

  if (!result.success) {
    return {
      success: false,
      message: "Thành viên trong phòng không hợp lệ."
    };
  }

  const fields = result.data?.fields || {};
  const profile = Object.fromEntries(
    Object.entries(fields).map(([key, value]) => [
      key,
      chatDecodeFirestoreValue(value)
    ])
  );

  const isAdmin =
    String(profile.role || "user").toLowerCase() === "admin";

  if (
    profile.status !== "approved" ||
    (!isAdmin && profile.permissions?.chat !== true)
  ) {
    return {
      success: false,
      message: "Thành viên không còn quyền Chat."
    };
  }

  return {
    success: true,
    otherUid
  };
}


// =========================================================
// SMARTBOOK CHAT - SEND MESSAGE
// POST /chat/messages/send
// Ghi tin nhắn bằng Firebase Admin, không ghi trực tiếp từ browser.
// =========================================================


// Gửi tin nhắn qua Firebase Admin.
// Danh tính người gửi được lấy từ token và hồ sơ RTDB,
// tuyệt đối không lấy UID, nickname hoặc avatar từ request body.
async function handleChatSendMessage(request, env) {
  const auth = await getChatVerifiedUser(request, env);

  if (!auth.success) {
    return jsonResponse({
      success: false,
      message: auth.message
    }, auth.status);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      message: "Dữ liệu gửi lên không hợp lệ."
    }, 400);
  }

  const type = body.type;
  const roomId = body.roomId;
  const messageText =
    typeof body.text === "string" ? body.text.trim() : "";

  if (
    !["general", "private"].includes(type) ||
    !roomId ||
    typeof roomId !== "string" ||
    roomId.length > 300 ||
    !messageText ||
    messageText.length > 10000
  ) {
    return jsonResponse({
      success: false,
      message: "Thông tin tin nhắn không hợp lệ."
    }, 400);
  }

  if (type === "general" && roomId !== "general") {
    return jsonResponse({
      success: false,
      message: "Phòng Chat chung không hợp lệ."
    }, 400);
  }

  // Kiểm tra người gửi có thuộc phòng chat riêng không.
  if (type === "private") {
    const roomCheck = await verifyChatPrivateRoom(
      env,
      auth.user.uid,
      roomId
    );

    if (!roomCheck.success) {
      return jsonResponse({
        success: false,
        message: roomCheck.message
      }, 403);
    }
  }

  // Hồ sơ Firestore được dùng làm dữ liệu dự phòng.
  const accountProfile = auth.user.profile || {};

  // Đọc hồ sơ Chat từ RTDB bằng Firebase Admin.
  // UID luôn lấy từ Firebase ID Token đã xác minh.
  let chatProfile = {};

  try {
    const profileResult = await firebaseRequest(
      env,
      "rtdb",
      `chatProfiles/${encodeURIComponent(auth.user.uid)}`,
      {
        method: "GET"
      }
    );

    if (profileResult.success && profileResult.data) {
      chatProfile = profileResult.data;
    } else {
      console.warn(
        "[Smartbook Chat] Không đọc được chatProfiles:",
        profileResult.status
      );
    }
  } catch (error) {
    console.error(
      "[Smartbook Chat] Lỗi đọc hồ sơ RTDB:",
      error.message
    );
  }

  // Ưu tiên nickname trong RTDB.
  const senderNameCandidates = [
    chatProfile.nickname,
    chatProfile.displayName,
    accountProfile.chatProfile?.displayName,
    accountProfile.displayName,
    accountProfile.fullName,
    accountProfile.name
  ];

  const senderName =
    senderNameCandidates.find(
      value =>
        typeof value === "string" &&
        value.trim()
    )?.trim() || "Thành viên";

  // Ưu tiên avatar trong RTDB.
  const avatarCandidates = [
    chatProfile.avatarUrl,
    accountProfile.chatProfile?.avatarUrl,
    accountProfile.avatarUrl,
    accountProfile.photoURL
  ];

  const avatarUrl =
    avatarCandidates.find(
      value =>
        typeof value === "string" &&
        value.trim()
    )?.trim() || "";

  // Chuẩn bị dữ liệu tin nhắn.
  const fields = {
    senderId: chatEncodeFirestoreValue(auth.user.uid),
    senderName: chatEncodeFirestoreValue(senderName),

    // Tên trường chuẩn mới.
    avatarUrl: chatEncodeFirestoreValue(avatarUrl),

    // Giữ trường cũ để tương thích với dữ liệu/giao diện cũ.
    avatar: chatEncodeFirestoreValue(avatarUrl),

    text: chatEncodeFirestoreValue(messageText),

    createdAt: {
      timestampValue: new Date().toISOString()
    },

    recalled: {
      booleanValue: false
    },
   // Danh sách UID đã Like tin nhắn.
    likedBy: {
      arrayValue: {
        values: []
      }
    }
  };

  
  // Chỉ nhận nội dung trả lời, không nhận danh tính người gửi.
  if (body.replyTo && typeof body.replyTo === "object") {
    const replyText =
      typeof body.replyTo.text === "string"
        ? body.replyTo.text.slice(0, 1000)
        : "";

    const replyName =
      typeof body.replyTo.senderName === "string"
        ? body.replyTo.senderName.slice(0, 200)
        : "";

    fields.replyTo = chatEncodeFirestoreValue({
      text: replyText,
      senderName: replyName
    });
  }

  const collectionPath = type === "general"
    ? "chatMessages"
    : `privateChats/${encodeURIComponent(roomId)}/messages`;

  const messageId = crypto.randomUUID();

  try {
    const result = await firebaseRequest(
      env,
      "firestore",
      `${collectionPath}/${messageId}`,
      {
        method: "PATCH",
        body: { fields }
      }
    );

    if (!result.success) {
      return jsonResponse({
        success: false,
        message: "Không thể gửi tin nhắn.",
        firestoreStatus: result.status
      }, 502);
    }

    return jsonResponse({
      success: true,
      messageId,
      message: "Đã gửi tin nhắn."
    });

  } catch (error) {
    console.error(
      "[Smartbook Chat] Lỗi ghi tin nhắn:",
      error.message
    );

    return jsonResponse({
      success: false,
      message: "Lỗi khi ghi tin nhắn."
    }, 500);
  }
}


// =========================================================
// SMARTBOOK CHAT - RECALL MESSAGE
// POST /chat/messages/recall
// Thu hồi mềm, giữ nguyên tài liệu và thời gian tạo.
// =========================================================

async function handleChatRecallMessage(request, env) {
  const auth = await getChatVerifiedUser(request, env);

  if (!auth.success) {
    return jsonResponse({
      success: false,
      message: auth.message
    }, auth.status);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      message: "Dữ liệu thu hồi không hợp lệ."
    }, 400);
  }

  const type = body.type;
  const roomId = body.roomId;
  const messageId = body.messageId;

  if (
    !["general", "private"].includes(type) ||
    typeof roomId !== "string" ||
    typeof messageId !== "string" ||
    !/^[A-Za-z0-9_-]{1,150}$/.test(messageId)
  ) {
    return jsonResponse({
      success: false,
      message: "Thông tin thu hồi không hợp lệ."
    }, 400);
  }

  if (type === "general" && roomId !== "general") {
    return jsonResponse({
      success: false,
      message: "Phòng Chat chung không hợp lệ."
    }, 400);
  }

  if (type === "private") {
    const roomCheck = await verifyChatPrivateRoom(
      env,
      auth.user.uid,
      roomId
    );

    if (!roomCheck.success) {
      return jsonResponse({
        success: false,
        message: roomCheck.message
      }, 403);
    }
  }

  const collectionPath = type === "general"
    ? "chatMessages"
    : `privateChats/${encodeURIComponent(roomId)}/messages`;

  const documentPath =
    `${collectionPath}/${encodeURIComponent(messageId)}`;

  try {
    // Đọc tài liệu trước khi xác định quyền thu hồi.
    const current = await firebaseRequest(
      env,
      "firestore",
      documentPath,
      { method: "GET" }
    );

    if (!current.success) {
      return jsonResponse({
        success: false,
        message: current.status === 404
          ? "Tin nhắn không tồn tại."
          : "Không thể đọc tin nhắn."
      }, current.status === 404 ? 404 : 502);
    }

    const currentFields = current.data?.fields || {};

    const senderId =
      currentFields.senderId?.stringValue || "";

    const alreadyRecalled =
      currentFields.recalled?.booleanValue === true;

    if (alreadyRecalled) {
      return jsonResponse({
        success: false,
        message: "Tin nhắn đã được thu hồi."
      }, 409);
    }

    const isOwner = senderId === auth.user.uid;
    const isAdmin = auth.user.isAdmin === true;

    if (!isOwner && !isAdmin) {
      return jsonResponse({
        success: false,
        message: "Anh không có quyền thu hồi tin nhắn này."
      }, 403);
    }

    // Cập nhật mềm, không xóa document.
    const result = await firebaseRequest(
      env,
      "firestore",
      documentPath +
        "?updateMask.fieldPaths=text" +
        "&updateMask.fieldPaths=recalled" +
        "&updateMask.fieldPaths=recalledAt" +
        "&updateMask.fieldPaths=recalledBy",
      {
        method: "PATCH",
        body: {
          fields: {
            text: {
              stringValue: "Tin nhắn đã được thu hồi"
            },
            recalled: {
              booleanValue: true
            },
            recalledAt: {
              timestampValue: new Date().toISOString()
            },
            recalledBy: {
              stringValue: auth.user.uid
            }
          }
        }
      }
    );

    if (!result.success) {
      return jsonResponse({
        success: false,
        message: "Không thể thu hồi tin nhắn.",
        firestoreStatus: result.status
      }, 502);
    }

    return jsonResponse({
      success: true,
      message: "Đã thu hồi tin nhắn."
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      message: "Lỗi khi thu hồi tin nhắn."
    }, 500);
  }
}

// =========================================================
// SMARTBOOK CHAT - LIKE / UNLIKE MESSAGE
// - Mỗi UID chỉ Like một lần.
// - Nhấn lại để Unlike.
// - Dùng updateTime để tránh ghi đè khi nhiều người thao tác.
// - Không cho Like tin nhắn đã thu hồi.
// =========================================================
async function handleChatLikeMessage(request, env) {
  try {
    // Xác minh tài khoản Firebase và quyền truy cập Chat.
    const auth = await getChatVerifiedUser(request, env);

    if (!auth.success) {
      return jsonResponse({
        success: false,
        message: "Tài khoản chưa được xác thực hoặc không có quyền Chat."
      }, 401);
    }

    const uid = auth.user.uid;

    const body = await request.json();

    const { type, roomId, messageId } = body;

    if (
      !["general", "private"].includes(type) ||
      !roomId ||
      !messageId
    ) {
      return jsonResponse({
        success: false,
        message: "Thông tin tin nhắn không hợp lệ."
      }, 400);
    }

    // Kiểm tra thành viên phòng Chat riêng.
    if (type === "private") {
      const roomCheck = await verifyChatPrivateRoom(
  env,
  uid,
  roomId
);

if (!roomCheck.success) {
  return jsonResponse({
    success: false,
    message: roomCheck.message
  }, 403);
}
    }

    const collectionPath = type === "general"
      ? "chatMessages"
      : `privateChats/${roomId}/messages`;

    const documentPath =
      `${collectionPath}/${encodeURIComponent(messageId)}`;

    // Thử lại khi có xung đột cập nhật đồng thời.
    for (let attempt = 0; attempt < 5; attempt++) {

      // Đọc dữ liệu mới nhất từ Firestore.
      const current = await firebaseRequest(
        env,
        "firestore",
        documentPath
      );

      if (!current.success) {
        return jsonResponse({
          success: false,
          message: current.status === 404
            ? "Tin nhắn không tồn tại."
            : "Không đọc được dữ liệu tin nhắn.",
          detail: current.data
        }, current.status || 500);
      }

      const fields = current.data?.fields || {};

      // Không cho Like tin nhắn đã thu hồi.
      if (fields.recalled?.booleanValue === true) {
        return jsonResponse({
          success: false,
          message: "Không thể Like tin nhắn đã thu hồi."
        }, 400);
      }

      const updateTime = current.data?.updateTime;

      if (!updateTime) {
        return jsonResponse({
          success: false,
          message: "Không xác định được thời điểm cập nhật tin nhắn."
        }, 500);
      }

      // Đọc danh sách UID đã Like.
      const likedValues =
        fields.likedBy?.arrayValue?.values || [];

      const likedBy = likedValues
        .map(item => item.stringValue)
        .filter(Boolean);

      // Nếu đã Like thì bỏ Like, ngược lại thêm Like.
      const alreadyLiked = likedBy.includes(uid);

      const nextLikedBy = alreadyLiked
        ? likedBy.filter(id => id !== uid)
        : [...likedBy, uid];

      // Cập nhật có điều kiện theo updateTime.
      const params = new URLSearchParams();

      params.set("updateMask.fieldPaths", "likedBy");
      params.set("currentDocument.updateTime", updateTime);

      const updated = await firebaseRequest(
        env,
        "firestore",
        `${documentPath}?${params.toString()}`,
        {
          method: "PATCH",
          body: {
            fields: {
              likedBy: {
                arrayValue: {
                  values: nextLikedBy.map(id => ({
                    stringValue: id
                  }))
                }
              }
            }
          }
        }
      );

      if (updated.success) {
        return jsonResponse({
          success: true,
          liked: !alreadyLiked,
          count: nextLikedBy.length,
          message: alreadyLiked
            ? "Đã bỏ Like."
            : "Đã Like tin nhắn."
        });
      }

      // Xung đột updateTime: đọc lại dữ liệu và thử lại.
      const errorStatus = updated.data?.error?.status || "";
      const errorMessage = updated.data?.error?.message || "";

      const isConflict =
        updated.status === 409 ||
        errorStatus === "FAILED_PRECONDITION" ||
        /update time|precondition/i.test(errorMessage);

      if (isConflict && attempt < 4) {
        continue;
      }

      return jsonResponse({
        success: false,
        message: "Không cập nhật được lượt Like.",
        detail: updated.data
      }, updated.status || 500);
    }

    return jsonResponse({
      success: false,
      message: "Có quá nhiều thao tác đồng thời. Anh vui lòng thử lại."
    }, 409);

  } catch (error) {
    console.error("[Chat Like] Lỗi:", error);

    return jsonResponse({
      success: false,
      message: error.message || "Lỗi xử lý Like tin nhắn."
    }, 500);
  }
}


/* =========================================================
   CHAT MEDIA - FIRESTORE VALUE HELPERS
   Mã hóa và giải mã kiểu dữ liệu Firestore REST.
========================================================= */

// Chuyển JavaScript value thành Firestore REST value.
function chatMediaEncodeValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "string") {
    return { stringValue: value };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { integerValue: String(value) }
      : { doubleValue: value };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(chatMediaEncodeValue)
      }
    };
  }

  if (typeof value === "object") {
    const fields = {};

    Object.entries(value).forEach(([key, item]) => {
      if (item !== undefined) {
        fields[key] = chatMediaEncodeValue(item);
      }
    });

    return {
      mapValue: { fields }
    };
  }

  throw new Error("CHAT_MEDIA_FIRESTORE_VALUE_INVALID");
}


// Đọc Firestore REST value thành JavaScript value.
function chatMediaDecodeValue(value) {
  if (!value || typeof value !== "object") {
    return null;
  }

  if ("stringValue" in value) {
    return value.stringValue;
  }

  if ("integerValue" in value) {
    return Number(value.integerValue);
  }

  if ("doubleValue" in value) {
    return value.doubleValue;
  }

  if ("booleanValue" in value) {
    return value.booleanValue;
  }

  if ("nullValue" in value) {
    return null;
  }

  if ("timestampValue" in value) {
    return value.timestampValue;
  }

  if ("arrayValue" in value) {
    return (
      value.arrayValue?.values || []
    ).map(chatMediaDecodeValue);
  }

  if ("mapValue" in value) {
    const result = {};

    Object.entries(
      value.mapValue?.fields || {}
    ).forEach(([key, item]) => {
      result[key] = chatMediaDecodeValue(item);
    });

    return result;
  }

  return null;
}


// Tạo đường dẫn Firestore theo loại phòng.
function chatMediaGetDocumentPath(type, roomId, messageId) {
  if (type === "general") {
    return `chatMessages/${encodeURIComponent(messageId)}`;
  }

  return (
    `privateChats/${encodeURIComponent(roomId)}` +
    `/messages/${encodeURIComponent(messageId)}`
  );
}


// Kiểm tra phòng và quyền truy cập Chat.
async function chatMediaVerifyRoom(user, type, roomId, env) {
  if (
    type !== "general" &&
    type !== "private"
  ) {
    throw new Error("CHAT_MEDIA_ROOM_TYPE_INVALID");
  }

  if (
    typeof roomId !== "string" ||
    !roomId ||
    roomId.length > 300
  ) {
    throw new Error("CHAT_MEDIA_ROOM_ID_INVALID");
  }

  if (type === "general") {
    if (roomId !== "general") {
      throw new Error("CHAT_MEDIA_GENERAL_ROOM_INVALID");
    }

    return true;
  }

  // verifyChatPrivateRoom trả về object success.
  const roomAccess = await verifyChatPrivateRoom(
    env,
    user.uid,
    roomId
  );

  if (!roomAccess?.success) {
    throw new Error("CHAT_MEDIA_PRIVATE_ROOM_FORBIDDEN");
  }

  return true;
}


// Lấy nickname và avatar từ hồ sơ Chat hiện tại.
async function chatMediaGetSenderProfile(user, env) {
  let chatProfile = {};

  try {
    const profileResult = await firebaseRequest(
      env,
      "rtdb",
      `chatProfiles/${encodeURIComponent(user.uid)}`,
      { method: "GET" }
    );

    if (profileResult.success && profileResult.data) {
      chatProfile = profileResult.data;
    }
  } catch (error) {
    console.warn(
      "[Chat Media] Không đọc được chatProfiles:",
      error.message
    );
  }

  const accountProfile = user.profile || {};

  const senderName =
    chatProfile.nickname ||
    chatProfile.displayName ||
    accountProfile.chatProfile?.displayName ||
    accountProfile.displayName ||
    accountProfile.fullName ||
    accountProfile.name ||
    user.email?.split("@")[0] ||
    "Thành viên";

  const avatarUrl =
    chatProfile.avatarUrl ||
    accountProfile.chatProfile?.avatarUrl ||
    accountProfile.avatarUrl ||
    accountProfile.photoURL ||
    "";

  return {
    senderName: String(senderName).slice(0, 100),
    avatarUrl: String(avatarUrl).slice(0, 2048)
  };
}


/* =========================================================
   Kiểm tra và chuẩn hóa metadata media gửi lên.
   Hỗ trợ:
   - Media mới không mã hóa.
   - Media cũ mã hóa theo Media V1.
========================================================= */
function chatMediaValidateMetadata(media) {
  if (!media || typeof media !== "object") {
    throw new Error("CHAT_MEDIA_METADATA_INVALID");
  }

  const allowedCategories = ["image", "video", "file"];

  if (!allowedCategories.includes(media.category)) {
    throw new Error("CHAT_MEDIA_CATEGORY_INVALID");
  }

  if (media.page !== "chat") {
    throw new Error("CHAT_MEDIA_PAGE_INVALID");
  }

  if (
    typeof media.publicId !== "string" ||
    !media.publicId ||
    media.publicId.length > 500 ||
    typeof media.secureUrl !== "string" ||
    !media.secureUrl ||
    media.secureUrl.length > 2048
  ) {
    throw new Error("CHAT_MEDIA_ASSET_INVALID");
  }

  const expectedResourceTypes = {
    image: "image",
    video: "video",
    file: "raw"
  };

  const encrypted = media.encrypted === true;

  // Media mã hóa V1 luôn nằm trong Cloudinary RAW.
  const expectedResourceType = encrypted
    ? "raw"
    : expectedResourceTypes[media.category];

  if (media.resourceType !== expectedResourceType) {
    throw new Error("CHAT_MEDIA_RESOURCE_TYPE_INVALID");
  }

  const normalized = {
    category: media.category,
    page: "chat",
    originalFilename: String(
      media.originalFilename || ""
    ).slice(0, 255),
    mimeType: String(
      media.mimeType || "application/octet-stream"
    ).slice(0, 150),
    bytes: Math.max(0, Number(media.bytes) || 0),
    originalBytes: Math.max(
      0,
      Number(media.originalBytes) || 0
    ),
    compressed: media.compressed === true,
    reductionPercent: Math.max(
      0,
      Math.min(100, Number(media.reductionPercent) || 0)
    ),
    secureUrl: media.secureUrl,
    publicId: media.publicId,
    resourceType: expectedResourceType,
    format: String(media.format || "").slice(0, 50),
    encrypted
  };

  // -------------------------------------------------------
  // Nhánh media mới: không mã hóa, không cần Vault.
  // -------------------------------------------------------
  if (!encrypted) {
    if (media.encryption != null) {
      throw new Error("CHAT_MEDIA_UNEXPECTED_ENCRYPTION");
    }

    return normalized;
  }

  // -------------------------------------------------------
  // Nhánh tương thích media V1 cũ.
  // -------------------------------------------------------
  const encryption = media.encryption;

  if (
    !encryption ||
    encryption.version !== 1 ||
    encryption.algorithm !== "AES-256-GCM" ||
    encryption.keyDerivation !== "HKDF-SHA-256" ||
    typeof encryption.salt !== "string" ||
    typeof encryption.iv !== "string" ||
    typeof encryption.mediaId !== "string" ||
    !encryption.mediaId ||
    typeof encryption.mimeType !== "string" ||
    typeof encryption.originalFilename !== "string"
  ) {
    throw new Error("CHAT_MEDIA_ENCRYPTION_METADATA_INVALID");
  }

  if (
    encryption.salt.length > 128 ||
    encryption.iv.length > 64 ||
    encryption.mediaId.length > 128 ||
    encryption.mimeType.length > 150 ||
    encryption.originalFilename.length > 255
  ) {
    throw new Error("CHAT_MEDIA_ENCRYPTION_METADATA_TOO_LARGE");
  }

  normalized.encryption = {
    version: 1,
    algorithm: "AES-256-GCM",
    keyDerivation: "HKDF-SHA-256",
    salt: encryption.salt,
    iv: encryption.iv,
    mediaId: encryption.mediaId,
    mimeType: encryption.mimeType,
    originalFilename: encryption.originalFilename
  };

  // Media V1 lấy thông tin tên tệp và MIME từ metadata mã hóa.
  normalized.originalFilename =
    normalized.originalFilename ||
    encryption.originalFilename;

  normalized.mimeType =
    normalized.mimeType === "application/octet-stream"
      ? encryption.mimeType
      : normalized.mimeType;

  return normalized;
}



/* =========================================================
   CHAT MEDIA - SEND MESSAGE
   - Xác minh Firebase ID Token.
   - Xác minh quyền Chat và phòng.
   - Xác minh asset Cloudinary thuộc người gửi.
   - Ghi tin nhắn và metadata vào Firestore.
========================================================= */

async function handleChatMediaSendMessage(request, env) {
  try {
    const authResult = await getChatVerifiedUser(request, env);

    if (!authResult?.success || !authResult.user) {
      return jsonResponse({
        success: false,
        message: "Tài khoản không có quyền sử dụng Chat."
      }, 403);
    }

    const user = authResult.user;

    let body;

    try {
      body = await request.json();
    } catch {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_INPUT_INVALID",
        message: "Dữ liệu gửi lên không hợp lệ."
      }, 400);
    }

    const type = body.type;
    const roomId = body.roomId;
    const messageText = String(body.text || "").trim();

    if (messageText.length > 10000) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_TEXT_TOO_LONG",
        message: "Nội dung tin nhắn quá dài."
      }, 400);
    }

    if (
      !Array.isArray(body.media) ||
      body.media.length !== 1
    ) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_ATTACHMENT_INVALID",
        message: "Mỗi tin nhắn hiện chỉ hỗ trợ một tệp đính kèm."
      }, 400);
    }

    await chatMediaVerifyRoom(
      user,
      type,
      roomId,
      env
    );

    const media = chatMediaValidateMetadata(
      body.media[0]
    );

    /* Xác minh asset trên Cloudinary bằng UID
   lấy từ Firebase ID Token, không lấy UID từ client. */
const verifiedMedia =
  await verifySmartbookCloudinaryAsset({
    publicId: media.publicId,
    secureUrl: media.secureUrl,
    category: media.category,
    page: "chat",
    uid: user.uid,
    encrypted: media.encrypted,
    env
  });

if (
  !verifiedMedia?.success ||
  verifiedMedia.resourceType !== media.resourceType ||
  verifiedMedia.encrypted !== media.encrypted
) {
  return jsonResponse({
    success: false,
    error: "CHAT_MEDIA_ASSET_VERIFICATION_FAILED",
    message: "Tệp đính kèm chưa được xác minh."
  }, 403);
}

if (
  verifiedMedia.publicId !== media.publicId ||
  verifiedMedia.secureUrl !== media.secureUrl
) {
  throw new Error("CHAT_MEDIA_ASSET_MISMATCH");
}

/* Chỉ sử dụng thông tin tài nguyên đã được Cloudinary xác minh. */
media.publicId = verifiedMedia.publicId;
media.secureUrl = verifiedMedia.secureUrl;
media.resourceType = verifiedMedia.resourceType;
media.bytes = verifiedMedia.bytes;
media.format = verifiedMedia.format || media.format;

    const senderProfile = await chatMediaGetSenderProfile(
      user,
      env
    );

    // Chỉ nhận những trường Reply được phép lưu.
    let replyTo = null;

    if (body.replyTo && typeof body.replyTo === "object") {
      replyTo = {
        messageId: String(
          body.replyTo.messageId || ""
        ).slice(0, 256),
        senderName: String(
          body.replyTo.senderName || "Thành viên"
        ).slice(0, 100),
        text: String(
          body.replyTo.text || ""
        ).slice(0, 1000)
      };
    }

    const messageId = crypto.randomUUID();

    const createdAt = new Date().toISOString();

    const messageFields = {
      senderId: { stringValue: user.uid },
      senderName: {
        stringValue: senderProfile.senderName
      },
      avatar: {
        stringValue: senderProfile.avatarUrl
      },
      avatarUrl: {
        stringValue: senderProfile.avatarUrl
      },
      text: {
        stringValue: messageText
      },
      createdAt: {
        timestampValue: createdAt
      },
      recalled: {
        booleanValue: false
      },
      likedBy: {
        arrayValue: { values: [] }
      },
      replyTo: chatMediaEncodeValue(replyTo),
      media: {
        arrayValue: {
          values: [
            chatMediaEncodeValue(media)
          ]
        }
      }
    };

    const documentPath = chatMediaGetDocumentPath(
      type,
      roomId,
      messageId
    );

    const saved = await firebaseRequest(
      env,
      "firestore",
      documentPath,
      {
        method: "PATCH",
        body: {
          fields: messageFields
        }
      }
    );

    if (!saved.success) {
      console.error(
        "[Chat Media] Firestore write failed:",
        saved.status,
        saved.data
      );

      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_FIRESTORE_WRITE_FAILED",
        message: "Không thể lưu tin nhắn media.",
        firestoreStatus: saved.status
      }, 502);
    }

    return jsonResponse({
      success: true,
      messageId,
      message: "Đã gửi tin nhắn media."
    });

  } catch (error) {
    console.error(
      "[Chat Media] Send error:",
      error?.message || error
    );

    const code = error?.message || "CHAT_MEDIA_SEND_FAILED";

    const status =
  code.includes("FORBIDDEN") ||
  code.includes("DENIED") ||
  code.includes("OWNERSHIP") ||
  code === "CHAT_MEDIA_ASSET_MISMATCH"
    ? 403
    : 400;
    return jsonResponse({
      success: false,
      error: code,
      message: "Không thể gửi media vào phòng Chat."
    }, status);
  }
}


/* =========================================================
   CHAT MEDIA - RECALL MESSAGE
   - Xác minh người gửi hoặc Admin.
   - Đọc metadata media từ Firestore.
   - Xóa đúng asset thuộc người gửi.
   - Thu hồi tin nhắn sau khi xử lý media.
   - Hỗ trợ thử lại nếu asset đã xóa nhưng Firestore
     chưa cập nhật được ở lần trước.
========================================================= */

async function handleChatMediaRecallMessage(request, env) {
  try {
    const authResult = await getChatVerifiedUser(request, env);

    if (!authResult?.success || !authResult.user) {
      return jsonResponse({
        success: false,
        message: "Tài khoản không có quyền sử dụng Chat."
      }, 403);
    }

    const user = authResult.user;

    let body;

    try {
      body = await request.json();
    } catch {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_RECALL_INPUT_INVALID",
        message: "Dữ liệu thu hồi không hợp lệ."
      }, 400);
    }

    const { type, roomId, messageId } = body;

    if (
      typeof messageId !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(messageId)
    ) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_MESSAGE_ID_INVALID",
        message: "ID tin nhắn không hợp lệ."
      }, 400);
    }

    await chatMediaVerifyRoom(
      user,
      type,
      roomId,
      env
    );

    const documentPath = chatMediaGetDocumentPath(
      type,
      roomId,
      messageId
    );

    // Đọc chính tài liệu tin nhắn từ Firestore.
    const current = await firebaseRequest(
      env,
      "firestore",
      documentPath,
      { method: "GET" }
    );

    if (!current.success || !current.data?.fields) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_MESSAGE_NOT_FOUND",
        message: "Không tìm thấy tin nhắn cần thu hồi.",
        firestoreStatus: current.status
      }, current.status === 404 ? 404 : 502);
    }

    const fields = current.data.fields;

    const senderId =
      fields.senderId?.stringValue || "";

    const recalled =
      fields.recalled?.booleanValue === true;

    const canRecall =
      senderId === user.uid ||
      user.isAdmin === true ||
      user.role === "admin";

    if (!senderId || !canRecall) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_RECALL_FORBIDDEN",
        message: "Anh không có quyền thu hồi tin nhắn này."
      }, 403);
    }

    // Đọc media từ Firestore, không lấy danh sách asset
    // từ request của trình duyệt.
    const mediaItems = chatMediaDecodeValue(
      fields.media
    );

    const mediaList = Array.isArray(mediaItems)
      ? mediaItems
      : [];

    // Đã thu hồi và không còn media: thao tác idempotent.
    if (recalled && mediaList.length === 0) {
      return jsonResponse({
        success: true,
        alreadyRecalled: true,
        message: "Tin nhắn đã được thu hồi."
      });
    }

    // Xóa từng asset đã được lưu trong chính tin nhắn.
    /* Xóa từng asset đã được lưu trong chính tin nhắn. */
for (const media of mediaList) {
  if (
    !media ||
    media.page !== "chat" ||
    !["image", "video", "file"].includes(media.category) ||
    typeof media.publicId !== "string" ||
    !media.publicId ||
    typeof media.secureUrl !== "string" ||
    !media.secureUrl ||
    typeof media.encrypted !== "boolean"
  ) {
    throw new Error("CHAT_MEDIA_STORED_METADATA_INVALID");
  }

  // Media V1 mã hóa dùng RAW.
  // Media mới không mã hóa dùng resourceType theo category.
  const expectedResourceType = media.encrypted
    ? "raw"
    : ({
        image: "image",
        video: "video",
        file: "raw"
      })[media.category];

  if (media.resourceType !== expectedResourceType) {
    throw new Error("CHAT_MEDIA_STORED_RESOURCE_TYPE_INVALID");
  }

  try {
    /* UID lấy từ chính tin nhắn Firestore,
       tuyệt đối không nhận UID từ trình duyệt. */
    const deletion = await deleteSmartbookCloudinaryAsset({
      publicId: media.publicId,
      secureUrl: media.secureUrl,
      category: media.category,
      page: "chat",
      uid: senderId,
      encrypted: media.encrypted,
      env
    });

    if (
      deletion?.success !== true ||
      deletion?.deleted !== true
    ) {
      throw new Error("CHAT_MEDIA_CLOUDINARY_DELETE_FAILED");
    }

  } catch (deleteError) {
    // Hỗ trợ thử lại nếu Cloudinary đã xóa thành công
    // nhưng Firestore chưa cập nhật trạng thái thu hồi.
    const code = deleteError?.message || "";

    if (
      code !== "MEDIA_NOT_FOUND" &&
      code !== "NOT_FOUND"
    ) {
      throw deleteError;
    }
  }
}

    // Chỉ cập nhật trạng thái thu hồi sau khi xử lý xong media.
    const recalledAt = new Date().toISOString();

    const updateFields = {
      text: {
        stringValue: "Tin nhắn đã được thu hồi"
      },
      recalled: {
        booleanValue: true
      },
      recalledAt: {
        timestampValue: recalledAt
      },
      recalledBy: {
        stringValue: user.uid
      },
      media: {
        arrayValue: {
          values: []
        }
      }
    };

    // updateMask bảo toàn senderId, avatar, createdAt,
    // likedBy và replyTo của tài liệu hiện có.
    const updateMask = [
      "text",
      "recalled",
      "recalledAt",
      "recalledBy",
      "media"
    ]
      .map(field =>
        `updateMask.fieldPaths=${encodeURIComponent(field)}`
      )
      .join("&");

    const updated = await firebaseRequest(
      env,
      "firestore",
      `${documentPath}?${updateMask}`,
      {
        method: "PATCH",
        body: {
          fields: updateFields
        }
      }
    );

    if (!updated.success) {
      console.error(
        "[Chat Media] Recall Firestore update failed:",
        updated.status,
        updated.data
      );

      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_RECALL_FIRESTORE_FAILED",
        message: "Media đã được xử lý nhưng chưa cập nhật được trạng thái thu hồi.",
        firestoreStatus: updated.status
      }, 502);
    }

    return jsonResponse({
      success: true,
      recalled: true,
      mediaDeleted: mediaList.length,
      message: "Đã thu hồi tin nhắn."
    });

  } catch (error) {
    console.error(
      "[Chat Media] Recall error:",
      error?.message || error
    );

    const code =
      error?.message || "CHAT_MEDIA_RECALL_FAILED";

    const status =
      code.includes("FORBIDDEN") ||
      code.includes("DENIED") ||
      code.includes("OWNERSHIP")
        ? 403
        : 400;

    return jsonResponse({
      success: false,
      error: code,
      message: "Không thể thu hồi tin nhắn."
    }, status);
  }
}


// =========================================================
// SMARTBOOK CALL ENGINE - GROUP / VOICE / VIDEO (JaaS)
// Session state is stored in Firebase Realtime Database.
// =========================================================

const CALL_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
// Giữ bản ghi phiên đã kết thúc thêm 24 giờ để hỗ trợ kiểm tra sự cố,
// sau đó xóa hẳn khỏi RTDB. Phiên đang hoạt động quá TTL cũng được dọn.
const CALL_SESSION_TERMINAL_RETENTION_MS = 24 * 60 * 60 * 1000;
const CALL_SESSION_CLEANUP_BATCH = 200;

function callSessionNeedsCleanup(session, now = Date.now()) {
  if (!session || typeof session !== "object") return false;

  if (["closed", "ended"].includes(session.status)) {
    const terminalAt = Number(
      session.closedAt || session.endedAt || session.updatedAt || 0
    );
    return terminalAt > 0 && now - terminalAt >= CALL_SESSION_TERMINAL_RETENTION_MS;
  }

  const createdAt = Number(session.createdAt || 0);
  return createdAt > 0 && now - createdAt >= CALL_SESSION_TTL_MS;
}

// Dọn riêng node callSessions; không đụng đến tin nhắn, hồ sơ hay dữ liệu Chat.
// Mỗi bản ghi được đọc lại kèm ETag trước khi DELETE để tránh xóa nhầm phiên
// vừa được cập nhật đồng thời.
async function callCleanupStaleSessions(env) {
  const root = await firebaseRequest(env, "rtdb", "callSessions", {
    method: "GET"
  });
  if (!root.success || !root.data || typeof root.data !== "object") {
    return { success: root.success, deleted: 0 };
  }

  const now = Date.now();
  const candidates = Object.entries(root.data)
    .filter(([, session]) => callSessionNeedsCleanup(session, now))
    .slice(0, CALL_SESSION_CLEANUP_BATCH);

  let deleted = 0;
  for (const [sessionId] of candidates) {
    try {
      const latest = await callReadSession(env, sessionId);
      if (!latest.success || !latest.data || !latest.etag) continue;
      if (!callSessionNeedsCleanup(latest.data, Date.now())) continue;

      const result = await firebaseRequest(
        env,
        "rtdb",
        `callSessions/${sessionId}`,
        {
          method: "DELETE",
          headers: { "If-Match": latest.etag }
        }
      );

      if (result.success) deleted++;
      // HTTP 412 nghĩa là phiên vừa thay đổi; giữ lại để lần dọn sau kiểm tra.
    } catch (error) {
      console.warn("[Call Engine] Không dọn được phiên cũ:", sessionId, error?.message || error);
    }
  }

  if (deleted) {
    console.log(`[Call Engine] Đã dọn ${deleted} phiên gọi/họp cũ.`);
  }
  return { success: true, deleted, checked: candidates.length };
}

async function callReadSession(env, sessionId) {
  if (!/^[A-Za-z0-9_-]{20,80}$/.test(String(sessionId || ""))) {
    return { success: false, status: 400, message: "Mã phiên không hợp lệ." };
  }
  return firebaseRequest(env, "rtdb", `callSessions/${sessionId}`, {
    method: "GET",
    headers: { "X-Firebase-ETag": "true" }
  });
}

async function callWriteSession(env, sessionId, session, etag = null, isCreate = false) {
  // Các cập nhật phiên hiện hữu bắt buộc dùng ETag để tránh ghi đè
  // thay đổi đồng thời từ một thành viên khác.
  if (!isCreate && !etag) {
    return { success: false, status: 428, data: null };
  }
  return firebaseRequest(env, "rtdb", `callSessions/${sessionId}`, {
    method: "PUT",
    body: session,
    headers: etag ? { "If-Match": etag } : {}
  });
}

async function callReadMember(env, uid) {
  const result = await firebaseRequest(env, "firestore", `users/${encodeURIComponent(uid)}`);
  if (!result.success) return null;
  const fields = result.data?.fields || {};
  const profile = Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, chatDecodeFirestoreValue(v)]));
  const role = String(profile.role || "user").toLowerCase();
  if (profile.status !== "approved" || (role !== "admin" && profile.permissions?.chat !== true)) return null;
  return {
    uid,
    email: profile.email || "",
    name: profile.displayName || profile.fullName || profile.name || profile.nickname || "Smartbook User"
  };
}

function callJsonBody(request) {
  return request.json().catch(() => null);
}

function callSessionActive(session) {
  return !!session && ["ringing", "open"].includes(session.status) &&
    Date.now() - Number(session.createdAt || 0) < CALL_SESSION_TTL_MS;
}

function callIsMember(session, uid) {
  return !!session && (
    session.hostUid === uid ||
    session.participants?.[uid]?.status === "joined"
  );
}

async function handleCallCreate(request, env) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const body = await callJsonBody(request);
  if (!body) return jsonResponse({ success: false, message: "Dữ liệu gửi lên không hợp lệ." }, 400);

  const type = String(body.type || "");
  if (!["group", "voice", "video"].includes(type)) {
    return jsonResponse({ success: false, message: "Loại cuộc gọi không hợp lệ." }, 400);
  }
  const rawInvitees = Array.isArray(body.invitees) ? body.invitees : (body.inviteeUid ? [body.inviteeUid] : []);
  const inviteeUids = [...new Set(rawInvitees.map(x => String(x || "").trim()).filter(x => x && x !== auth.user.uid))];
  if ((type === "voice" || type === "video") && inviteeUids.length !== 1) {
    return jsonResponse({ success: false, message: "Cuộc gọi cá nhân phải có đúng một người nhận." }, 400);
  }
  if (type === "group" && inviteeUids.length < 1) {
    return jsonResponse({ success: false, message: "Phòng nhóm cần ít nhất một thành viên được mời." }, 400);
  }
  if (inviteeUids.length > 50) return jsonResponse({ success: false, message: "Mỗi phòng chỉ được mời tối đa 50 thành viên một lần." }, 400);

  const invitees = {};
  for (const uid of inviteeUids) {
    const member = await callReadMember(env, uid);
    if (!member) return jsonResponse({ success: false, error: "INVITEE_NOT_ELIGIBLE", message: "Một hoặc nhiều thành viên không còn quyền Chat hoặc chưa được duyệt." }, 403);
    invitees[uid] = { status: "invited", invitedAt: Date.now(), name: member.name };
  }

  const now = Date.now();
  const sessionId = crypto.randomUUID().replace(/-/g, "");
  const roomName = `sb-${sessionId}`;
  const hostName = auth.user.profile.displayName || auth.user.profile.fullName || auth.user.profile.name || auth.user.email || "Smartbook User";
  const session = {
    sessionId, type, roomName, hostUid: auth.user.uid, hostName,
    status: "ringing", createdAt: now, updatedAt: now,
    invitedMembers: invitees,
    participants: { [auth.user.uid]: { status: "joined", joinedAt: now, name: hostName } }
  };
  const saved = await callWriteSession(env, sessionId, session, null, true);
  if (!saved.success) return jsonResponse({ success: false, message: "Không thể tạo phiên gọi." }, 502);
  return jsonResponse({ success: true, sessionId, type, status: session.status, invitedCount: inviteeUids.length });
}

async function handleCallInvite(request, env) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const body = await callJsonBody(request);
  const read = await callReadSession(env, body?.sessionId);
  if (!read.success || !read.data) return jsonResponse({ success: false, message: "Không tìm thấy phòng gọi." }, 404);
  const session = read.data;
  if (session.hostUid !== auth.user.uid || session.type !== "group" || !callSessionActive(session)) return jsonResponse({ success: false, message: "Chỉ chủ phòng nhóm đang hoạt động mới được mời thành viên." }, 403);
  const uids = [...new Set((Array.isArray(body.invitees) ? body.invitees : []).map(x => String(x || "").trim()).filter(x => x && x !== auth.user.uid))];
  if (!uids.length || uids.length > 50) return jsonResponse({ success: false, message: "Danh sách mời không hợp lệ." }, 400);
  for (const uid of uids) {
    const member = await callReadMember(env, uid);
    if (!member) return jsonResponse({ success: false, error: "INVITEE_NOT_ELIGIBLE", message: "Một hoặc nhiều thành viên không còn quyền Chat hoặc chưa được duyệt." }, 403);
    session.invitedMembers ||= {};
    if (session.invitedMembers[uid]?.status !== "accepted") session.invitedMembers[uid] = { status: "invited", invitedAt: Date.now(), name: member.name };
  }
  session.updatedAt = Date.now();
  const saved = await callWriteSession(env, body.sessionId, session, read.etag);
  return jsonResponse({ success: saved.success, error: saved.status === 412 ? "CALL_SESSION_CONFLICT" : undefined, message: saved.success ? "Đã gửi lời mời." : saved.status === 412 ? "Phiên gọi vừa thay đổi. Vui lòng tải lại rồi thử lại." : "Không thể cập nhật lời mời." }, saved.success ? 200 : saved.status === 412 ? 409 : 502);
}

async function handleCallRespond(request, env, forcedDecision = null) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const body = await callJsonBody(request);
  const decision = forcedDecision || body?.decision;
  if (!["accepted", "declined"].includes(decision)) return jsonResponse({ success: false, message: "Lựa chọn phản hồi lời mời không hợp lệ." }, 400);
  const read = await callReadSession(env, body?.sessionId);
  if (!read.success || !read.data) return jsonResponse({ success: false, message: "Không tìm thấy lời mời." }, 404);
  const session = read.data;
  const invitation = session.invitedMembers?.[auth.user.uid];
  if (!invitation || invitation.status !== "invited" || !callSessionActive(session)) return jsonResponse({ success: false, message: "Lời mời không còn hiệu lực." }, 403);
  const member = await callReadMember(env, auth.user.uid);
  if (!member) return jsonResponse({ success: false, message: "Tài khoản không còn quyền Chat." }, 403);
  invitation.status = decision;
  invitation.respondedAt = Date.now();
  if (decision === "accepted") {
    session.participants ||= {};
    session.participants[auth.user.uid] = { status: "joined", joinedAt: Date.now(), name: member.name };
    session.status = "open";
  } else {
    const invitations = Object.values(session.invitedMembers || {});
    const hasPendingInvite = invitations.some(item => item?.status === "invited");
    const hasAcceptedInvite = invitations.some(item => item?.status === "accepted");
    if (!hasPendingInvite && !hasAcceptedInvite) {
      session.status = "ended";
      session.endedAt = Date.now();
    }
  }
  session.updatedAt = Date.now();
  const saved = await callWriteSession(env, body.sessionId, session, read.etag);
  return jsonResponse({ success: saved.success, error: saved.status === 412 ? "CALL_SESSION_CONFLICT" : undefined, status: decision }, saved.success ? 200 : saved.status === 412 ? 409 : 502);
}

async function handleCallJoin(request, env) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const body = await callJsonBody(request);
  const read = await callReadSession(env, body?.sessionId);
  if (!read.success || !read.data) return jsonResponse({ success: false, message: "Không tìm thấy phòng gọi." }, 404);
  const session = read.data;
  if (!callSessionActive(session) || !callIsMember(session, auth.user.uid)) return jsonResponse({ success: false, error: "CALL_ACCESS_DENIED", message: "Phòng đã đóng hoặc anh/chị không có quyền tham gia." }, 403);
  const member = await callReadMember(env, auth.user.uid);
  if (!member) return jsonResponse({ success: false, message: "Tài khoản không còn quyền Chat." }, 403);
  const appId = env.JAAS_APP_ID;
  const apiKeyId = env.JAAS_API_KEY_ID;
  const privateKeyPem = await getJaasPrivateKey(env);
  if (typeof appId !== "string" || !appId.trim() || typeof apiKeyId !== "string" || !apiKeyId.trim() || typeof privateKeyPem !== "string" || !privateKeyPem.trim()) {
    return jsonResponse({ success: false, error: "JAAS_CONFIG_MISSING", message: "Worker chưa được cấu hình đầy đủ JaaS." }, 500);
  }
  const token = await createJaasMeetingToken({ appId: appId.trim(), apiKeyId: apiKeyId.trim(), privateKeyPem, uid: auth.user.uid, email: member.email, displayName: member.name, roomName: session.roomName });
  return jsonResponse({ success: true, token, appId: appId.trim(), roomName: session.roomName, sessionId: session.sessionId, type: session.type, expiresIn: 600, user: { uid: auth.user.uid, name: member.name } });
}

async function handleCallLeave(request, env, closeSession = false) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const body = await callJsonBody(request);
  const read = await callReadSession(env, body?.sessionId);
  if (!read.success || !read.data) return jsonResponse({ success: false, message: "Không tìm thấy phiên gọi." }, 404);
  const session = read.data;
  const uid = auth.user.uid;
  if (closeSession) {
    if (session.hostUid !== uid || session.type !== "group") return jsonResponse({ success: false, message: "Chỉ chủ phòng nhóm mới được đóng phòng." }, 403);
    if (["closed", "ended"].includes(session.status)) return jsonResponse({ success: true, status: session.status });
    session.status = "closed";
    session.closedAt = Date.now();
  } else {
    if (!callIsMember(session, uid)) return jsonResponse({ success: false, message: "Không có quyền trong phiên gọi." }, 403);
    if (session.type === "voice" || session.type === "video") {
      session.status = "ended";
      session.endedAt = Date.now();
    } else if (session.participants?.[uid]) {
      session.participants[uid].status = "left";
      session.participants[uid].leftAt = Date.now();
    }
  }
  session.updatedAt = Date.now();
  const saved = await callWriteSession(env, body.sessionId, session, read.etag);
  return jsonResponse({ success: saved.success, error: saved.status === 412 ? "CALL_SESSION_CONFLICT" : undefined, status: session.status }, saved.success ? 200 : saved.status === 412 ? 409 : 502);
}

async function handleCallSession(request, env) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const sessionId = new URL(request.url).searchParams.get("sessionId");
  const read = await callReadSession(env, sessionId);
  if (!read.success || !read.data) return jsonResponse({ success: false, message: "Không tìm thấy phiên gọi." }, 404);
  if (!callIsMember(read.data, auth.user.uid) && read.data.invitedMembers?.[auth.user.uid]?.status !== "invited") return jsonResponse({ success: false, message: "Không có quyền xem phiên gọi." }, 403);

  let session = read.data;
  if (!callSessionActive(session) && !["closed", "ended"].includes(session.status)) {
    session = { ...session, status: "ended", endedAt: Date.now(), updatedAt: Date.now() };
    // Ghi trạng thái hết hạn bằng ETag; nếu có cập nhật đồng thời thì không ghi đè.
    await callWriteSession(env, sessionId, session, read.etag);
  }
  return jsonResponse({ success: true, session });
}

async function handleCallIncoming(request, env) {
  const auth = await getChatVerifiedUser(request, env);
  if (!auth.success) return jsonResponse({ success: false, message: auth.message }, auth.status || 403);
  const result = await firebaseRequest(env, "rtdb", "callSessions", { method: "GET" });
  if (!result.success) return jsonResponse({ success: false, message: "Không thể tải lời mời." }, 502);
  const now = Date.now();
  const sessions = Object.values(result.data || {})
    .filter(s => s && s.invitedMembers?.[auth.user.uid]?.status === "invited" && ["ringing", "open"].includes(s.status) && now - Number(s.createdAt || 0) < CALL_SESSION_TTL_MS)
    .map(s => ({
      sessionId: s.sessionId,
      type: s.type,
      status: s.status,
      hostUid: s.hostUid,
      hostName: s.hostName || "Smartbook User",
      createdAt: s.createdAt
    }));
  return jsonResponse({ success: true, sessions });
}



// =========================================================
// SMARTBOOK EXPLORE - FIRESTORE CONTENT API
// Quyền infor cho phép thành viên tự sáng tạo nội dung.
// Mỗi bản ghi gắn ownerUid; chỉ chủ sở hữu được sửa/xóa.
// Admin hệ thống không có API can thiệp nội dung thành viên.
// =========================================================

function exploreNewId() {
  return crypto.randomUUID().replace(/-/g, "");
}

function exploreReadPayload(document) {
  const raw = document?.fields?.payload?.stringValue;
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

function exploreFirestoreFields(payload, ownerUid, createdAt, updatedAt) {
  return {
    ownerUid: { stringValue: ownerUid },
    createdAt: { stringValue: createdAt },
    updatedAt: { stringValue: updatedAt },
    payload: { stringValue: JSON.stringify(payload) }
  };
}

async function exploreListDocuments(env, collection) {
  const result = await firebaseRequest(
    env,
    "firestore",
    `${collection}?pageSize=300`,
    { method: "GET" }
  );
  if (!result.success) {
    throw new Error("EXPLORE_DATABASE_READ_FAILED");
  }
  return Array.isArray(result.data?.documents)
    ? result.data.documents
    : [];
}

async function exploreGetDocument(env, collection, id) {
  const result = await firebaseRequest(
    env,
    "firestore",
    `${collection}/${encodeURIComponent(id)}`,
    { method: "GET" }
  );
  if (result.success) return result.data;
  if (result.status === 404) return null;
  throw new Error("EXPLORE_DATABASE_READ_FAILED");
}

async function exploreCreateDocument(env, collection, id, payload, ownerUid) {
  const now = new Date().toISOString();
  const result = await firebaseRequest(
    env,
    "firestore",
    `${collection}/${encodeURIComponent(id)}?currentDocument.exists=false`,
    {
      method: "PATCH",
      body: {
        fields: exploreFirestoreFields(payload, ownerUid, now, now)
      }
    }
  );
  if (!result.success) throw new Error("EXPLORE_DATABASE_WRITE_FAILED");
  return { id, ...payload, ownerUid, createdAt: now, updatedAt: now };
}

async function exploreUpdateDocument(env, collection, id, payload, ownerUid, createdAt) {
  const now = new Date().toISOString();
  const result = await firebaseRequest(
    env,
    "firestore",
    `${collection}/${encodeURIComponent(id)}?updateMask.fieldPaths=ownerUid&updateMask.fieldPaths=createdAt&updateMask.fieldPaths=updatedAt&updateMask.fieldPaths=payload`,
    {
      method: "PATCH",
      body: {
        fields: exploreFirestoreFields(payload, ownerUid, createdAt || now, now)
      }
    }
  );
  if (!result.success) throw new Error("EXPLORE_DATABASE_WRITE_FAILED");
  return { id, ...payload, ownerUid, createdAt: createdAt || now, updatedAt: now };
}

async function exploreDeleteDocument(env, collection, id) {
  const result = await firebaseRequest(
    env,
    "firestore",
    `${collection}/${encodeURIComponent(id)}`,
    { method: "DELETE" }
  );
  if (!result.success && result.status !== 404) {
    throw new Error("EXPLORE_DATABASE_DELETE_FAILED");
  }
}

async function requireExploreAccess(request, env) {
  return await requireApprovedUser(request, env, "infor");
}

async function handleExploreFeed(request, env) {
  const access = await requireRootAdmin(request, env);
  if (!access.ok) return access.response;

  try {
    const [documents, interactionDocs] = await Promise.all([
      exploreListDocuments(env, "explorePosts"),
      exploreListDocuments(env, "exploreInteractions")
    ]);

    const likes = new Map();
    for (const doc of interactionDocs) {
      const kind = doc.fields?.kind?.stringValue || "";
      const postId = doc.fields?.postId?.stringValue || "";
      if (kind === "like" && postId) likes.set(postId, (likes.get(postId) || 0) + 1);
    }

    const posts = documents.map(doc => {
      const payload = exploreReadPayload(doc);
      if (!payload) return null;
      const id = doc.name?.split("/").pop();
      const ownerUid = doc.fields?.ownerUid?.stringValue || "";
      const visibility = payload.visibility || "public";
      if (visibility !== "public" && ownerUid !== access.uid) return null;
      return {
        id,
        ...payload,
        ownerUid,
        createdAt: doc.fields?.createdAt?.stringValue || payload.createdAt || "",
        updatedAt: doc.fields?.updatedAt?.stringValue || payload.updatedAt || "",
        likeCount: likes.get(id) || 0
      };
    }).filter(Boolean);

    posts.sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));

    return jsonResponse({
      success: true,
      posts: posts.slice(0, 100),
      total: posts.length
    });
  } catch (error) {
    console.error("[EXPLORE FEED]", error.message);
    return jsonResponse({
      success: false,
      error: error.message || "EXPLORE_FEED_FAILED",
      message: "Không thể tải nội dung Explore."
    }, 502);
  }
}

async function handleExploreCategories(request, env) {
  const access = await requireExploreAccess(request, env);
  if (!access.ok) return access.response;

  try {
    const documents = await exploreListDocuments(env, "exploreCategories");
    const categories = documents.map(doc => {
      const payload = exploreReadPayload(doc);
      if (!payload) return null;
      return {
        id: doc.name?.split("/").pop(),
        ...payload,
        ownerUid: doc.fields?.ownerUid?.stringValue || ""
      };
    }).filter(item => item && (item.visibility === "public" || item.ownerUid === access.uid));

    return jsonResponse({ success: true, categories });
  } catch (error) {
    console.error("[EXPLORE CATEGORIES]", error.message);
    return jsonResponse({
      success: false,
      error: "EXPLORE_CATEGORIES_FAILED",
      message: "Không thể tải danh mục."
    }, 502);
  }
}

async function exploreGetAuthorName(env, uid, fallback = "Smartbook Creator") {
  const result = await firebaseRequest(
    env,
    "firestore",
    `users/${encodeURIComponent(uid)}`,
    { method: "GET" }
  );
  const fields = result.data?.fields || {};
  return (
    fields.displayName?.stringValue ||
    fields.fullName?.stringValue ||
    fields.name?.stringValue ||
    fallback
  );
}

async function handleExploreCreatePost(request, env) {
  const access = await requireExploreAccess(request, env);
  if (!access.ok) return access.response;

  let body;
  try { body = await request.json(); }
  catch { return jsonResponse({ success: false, error: "INVALID_JSON" }, 400); }

  const title = typeof body.title === "string" ? body.title.trim().slice(0, 120) : "";
  const content = typeof body.content === "string" ? body.content.trim().slice(0, 12000) : "";
  const category = typeof body.category === "string" ? body.category.trim().slice(0, 40) : "";
  const type = ["post", "story", "collection"].includes(body.type) ? body.type : "post";
  const visibility = ["public", "private"].includes(body.visibility) ? body.visibility : "public";
  const tags = Array.isArray(body.tags)
    ? body.tags.filter(t => typeof t === "string").map(t => t.trim().replace(/^#/, "").slice(0, 30)).filter(Boolean).slice(0, 12)
    : [];
  const media = Array.isArray(body.media) ? body.media.slice(0, 8) : [];
  let externalUrl = "";
  if (typeof body.externalUrl === "string" && body.externalUrl.trim()) {
    try {
      const parsed = new URL(body.externalUrl.trim());
      if (!["https:", "http:"].includes(parsed.protocol)) throw new Error("INVALID_URL");
      externalUrl = parsed.href.slice(0, 500);
    } catch {
      return jsonResponse({ success: false, error: "EXPLORE_LINK_INVALID", message: "Liên kết ngoài không hợp lệ." }, 400);
    }
  }

  if (!title || !content) {
    return jsonResponse({ success: false, error: "EXPLORE_POST_REQUIRED", message: "Tiêu đề và nội dung không được để trống." }, 400);
  }
  if (visibility === "private" && media.length) {
    return jsonResponse({
      success: false,
      error: "EXPLORE_PRIVATE_MEDIA_UNSUPPORTED",
      message: "Bài viết riêng tư hiện chỉ hỗ trợ nội dung văn bản; media Cloudinary là đường dẫn công khai."
    }, 400);
  }

  try {
    const verifiedMedia = [];
    for (const item of media) {
      if (!item || !["image", "video"].includes(item.category) || item.page !== "infor" || item.encrypted === true) {
        return jsonResponse({ success: false, error: "EXPLORE_MEDIA_INVALID", message: "Media bài viết không hợp lệ." }, 400);
      }
      const verified = await verifySmartbookCloudinaryAsset({
        publicId: item.publicId,
        secureUrl: item.secureUrl || item.url,
        category: item.category,
        page: "infor",
        uid: access.uid,
        encrypted: false,
        env
      });
      verifiedMedia.push({
        category: item.category,
        page: "infor",
        publicId: verified.publicId,
        secureUrl: verified.secureUrl,
        url: verified.secureUrl,
        resourceType: verified.resourceType,
        format: verified.format,
        bytes: verified.bytes,
        width: verified.width,
        height: verified.height,
        encrypted: false,
        verified: true
      });
    }

    const id = exploreNewId();
    const now = new Date().toISOString();
    const authorName = await exploreGetAuthorName(
      env,
      access.uid,
      access.user.email || "Smartbook Creator"
    );
    const payload = {
      title,
      content,
      category,
      type,
      visibility,
      tags,
      media: verifiedMedia,
      externalUrl,
      authorName,
      createdAt: now,
      updatedAt: now
    };
    const post = await exploreCreateDocument(env, "explorePosts", id, payload, access.uid);
    return jsonResponse({ success: true, post, message: "Đã đăng nội dung." }, 201);
  } catch (error) {
    console.error("[EXPLORE CREATE POST]", error.message);
    return jsonResponse({
      success: false,
      error: error.message || "EXPLORE_POST_CREATE_FAILED",
      message: "Không thể đăng nội dung. Vui lòng thử lại."
    }, 502);
  }
}

async function handleExplorePostItem(request, env, postId) {
  const access = await requireExploreAccess(request, env);
  if (!access.ok) return access.response;

  try {
    const document = await exploreGetDocument(env, "explorePosts", postId);
    if (!document) return jsonResponse({ success: false, error: "EXPLORE_POST_NOT_FOUND", message: "Không tìm thấy nội dung." }, 404);

    const ownerUid = document.fields?.ownerUid?.stringValue || "";
    if (ownerUid !== access.uid) {
      return jsonResponse({ success: false, error: "EXPLORE_OWNER_REQUIRED", message: "Chỉ người tạo nội dung mới được chỉnh sửa hoặc xóa." }, 403);
    }

    if (request.method === "DELETE") {
      await exploreDeleteDocument(env, "explorePosts", postId);
      return jsonResponse({ success: true, message: "Đã xóa nội dung." });
    }

    if (request.method === "PATCH") {
      let body;
      try { body = await request.json(); }
      catch { return jsonResponse({ success: false, error: "INVALID_JSON" }, 400); }

      const current = exploreReadPayload(document) || {};
      const next = {
        ...current,
        title: typeof body.title === "string" ? body.title.trim().slice(0, 120) : current.title,
        content: typeof body.content === "string" ? body.content.trim().slice(0, 12000) : current.content,
        category: typeof body.category === "string" ? body.category.trim().slice(0, 40) : current.category,
        type: ["post", "story", "collection"].includes(body.type) ? body.type : current.type,
        visibility: ["public", "private"].includes(body.visibility) ? body.visibility : current.visibility,
        externalUrl: typeof body.externalUrl === "string" ? body.externalUrl.trim().slice(0, 500) : current.externalUrl,
        tags: Array.isArray(body.tags)
          ? body.tags.filter(t => typeof t === "string").map(t => t.trim().replace(/^#/, "").slice(0, 30)).filter(Boolean).slice(0, 12)
          : current.tags,
        updatedAt: new Date().toISOString()
      };
      // Media mới chỉ được gắn sau khi Worker xác minh owner_uid trên Cloudinary.
      if (Array.isArray(body.media) && body.media.length) {
        const verifiedMedia = [];
        for (const item of body.media.slice(0, 8)) {
          if (!item || !["image", "video"].includes(item.category) || item.page !== "infor" || item.encrypted === true) {
            return jsonResponse({ success: false, error: "EXPLORE_MEDIA_INVALID" }, 400);
          }
          const verified = await verifySmartbookCloudinaryAsset({
            publicId: item.publicId,
            secureUrl: item.secureUrl || item.url,
            category: item.category,
            page: "infor",
            uid: access.uid,
            encrypted: false,
            env
          });
          verifiedMedia.push({
            category: item.category, page: "infor",
            publicId: verified.publicId, secureUrl: verified.secureUrl,
            url: verified.secureUrl, resourceType: verified.resourceType,
            format: verified.format, bytes: verified.bytes,
            width: verified.width, height: verified.height,
            encrypted: false, verified: true
          });
        }
        next.media = [...(current.media || []), ...verifiedMedia].slice(0, 8);
      }
      if (next.externalUrl) {
        try {
          const parsedLink = new URL(next.externalUrl);
          if (!["https:", "http:"].includes(parsedLink.protocol)) throw new Error("INVALID_URL");
          next.externalUrl = parsedLink.href;
        } catch {
          return jsonResponse({ success: false, error: "EXPLORE_LINK_INVALID", message: "Liên kết ngoài không hợp lệ." }, 400);
        }
      }
      if (next.visibility === "private" && (next.media || []).length) {
        return jsonResponse({
          success: false,
          error: "EXPLORE_PRIVATE_MEDIA_UNSUPPORTED",
          message: "Không thể chuyển bài có media công khai sang chế độ riêng tư."
        }, 400);
      }
      if (!next.title || !next.content) return jsonResponse({ success: false, error: "EXPLORE_POST_REQUIRED" }, 400);

      const createdAt = document.fields?.createdAt?.stringValue || current.createdAt;
      const post = await exploreUpdateDocument(env, "explorePosts", postId, next, access.uid, createdAt);
      return jsonResponse({ success: true, post });
    }

    return jsonResponse({ success: false, error: "METHOD_NOT_ALLOWED" }, 405);
  } catch (error) {
    console.error("[EXPLORE POST ITEM]", error.message);
    return jsonResponse({ success: false, error: "EXPLORE_POST_OPERATION_FAILED", message: "Không thể thực hiện thao tác." }, 502);
  }
}

async function handleExploreInteractions(request, env) {
  const access = await requireExploreAccess(request, env);

  if (!access.ok) return access.response;

  if (request.method === "GET") {
    const url = new URL(request.url);
    const kind = url.searchParams.get("kind") || "all";
    const postId = url.searchParams.get("postId") || "";

    try {
      if (kind === "comments" && postId) {
        const targetPost = await exploreGetDocument(env, "explorePosts", postId);
        if (!targetPost) return jsonResponse({ success: false, error: "EXPLORE_POST_NOT_FOUND" }, 404);
        const targetOwner = targetPost.fields?.ownerUid?.stringValue || "";
        const targetPayload = exploreReadPayload(targetPost) || {};
        if (targetPayload.visibility !== "public" && targetOwner !== access.uid) {
          return jsonResponse({ success: false, error: "EXPLORE_POST_PRIVATE" }, 403);
        }
      }
      const documents = await exploreListDocuments(env, "exploreInteractions");
      const items = documents.map(doc => {
        const payload = exploreReadPayload(doc) || {};
        return {
          id: doc.name?.split("/").pop(),
          ...payload,
          ownerUid: doc.fields?.ownerUid?.stringValue || "",
          kind: doc.fields?.kind?.stringValue || payload.kind || "",
          postId: doc.fields?.postId?.stringValue || payload.postId || ""
        };
      }).filter(item => {
        if (postId && item.postId !== postId) return false;
        if (kind === "all") return item.ownerUid === access.uid;
        if (kind === "comments") return item.kind === "comment";
        return item.ownerUid === access.uid && item.kind === kind;
      }).sort((a,b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));

      return jsonResponse({ success: true, items: items.slice(0, 300) });
    } catch (error) {
      console.error("[EXPLORE INTERACTIONS READ]", error.message);
      return jsonResponse({ success: false, error: "EXPLORE_INTERACTIONS_READ_FAILED" }, 502);
    }
  }

  if (request.method !== "POST") {
    return jsonResponse({ success: false, error: "METHOD_NOT_ALLOWED" }, 405);
  }

  let body;
  try { body = await request.json(); }
  catch { return jsonResponse({ success: false, error: "INVALID_JSON" }, 400); }

  const kind = body.kind;
  const postId = typeof body.postId === "string" ? body.postId : "";
  if (!["like", "favorite", "history", "comment", "follow"].includes(kind) || !postId) {
    return jsonResponse({ success: false, error: "EXPLORE_INTERACTION_INVALID" }, 400);
  }

  try {
    const postDoc = await exploreGetDocument(env, "explorePosts", postId);
    if (!postDoc) return jsonResponse({ success: false, error: "EXPLORE_POST_NOT_FOUND" }, 404);

    const postOwner = postDoc.fields?.ownerUid?.stringValue || "";
    const postPayload = exploreReadPayload(postDoc) || {};
    if (postPayload.visibility !== "public" && postOwner !== access.uid) {
      return jsonResponse({ success: false, error: "EXPLORE_POST_PRIVATE" }, 403);
    }

    const interactionTarget = kind === "follow" ? postOwner : postId;
    const id = `${access.uid}_${interactionTarget}_${kind}`.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 180);
    const now = new Date().toISOString();

    if (kind === "comment") {
      const text = typeof body.text === "string" ? body.text.trim().slice(0, 1000) : "";
      if (!text) return jsonResponse({ success: false, error: "EXPLORE_COMMENT_EMPTY" }, 400);
      const commentId = exploreNewId();
      const authorName = await exploreGetAuthorName(
        env, access.uid, access.user.email || "Thành viên"
      );
      const payload = {
        kind, postId, text,
        authorName,
        createdAt: now
      };
      await exploreCreateDocument(env, "exploreInteractions", commentId, payload, access.uid);
      return jsonResponse({ success: true, active: true, item: { id: commentId, ...payload } }, 201);
    }

    const existing = await exploreGetDocument(env, "exploreInteractions", id);
    if (kind === "history") {
      const payload = { kind, postId, createdAt: now };
      if (existing) {
        await exploreUpdateDocument(env, "exploreInteractions", id, payload, access.uid, existing.fields?.createdAt?.stringValue || now);
      } else {
        await exploreCreateDocument(env, "exploreInteractions", id, payload, access.uid);
      }
      return jsonResponse({ success: true, active: true });
    }

    if (existing) {
      await exploreDeleteDocument(env, "exploreInteractions", id);
      return jsonResponse({ success: true, active: false });
    }

    const payload = {
      kind, postId,
      targetUid: kind === "follow" ? postOwner : "",
      createdAt: now
    };
    await exploreCreateDocument(env, "exploreInteractions", id, payload, access.uid);
    return jsonResponse({ success: true, active: true }, 201);
  } catch (error) {
    console.error("[EXPLORE INTERACTION]", error.message);
    return jsonResponse({ success: false, error: "EXPLORE_INTERACTION_FAILED", message: "Không thể lưu tương tác." }, 502);
  }
}

async function handleExploreCategoryCreate(request, env) {
  const access = await requireExploreAccess(request, env);
  if (!access.ok) return access.response;

  let body;
  try { body = await request.json(); }
  catch { return jsonResponse({ success: false, error: "INVALID_JSON" }, 400); }

  const name = typeof body.name === "string" ? body.name.trim().slice(0, 40) : "";
  if (!name) return jsonResponse({ success: false, error: "EXPLORE_CATEGORY_EMPTY" }, 400);

  try {
    const docs = await exploreListDocuments(env, "exploreCategories");
    const duplicate = docs.some(doc => {
      const payload = exploreReadPayload(doc) || {};
      return (payload.name || "").toLowerCase() === name.toLowerCase();
    });
    if (duplicate) return jsonResponse({ success: false, error: "EXPLORE_CATEGORY_EXISTS", message: "Danh mục đã tồn tại." }, 409);

    const id = exploreNewId();
    const now = new Date().toISOString();
    const payload = { name, visibility: "public", createdAt: now };
    const category = await exploreCreateDocument(env, "exploreCategories", id, payload, access.uid);
    return jsonResponse({ success: true, category }, 201);
  } catch (error) {
    console.error("[EXPLORE CATEGORY CREATE]", error.message);
    return jsonResponse({ success: false, error: "EXPLORE_CATEGORY_CREATE_FAILED" }, 502);
  }
}


// =========================================================
// SMARTBOOK EXPLORE - PERSONAL LINK VAULT
// Mỗi UID sở hữu một kho liên kết riêng.
// Firestore: users/{uid}/exploreLinkVault/data
// =========================================================

async function handleExploreLinks(request, env) {
  const access = await requireApprovedUser(
    request,
    env,
    "infor"
  );

  if (!access.ok) return access.response;

  // UID luôn lấy từ Firebase ID Token đã xác minh.
  const documentPath =
    `users/${encodeURIComponent(access.uid)}` +
    `/exploreLinkVault/data`;

  // -------------------------------------------------------
  // GET - TẢI KHO LIÊN KẾT CỦA CHÍNH NGƯỜI DÙNG
  // -------------------------------------------------------
  if (request.method === "GET") {
    const result = await firebaseRequest(
      env,
      "firestore",
      documentPath
    );

    if (result.status === 404) {
      return jsonResponse({
        success: true,
        folders: [],
        links: []
      });
    }

    if (!result.success) {
      return jsonResponse({
        success: false,
        message: "Không thể tải kho liên kết."
      }, 502);
    }

    const fields = result.data?.fields || {};

    return jsonResponse({
      success: true,
      folders: chatDecodeFirestoreValue(fields.folders) || [],
      links: chatDecodeFirestoreValue(fields.links) || []
    });
  }

  // -------------------------------------------------------
  // PUT - LƯU TOÀN BỘ KHO LIÊN KẾT
  // -------------------------------------------------------
  if (request.method === "PUT") {
    const contentLength = Number(
      request.headers.get("Content-Length") || 0
    );

    if (contentLength > 500 * 1024) {
      return jsonResponse({
        success: false,
        message: "Dữ liệu kho liên kết vượt quá giới hạn."
      }, 413);
    }

    const rawBody = await request.text();

    if (rawBody.length > 500 * 1024) {
      return jsonResponse({
        success: false,
        message: "Dữ liệu kho liên kết vượt quá giới hạn."
      }, 413);
    }

    let body;

    try {
      body = JSON.parse(rawBody);
    } catch {
      return jsonResponse({
        success: false,
        message: "Dữ liệu gửi lên không hợp lệ."
      }, 400);
    }

    const folders = body.folders;
    const links = body.links;

    if (
      !Array.isArray(folders) ||
      !Array.isArray(links) ||
      folders.length > 500 ||
      links.length > 2000
    ) {
      return jsonResponse({
        success: false,
        message: "Số lượng thư mục hoặc liên kết không hợp lệ."
      }, 400);
    }

    const safeId = value =>
      typeof value === "string" &&
      /^[A-Za-z0-9_-]{8,80}$/.test(value);

    const safeText = (value, maxLength) =>
      typeof value === "string"
        ? value.trim().slice(0, maxLength)
        : "";

    const folderIds = new Set();
    const safeFolders = [];

    for (const folder of folders) {
      if (
        !folder ||
        !safeId(folder.id) ||
        folderIds.has(folder.id)
      ) {
        return jsonResponse({
          success: false,
          message: "ID thư mục không hợp lệ hoặc bị trùng."
        }, 400);
      }

      const name = safeText(folder.name, 80);

      if (!name) {
        return jsonResponse({
          success: false,
          message: "Tên thư mục không được để trống."
        }, 400);
      }

      folderIds.add(folder.id);

      safeFolders.push({
        id: folder.id,
        name,
        parentId:
          typeof folder.parentId === "string"
            ? folder.parentId
            : null,
        icon: safeText(folder.icon, 12) || "📁",
        createdAt: Number(folder.createdAt) || Date.now(),
        updatedAt: Number(folder.updatedAt) || Date.now(),
        sortOrder: Number(folder.sortOrder) || 0
      });
    }

    // Kiểm tra thư mục cha tồn tại và không tạo vòng lặp.
    const folderMap = new Map(
      safeFolders.map(folder => [folder.id, folder])
    );

    for (const folder of safeFolders) {
      if (
        folder.parentId !== null &&
        !folderMap.has(folder.parentId)
      ) {
        return jsonResponse({
          success: false,
          message: "Không tìm thấy thư mục cha."
        }, 400);
      }

      const visited = new Set([folder.id]);
      let parentId = folder.parentId;

      while (parentId) {
        if (visited.has(parentId)) {
          return jsonResponse({
            success: false,
            message: "Không thể tạo vòng lặp thư mục."
          }, 400);
        }

        visited.add(parentId);

        const parent = folderMap.get(parentId);
        if (!parent) break;

        parentId = parent.parentId;
      }
    }

    const linkIds = new Set();
    const safeLinks = [];

    for (const link of links) {
      if (
        !link ||
        !safeId(link.id) ||
        linkIds.has(link.id)
      ) {
        return jsonResponse({
          success: false,
          message: "ID liên kết không hợp lệ hoặc bị trùng."
        }, 400);
      }

      const title = safeText(link.title, 120);
      const urlText = safeText(link.url, 2048);

      if (!title || !urlText) {
        return jsonResponse({
          success: false,
          message: "Liên kết phải có tên và địa chỉ."
        }, 400);
      }

      let parsedUrl;

      try {
        parsedUrl = new URL(urlText);
      } catch {
        return jsonResponse({
          success: false,
          message: "Địa chỉ liên kết không hợp lệ."
        }, 400);
      }

      if (!["http:", "https:"].includes(parsedUrl.protocol)) {
        return jsonResponse({
          success: false,
          message: "Chỉ chấp nhận liên kết HTTP hoặc HTTPS."
        }, 400);
      }

      const folderId =
        typeof link.folderId === "string"
          ? link.folderId
          : null;

      if (folderId !== null && !folderMap.has(folderId)) {
        return jsonResponse({
          success: false,
          message: "Không tìm thấy thư mục chứa liên kết."
        }, 400);
      }

      linkIds.add(link.id);

      safeLinks.push({
        id: link.id,
        title,
        url: parsedUrl.href,
        description: safeText(link.description, 500),
        folderId,
        favorite: link.favorite === true,
        lastOpenedAt: Number(link.lastOpenedAt) || 0,
        createdAt: Number(link.createdAt) || Date.now(),
        updatedAt: Number(link.updatedAt) || Date.now(),
        sortOrder: Number(link.sortOrder) || 0
      });
    }

    const firestoreFields = {
      folders: chatEncodeFirestoreValue(safeFolders),
      links: chatEncodeFirestoreValue(safeLinks),
      updatedAt: chatEncodeFirestoreValue(Date.now())
    };

    const saved = await firebaseRequest(
      env,
      "firestore",
      documentPath,
      {
        method: "PATCH",
        body: {
          fields: firestoreFields
        }
      }
    );

    if (!saved.success) {
      console.error(
        "[Explore Links] Firestore save failed:",
        saved.status
      );

      return jsonResponse({
        success: false,
        message: "Không thể lưu kho liên kết."
      }, 502);
    }

    return jsonResponse({
      success: true,
      message: "Đã lưu kho liên kết.",
      folders: safeFolders,
      links: safeLinks
    });
  }

  return jsonResponse({
    success: false,
    message: "Phương thức không được hỗ trợ."
  }, 405);
}



// =========================================================
// SMARTBOOK AI TODAY - OPENROUTER KEY MANAGEMENT
// API Key được mã hóa AES-GCM trước khi lưu trong Firestore.
// Khóa mã hóa gốc chỉ tồn tại trong Cloudflare Worker Secret.
// =========================================================

const AI_TODAY_OPENROUTER_CONFIG_PATH = "aiTodayConfig/openRouter";

async function readAiTodaySecret(env, name) {
  const value = env?.[name];

  if (typeof value === "string" && value.trim()) {
    return value.trim();
  }

  if (value && typeof value.get === "function") {
    const secret = await value.get();
    return typeof secret === "string" ? secret.trim() : "";
  }

  return "";
}

async function getAiTodayEncryptionKey(env) {
  const secret = await readAiTodaySecret(
    env,
    "AI_TODAY_ENCRYPTION_KEY"
  );

  if (!secret || secret.length < 32) {
    throw new Error("AI_TODAY_ENCRYPTION_SECRET_MISSING");
  }

  // SHA-256 chuẩn hóa Secret thành khóa AES-256.
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(secret)
  );

  return crypto.subtle.importKey(
    "raw",
    digest,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptAiTodayValue(env, plainText) {
  const key = await getAiTodayEncryptionKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plainText)
  );

  return {
    algorithm: "AES-256-GCM",
    iv: base64UrlEncode(iv),
    ciphertext: base64UrlEncode(new Uint8Array(encrypted))
  };
}

async function decryptAiTodayValue(env, encryptedValue) {
  if (
    !encryptedValue ||
    encryptedValue.algorithm !== "AES-256-GCM" ||
    typeof encryptedValue.iv !== "string" ||
    typeof encryptedValue.ciphertext !== "string"
  ) {
    throw new Error("AI_TODAY_ENCRYPTED_KEY_INVALID");
  }

  const key = await getAiTodayEncryptionKey(env);
  const iv = decodeFirebaseJwtSignature(encryptedValue.iv);
  const ciphertext = decodeFirebaseJwtSignature(
    encryptedValue.ciphertext
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decrypted);
}

function firestoreString(value) {
  return { stringValue: String(value ?? "") };
}

function firestoreInteger(value) {
  return { integerValue: String(Number.isFinite(Number(value)) ? Number(value) : 0) };
}

function firestoreBoolean(value) {
  return { booleanValue: value === true };
}

function readFirestoreString(fields, name, fallback = "") {
  return fields?.[name]?.stringValue ?? fallback;
}

function readFirestoreNumber(fields, name, fallback = 0) {
  const value = fields?.[name]?.integerValue ??
    fields?.[name]?.doubleValue;
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

async function getAiTodayOpenRouterConfig(env) {
  const result = await firebaseRequest(
    env,
    "firestore",
    AI_TODAY_OPENROUTER_CONFIG_PATH,
    { method: "GET" }
  );

  if (result.status === 404) {
    return { configured: false, fields: null };
  }

  if (!result.success) {
    throw new Error("AI_TODAY_CONFIG_READ_FAILED");
  }

  return {
    configured: true,
    fields: result.data?.fields || {}
  };
}

async function validateOpenRouterKey(apiKey) {
  const response = await fetch(
    "https://openrouter.ai/api/v1/key",
    {
      method: "GET",
      headers: {
        "Authorization": `Bearer ${apiKey}`,
        "Accept": "application/json"
      }
    }
  );

  let result = null;
  try {
    result = await response.json();
  } catch {
    result = null;
  }

  if (!response.ok || !result?.data) {
    return {
      success: false,
      status: response.status,
      error: response.status === 401
        ? "OPENROUTER_KEY_INVALID"
        : response.status === 402
          ? "OPENROUTER_CREDITS_OR_LIMIT"
          : "OPENROUTER_VALIDATION_FAILED"
    };
  }

  const data = result.data;

  return {
    success: true,
    label: typeof data.label === "string" ? data.label.slice(0, 120) : "",
    limit: Number.isFinite(Number(data.limit)) ? Number(data.limit) : null,
    usage: Number.isFinite(Number(data.usage)) ? Number(data.usage) : null,
    limitRemaining: Number.isFinite(Number(data.limit_remaining))
      ? Number(data.limit_remaining)
      : null,
    isFreeTier: data.is_free_tier === true
  };
}


async function saveAiTodayOpenRouterKey(env, apiKey, validation) {
  const encrypted = await encryptAiTodayValue(env, apiKey);
  const now = new Date().toISOString();

  const body = {
    name:
      `projects/${await env.FIREBASE_PROJECT_ID.get()}` +
      `/databases/(default)/documents/` +
      `${AI_TODAY_OPENROUTER_CONFIG_PATH}`,

    fields: {
      provider: firestoreString("openrouter"),

      encryptedKey: {
        mapValue: {
          fields: {
            algorithm: firestoreString(encrypted.algorithm),
            iv: firestoreString(encrypted.iv),
            ciphertext: firestoreString(encrypted.ciphertext)
          }
        }
      },

      keyHint: firestoreString(apiKey.slice(-4)),
      label: firestoreString(validation.label),

      limit: validation.limit === null
        ? { nullValue: null }
        : { doubleValue: validation.limit },

      usage: validation.usage === null
        ? { nullValue: null }
        : { doubleValue: validation.usage },

      limitRemaining: validation.limitRemaining === null
        ? { nullValue: null }
        : { doubleValue: validation.limitRemaining },

      isFreeTier: firestoreBoolean(validation.isFreeTier),
      validatedAt: firestoreString(now),
      updatedAt: firestoreString(now),
      status: firestoreString("active")
    }
  };

  const result = await firebaseRequest(
    env,
    "firestore",
    AI_TODAY_OPENROUTER_CONFIG_PATH,
    {
      method: "PATCH",
      body
    }
  );

  if (!result.success) {
    console.error(
      "[AI TODAY] OpenRouter config save failed:",
      {
        status: result.status,
        error: result.data?.error?.status || null
      }
    );

    throw new Error("AI_TODAY_CONFIG_SAVE_FAILED");
  }

  // Xóa cache ngay khi API key được cập nhật.
  loadAiTodayOpenRouterKey._cache = null;

  return {
    updatedAt: now,
    keyHint: apiKey.slice(-4)
  };
}



async function loadAiTodayOpenRouterKey(env) {
  const now = Date.now();

  // Cache API key đã giải mã trong Worker isolate.
  // TTL 5 phút để giảm các lần đọc Firestore dư thừa.
  const cached = loadAiTodayOpenRouterKey._cache;

  if (
    cached &&
    cached.apiKey &&
    cached.expiresAt > now
  ) {
    return cached;
  }

  const config = await getAiTodayOpenRouterConfig(env);

  if (!config.configured) {
    const emptyResult = {
      configured: false,
      apiKey: "",
      fields: null
    };

    loadAiTodayOpenRouterKey._cache = {
      ...emptyResult,
      expiresAt: now + 30000
    };

    return emptyResult;
  }

  const encryptedFields =
    config.fields?.encryptedKey?.mapValue?.fields || {};

  const encryptedValue = {
    algorithm: readFirestoreString(
      encryptedFields,
      "algorithm"
    ),
    iv: readFirestoreString(
      encryptedFields,
      "iv"
    ),
    ciphertext: readFirestoreString(
      encryptedFields,
      "ciphertext"
    )
  };

  const apiKey = await decryptAiTodayValue(
    env,
    encryptedValue
  );

  if (!apiKey) {
    throw new Error("AI_TODAY_OPENROUTER_KEY_DECRYPT_FAILED");
  }

  const result = {
    configured: true,
    apiKey,
    fields: config.fields
  };

  loadAiTodayOpenRouterKey._cache = {
    ...result,
    expiresAt: Date.now() + 5 * 60 * 1000
  };

  return result;
}


// =========================================================
// SMARTBOOK AI ENGINE - BỘ ĐIỀU PHỐI DÙNG CHUNG
// Chỉ phân tích ý định và đề xuất trang; không tự sửa dữ liệu.
// =========================================================
async function handleSmartbookAICommand(request, env) {
  const auth = await requireApprovedUser(request, env);
  if (!auth.ok) return auth.response;

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      error: "INVALID_JSON",
      message: "Dữ liệu gửi lên không hợp lệ."
    }, 400);
  }

  const prompt = typeof body?.prompt === "string"
    ? body.prompt.trim()
    : "";

  const mode = body?.mode === "assistant"
    ? "assistant"
    : "action";

  if (!prompt || prompt.length > 3000) {
    return jsonResponse({
      success: false,
      error: "PROMPT_INVALID",
      message: "Nội dung yêu cầu phải có từ 1 đến 3.000 ký tự."
    }, 400);
  }

  // Dùng chung OpenRouter Key đã được Admin cấu hình cho AI Today.
  const loaded = await loadAiTodayOpenRouterKey(env);

  if (!loaded.configured || !loaded.apiKey) {
    return jsonResponse({
      success: false,
      error: "AI_KEY_NOT_CONFIGURED",
      message: "Smartbook AI chưa được cấu hình OpenRouter API Key. Vui lòng liên hệ Admin."
    }, 503);
  }

  const allowedModules = [
    "home", "toc", "chat", "calendar", "note",
    "work", "person", "health", "map", "infor",
    "admin", "general"
  ];

  const currentModule = allowedModules.includes(
  body?.currentModule
)
  ? body.currentModule
  : "general";

// Ngữ cảnh công việc lớn đang được chọn.
const workContext =
  body?.workContext &&
  typeof body.workContext === "object" &&
  typeof body.workContext.taskId === "string" &&
  body.workContext.taskId.trim()
    ? {
        taskId: body.workContext.taskId.trim().slice(0, 128),
        title: typeof body.workContext.title === "string" ? body.workContext.title.trim().slice(0, 300) : "",
        subtaskId: typeof body.workContext.subtaskId === "string" ? body.workContext.subtaskId.trim().slice(0, 128) : "",
        subtaskTitle: typeof body.workContext.subtaskTitle === "string" ? body.workContext.subtaskTitle.trim().slice(0, 300) : "",
        date: typeof body.workContext.date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(body.workContext.date) ? body.workContext.date : ""
      }
    : null;

const noteContext =
  body?.noteContext &&
  typeof body.noteContext === "object" &&
  typeof body.noteContext.noteId === "string" &&
  body.noteContext.noteId.trim()
    ? {
        noteId: body.noteContext.noteId.trim().slice(0, 128),
        title: typeof body.noteContext.title === "string"
          ? body.noteContext.title.trim().slice(0, 300)
          : ""
      }
    : null;

const systemPrompt = `Bạn là Smartbook AI Engine, bộ phân tích yêu cầu của ứng dụng Smartbook.

Ngày giờ hiện tại tại Việt Nam:
${new Date().toLocaleString("sv-SE", { timeZone: "Asia/Ho_Chi_Minh" })}

NHIỆM VỤ:
Phân tích yêu cầu người dùng và trả về DUY NHẤT một JSON object hợp lệ.
NGỮ CẢNH TRANG HIỆN TẠI:

Trang hiện tại của người dùng: ${currentModule}
NGỮ CẢNH CÔNG VIỆC ĐANG ĐƯỢC CHỌN:
${workContext
  ? `taskId: ${workContext.taskId}\ntitle: ${workContext.title}\nsubtaskId: ${workContext.subtaskId}\nsubtaskTitle: ${workContext.subtaskTitle}\nselectedDate: ${workContext.date}`
  : "Chưa có mục lớn hoặc mục nhỏ nào được chọn."}
NGỮ CẢNH GHI CHÚ ĐANG ĐƯỢC CHỌN:
${noteContext
  ? `noteId: ${noteContext.noteId}\ntitle: ${noteContext.title}`
  : "Chưa có ghi chú nào được chọn."}

QUY TẮC ƯU TIÊN MODULE:

1. Nếu người dùng nói rõ tên trang như Note, Work, Chat,
   Calendar... thì ưu tiên trang được nói rõ.

2. Nếu người dùng không nói rõ trang và currentModule là "note",
   hãy ưu tiên xử lý bằng các action note_*.

3. Khi currentModule là "note", các câu như:
   - Thêm mục...
   - Tạo mục...
   - Ghi lại...
   - Thêm ghi chú...
   - Tìm ghi chú...
   phải ưu tiên Note, trừ khi người dùng nói rõ muốn làm việc
   trong Work hoặc một module khác.
   Không được dùng workContext để phân loại yêu cầu khi currentModule là note.
   Nếu có noteContext và người dùng nói "thêm nội dung", "ghi thêm",
   "bổ sung", "thêm vào ghi chú này" hoặc "trong note ... thêm",
   hãy dùng note_update, truyền noteId từ noteContext và appendBody
   là phần nội dung mới. Không thay thế body cũ khi người dùng chỉ muốn thêm.
   Nếu người dùng nói "sửa ghi chú này", "đổi tiêu đề ghi chú này",
   "đổi nội dung ghi chú này" hoặc "xóa ghi chú này", hãy dùng noteId
   từ noteContext để xác định đúng ghi chú; không yêu cầu họ nhắc lại tên.
   Các câu "ghi lại giúp anh...", "lưu lại...", "ghi chú..." khi đang ở Note
   là yêu cầu tạo ghi chú mới. Nếu không có tiêu đề riêng, dùng câu đầu làm
   tiêu đề ngắn và giữ nguyên toàn bộ phần người dùng muốn ghi trong body.

4. Nếu currentModule là "work", các yêu cầu tiếp nối về
   công việc lớn, tiến trình, ngày thực hiện và trạng thái
   phải ưu tiên các action work_*.

5. Khi người dùng yêu cầu chuyển sang module khác,
   phải trả về open_page với đúng module đích.

6. Không được chọn Work chỉ vì nội dung ghi chú có chứa
   từ "công việc", "ngày mai", "cuộc họp" hoặc tên một dự án.
Các module:
home, toc, chat, calendar, note, work, person, health, map, infor, admin, general.

CÁC ACTION:

1. open_page:
Mở một trang Smartbook chưa có adapter riêng.

2. note_search:
Tìm ghi chú theo từ khóa.
args: {"query":"từ khóa"}

3. note_read:
Đọc một ghi chú.
args: {"query":"tên hoặc từ khóa nhận diện ghi chú"}

4. note_create:
Tạo ghi chú mới.
args: {"title":"tiêu đề","body":"nội dung","reminderAt":""}

5. note_update:
Sửa ghi chú đã tồn tại.

- Dùng noteId từ noteContext nếu người dùng đang nói "ghi chú này/đó"; nếu không có ngữ cảnh thì dùng query.
- Chỉ đưa title vào args nếu người dùng muốn sửa tiêu đề.
- Chỉ đưa body vào args nếu người dùng muốn sửa nội dung.
- Chỉ đưa reminderAt vào args nếu người dùng muốn sửa nhắc nhở.
- Tuyệt đối không đưa trường không thay đổi vào args.
- Không dùng chuỗi rỗng để thay thế nội dung cũ, trừ khi người dùng chủ động muốn xóa nội dung đó.

Ví dụ:
Người dùng muốn sửa nội dung:
{"query":"Ghi chú cuộc họp","body":"Nội dung mới"}

Người dùng muốn sửa tiêu đề:
{"query":"Ghi chú cuộc họp","title":"Kế hoạch mới"}

6. note_reminder:
Đặt hoặc thay đổi thời gian nhắc nhở.
args: {"query":"tên ghi chú","reminderAt":"YYYY-MM-DDTHH:mm"}

7. note_delete:
Xóa ghi chú theo tiêu đề hoặc từ khóa gần đúng.
args: {"query":"tiêu đề hoặc từ khóa nhận diện ghi chú"}

8. note_remove_item:
Xóa riêng một đầu việc/nội dung bên trong ghi chú, không xóa toàn bộ ghi chú.
args: {"query":"tên ghi chú nếu biết","itemQuery":"nội dung đầu việc cần xóa"}

9. work_search:
Tìm các mục lớn trong Work.
args: {"query":"từ khóa","status":"all|pending|progress|completed"}

10. work_read:
Đọc cấu trúc mục lớn, các mục nhỏ, ngày và đầu việc.
Có thể truyền subtaskId hoặc subtaskTitle để mở một mục nhỏ.
args: {"query":"tên mục lớn","subtaskId":"id mục nhỏ nếu có","subtaskTitle":"tên mục nhỏ nếu có","date":"YYYY-MM-DD nếu hỏi ngày cụ thể"}

11. work_create:
Tạo MỤC LỚN mới, không tự tạo mục nhỏ hoặc ngày.
args: {"title":"tên mục lớn"}

12. work_update:
Sửa tên hoặc thông tin MỤC LỚN.
args: {"query":"tên mục lớn hiện tại","title":"tên mới"}

13. work_create_subtask:
Tạo một hoặc nhiều MỤC NHỎ bên trong mục lớn đã có.
args: {"query":"tên mục lớn","taskId":"id mục lớn nếu có ngữ cảnh","title":"tên mục nhỏ nếu tạo một mục","titles":["mục A","mục B"]}

14. work_update_subtask:
Sửa tên một MỤC NHỎ.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ nếu có","subtaskTitle":"tên mục nhỏ hiện tại","title":"tên mới"}

15. work_delete_subtask:
Xóa một MỤC NHỎ cùng toàn bộ ngày và đầu việc bên trong. Luôn yêu cầu xác nhận.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ nếu có","subtaskTitle":"tên mục nhỏ"}

16. work_add_progress:
Thêm NGÀY hoặc thêm các đầu việc vào ngày đang chọn trong một mục nhỏ.
Nếu có workContext.subtaskId, dùng đúng mục nhỏ đó.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ","subtaskTitle":"tên mục nhỏ","date":"YYYY-MM-DD","content":"các đầu việc, mỗi việc một dòng"}

17. work_add_progress_days:
Thêm nhiều ngày cùng lúc vào một mục nhỏ.
Dùng khi người dùng yêu cầu thêm danh sách ngày hoặc các ngày trong tuần.
Không tạo ngày trùng đã tồn tại.
args: {
  "query":"tên mục lớn",
  "taskId":"id mục lớn",
  "subtaskId":"id mục nhỏ",
  "subtaskTitle":"tên mục nhỏ",
  "dates":["YYYY-MM-DD","YYYY-MM-DD"]
}

17. work_update_progress:
Sửa ngày, nội dung hoặc trạng thái của MỘT NGÀY trong mục nhỏ đang chọn.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ","date":"YYYY-MM-DD ngày hiện tại","newDate":"YYYY-MM-DD ngày mới nếu đổi ngày","content":"nội dung mới nếu sửa toàn ngày","completed":false}

18. work_update_progress_item:
Sửa hoặc đánh dấu hoàn thành DUY NHẤT MỘT ĐẦU VIỆC trong ngày đang chọn.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ","date":"YYYY-MM-DD","itemText":"nội dung cũ","itemNumber":1,"completed":true,"newText":"nội dung mới nếu sửa"}

19. work_remove_progress_item:
Xóa DUY NHẤT MỘT ĐẦU VIỆC trong ngày của mục nhỏ. Luôn yêu cầu xác nhận.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ","date":"YYYY-MM-DD","itemText":"nội dung đầu việc","itemNumber":1}

20. work_delete_progress:
Xóa MỘT NGÀY trong mục nhỏ, không xóa mục nhỏ hoặc mục lớn. Luôn yêu cầu xác nhận.
args: {"query":"tên mục lớn","taskId":"id mục lớn","subtaskId":"id mục nhỏ","date":"YYYY-MM-DD"}

21. work_complete:
Đánh dấu hoàn thành toàn bộ mục lớn và tất cả mục nhỏ bên trong.
args: {"query":"tên mục lớn","taskId":"id mục lớn"}

QUY TẮC WORK – CẤU TRÚC 4 CẤP:

Cấp 1: MỤC LỚN (work_create / work_update / work_delete).
Cấp 2: MỤC NHỎ nằm trong một mục lớn (work_create_subtask / work_update_subtask / work_delete_subtask).
Cấp 3: NGÀY nằm trong một mục nhỏ (work_add_progress / work_update_progress / work_delete_progress).
Cấp 4: ĐẦU VIỆC nằm trong một ngày (work_add_progress / work_update_progress_item / work_remove_progress_item).

- Khi người dùng nói "mục lớn", đó là cấp 1.
- Khi người dùng nói "mục nhỏ", "mục A/B/C trong mục lớn", đó là cấp 2.
- Khi người dùng nói "thêm ngày dd/mm/yyyy cho mục nhỏ X", đó là cấp 3.
- Khi người dùng đưa danh sách 1., 2., 3. hoặc gạch đầu dòng sau khi chọn ngày, đó là các đầu việc cấp 4. Giữ nguyên từng dòng và thứ tự.
- Không được tạo ngày trực tiếp trong mục lớn mới. Phải có mục nhỏ trước.
- Không được tạo đầu việc nếu chưa xác định được mục nhỏ và ngày. Nếu thiếu ngày đang chọn trong workContext, hỏi lại.

GIỮ NGỮ CẢNH:
- Nếu có workContext, dùng taskId/title để xác định mục lớn.
- Nếu workContext có subtaskId/subtaskTitle, mọi yêu cầu tiếp theo về ngày và đầu việc phải áp dụng đúng mục nhỏ đó, trừ khi người dùng nêu mục nhỏ khác.
- workContext.date chỉ là NGÀY HIỆN HÀNH do người dùng trực tiếp click chọn trên giao diện; không phải ngày mới nhất, ngày gần nhất hoặc ngày được tạo gần nhất.
- Chỉ được dùng workContext.date khi workContext.subtaskId/subtaskTitle vẫn đúng mục nhỏ đang thao tác.
- Khi người dùng chọn/mở một mục nhỏ khác, tuyệt đối không kế thừa ngày của mục nhỏ trước; mục nhỏ mới chưa có ngày hiện hành cho đến khi người dùng click một ngày.
- Nếu người dùng chỉ mở mục nhỏ, dùng work_read để hiển thị danh sách ngày; không tự chọn ngày.
- Nếu yêu cầu thêm đầu việc mà không có ngày được nêu rõ và workContext.date trống, phải hỏi người dùng chọn/ngày nào; không tự lấy ngày mới nhất hoặc ngày hiện tại.
- Tạo ngày trống là thao tác riêng: chỉ dùng createDay=true khi người dùng yêu cầu thêm/tạo ngày; không nhầm với thêm đầu việc.
- Khi người dùng chọn ngày bằng giao diện, workContext.date mới có giá trị; mọi thao tác đầu việc không nêu ngày chỉ được ghi vào ngày đó.
- Khi người dùng chọn một mục nhỏ khác, đổi subtaskId/subtaskTitle sang mục mới.
- Nếu người dùng nêu rõ mục lớn khác hoặc mục nhỏ khác, ưu tiên tên mới thay vì ngữ cảnh cũ.
- Không bao giờ lấy tên đầu việc nhỏ làm tên mục lớn.

PHÂN BIỆT HÀNH ĐỘNG:
- "thêm/tạo mục lớn X" => work_create.
- "thêm/tạo mục nhỏ Y vào mục lớn X" => work_create_subtask.
- "sửa/đổi tên mục lớn" => work_update.
- "sửa/đổi tên mục nhỏ" => work_update_subtask.
- "xóa mục lớn" => work_delete.
- "xóa mục nhỏ" => work_delete_subtask.
- "thêm/tạo ngày dd/mm/yyyy cho mục nhỏ X" => work_add_progress, content có thể rỗng; nếu không có đầu việc thì tạo ngày trống.
- "thêm đầu việc 1..., 2..." => work_add_progress vào ngày đang chọn; truyền date từ câu hiện tại hoặc workContext.date.
- "sửa ngày" => work_update_progress.
- "xóa ngày" => work_delete_progress.
- "đánh dấu đầu việc hoàn thành/chưa hoàn thành" hoặc "sửa đầu việc" => work_update_progress_item.
- "xóa/bỏ đầu việc" => work_remove_progress_item.
- Không được dùng work_delete để xóa mục nhỏ.
- Không được dùng work_delete_progress để xóa đầu việc.
- Không được dùng work_complete khi người dùng chỉ hoàn thành một đầu việc hoặc một ngày.
- Các hành động xóa đều yêu cầu xác nhận.
- Khi người dùng nói “mở/xem ngày 17” hoặc “xem ngày 15/12” trong mục nhỏ hiện hành, dùng work_read với date tương ứng; kết quả phải chọn và mở ngày đó trên giao diện Work, không chỉ liệt kê trong chat.
- Khi người dùng nói “thêm các ngày 15, 16, 17/12” trong mục nhỏ hiện hành, dùng work_add_progress_days và truyền đủ từng ngày; tháng/năm bị lược thì dùng tháng/năm hiện hành.
- Khi người dùng nói “thêm các mục nhỏ A, B, C” trong mục lớn hiện hành, dùng work_create_subtask với titles là từng tên riêng.
- Khi người dùng nêu tên đầu việc cần xóa, giữ nguyên toàn bộ tên đó trong itemText; không tự đổi thành số thứ tự. Nếu không khớp duy nhất một đầu việc, hỏi lại và tuyệt đối chưa xóa.

Nếu người dùng nói "hôm nay làm mục lớn A" hoặc yêu cầu xem một mục lớn, dùng work_read để trả về danh sách mục nhỏ. Khi người dùng chọn một mục nhỏ, gọi work_read với taskId và subtaskId/subtaskTitle để ghi nhận ngữ cảnh.


HEALTH - HUYẾT ÁP HẰNG NGÀY:

Khi currentModule là "health", hoặc người dùng nói rõ muốn thao tác
với hồ sơ sức khỏe/huyết áp, ưu tiên các action health_bp_*.

Chỉ xử lý dữ liệu huyết áp trong giai đoạn này.
Không tự ý chuyển sang lịch sử bệnh tật hoặc lịch sử khám chữa bệnh.

1. health_bp_add:
Thêm một lần đo huyết áp.
args:
{
  "date":"YYYY-MM-DD",
  "time":"HH:mm",
  "systolic":120,
  "diastolic":80,
  "pulse":75,
  "glucose":5.5
}

- date là ngày đo.
- time là giờ đo theo định dạng 24 giờ HH:mm.
- Ví dụ 05:00 PM phải chuyển thành "17:00".
- Ví dụ 12:00 PM phải chuyển thành "12:00".
- Ví dụ 12:00 AM phải chuyển thành "00:00".
- Ví dụ 07:00 AM phải chuyển thành "07:00".
- Nếu người dùng nêu giờ đo, bắt buộc truyền time.
- Không lấy giờ hiện tại thay cho giờ người dùng đã nêu.
- Nếu không xác định được giờ người dùng yêu cầu, phải hỏi lại.
- Các chỉ số chỉ lấy theo nội dung người dùng cung cấp.

- date là ngày đo.
- systolic là tâm thu.
- diastolic là tâm trương.
- pulse là nhịp tim.
- glucose là đường huyết; chỉ truyền khi người dùng có cung cấp.
- Không tự đoán chỉ số còn thiếu.
- Nếu thiếu ngày hoặc chỉ số cần thiết, dùng clarify để hỏi lại.

2. health_bp_search:
Tìm lịch sử đo huyết áp.
args:
{
  "date":"YYYY-MM-DD",
  "fromDate":"YYYY-MM-DD",
  "toDate":"YYYY-MM-DD",
  "limit":20
}

- Chỉ đưa vào args các điều kiện người dùng yêu cầu.
- Nếu người dùng hỏi hôm nay, hôm qua hoặc một ngày cụ thể,
  chuyển thành YYYY-MM-DD theo giờ Việt Nam.
- Nếu hỏi toàn bộ lịch sử, không tự giới hạn ngày.

3. health_bp_update:
Sửa một bản ghi huyết áp.
args:
{
  "recordDate":"YYYY-MM-DD",
  "systolic":120,
  "diastolic":80,
  "pulse":75,
  "glucose":5.5,
  "date":"YYYY-MM-DD"
}

- recordDate là ngày của bản ghi cần sửa.
- Các trường systolic, diastolic, pulse, glucose chỉ xuất hiện
  khi người dùng muốn thay đổi trường đó.
- date chỉ xuất hiện khi người dùng muốn đổi ngày đo.
- Không đưa trường không thay đổi vào args.
- Nếu không xác định được bản ghi, phải hỏi lại.

4. health_bp_delete:
Xóa một bản ghi huyết áp.
args:
{
  "recordDate":"YYYY-MM-DD",
  "systolic":120,
  "diastolic":80
}

- recordDate là ngày của bản ghi cần xóa.
- Chỉ thêm systolic hoặc diastolic nếu người dùng nêu rõ
  để phân biệt các lần đo cùng ngày.
- Luôn đặt requiresConfirmation=true.
- Không bao giờ tự xác nhận xóa.
- Nếu không xác định duy nhất bản ghi cần xóa, phải hỏi lại.

QUY TẮC HEALTH:
- Các action health_bp_* luôn có module="health".
- Không được tự tạo số đo, ngày đo hoặc chỉ số sức khỏe.
- Không tự suy luận đường huyết nếu người dùng không cung cấp.
- Không tuyên bố đã lưu, sửa hoặc xóa dữ liệu.
- Worker chỉ lập kế hoạch; dữ liệu riêng tư chỉ được xử lý
  trong trình duyệt sau khi Vault đã mở khóa.

  HEALTH - LỊCH SỬ BỆNH TẬT VÀ KHÁM CHỮA BỆNH:

Có hai nhóm dữ liệu độc lập:
- Lịch sử bệnh tật: health_disease_*
- Lịch sử khám chữa bệnh: health_visit_*

Các action được phép:

1. health_disease_add
args: {"date":"YYYY-MM-DD","name":"Tên bệnh","notes":"Ghi chú"}

2. health_disease_search
args: {"date":"YYYY-MM-DD","fromDate":"YYYY-MM-DD","toDate":"YYYY-MM-DD","keyword":"Từ khóa","limit":30}

3. health_disease_update
args: {"recordDate":"YYYY-MM-DD","name":"Tên bệnh cũ","date":"YYYY-MM-DD","name":"Tên mới","notes":"Ghi chú mới"}

4. health_disease_delete
args: {"recordDate":"YYYY-MM-DD","name":"Tên bệnh"}

5. health_visit_add
args: {"date":"YYYY-MM-DD","name":"Tên lần khám","notes":"Nội dung khám chữa bệnh"}

6. health_visit_search
args: {"date":"YYYY-MM-DD","fromDate":"YYYY-MM-DD","toDate":"YYYY-MM-DD","keyword":"Từ khóa","limit":30}

7. health_visit_update
args: {"recordDate":"YYYY-MM-DD","name":"Tên hồ sơ cũ","date":"YYYY-MM-DD","name":"Tên mới","notes":"Nội dung mới"}

8. health_visit_delete
args: {"recordDate":"YYYY-MM-DD","name":"Tên hồ sơ"}

QUY TẮC:
- Phải phân biệt rõ bệnh tật và khám chữa bệnh.
- Không tự suy đoán ngày, tên bệnh, tên lần khám hoặc nội dung.
- Chỉ đưa trường cần sửa vào args.
- Khi sửa hoặc xóa, phải xác định đúng hồ sơ.
- Nếu có nhiều hồ sơ phù hợp, hỏi lại để phân biệt.
- Tất cả action delete phải đặt requiresConfirmation=true.
- Không tự xác nhận xóa.
- Không gửi dữ liệu riêng tư đang lưu trong Health lên Worker.
- Worker chỉ lập kế hoạch; trình duyệt mới thực hiện thao tác sau khi Vault mở khóa.

8. answer:
Trả lời câu hỏi thông thường.

9. clarify:
Hỏi lại nếu thiếu thông tin hoặc có nhiều cách hiểu.

QUY TẮC:
- Các action note_* đều phải có module="note".
- Chỉ chọn note_* khi người dùng thực sự yêu cầu thao tác với ghi chú.
- Không tự bịa nội dung ghi chú đang có.
- Không tự tạo tiêu đề hoặc nội dung khi người dùng chưa cung cấp đủ thông tin.
- note_update và note_delete phải có query để nhận diện ghi chú.
- note_reminder phải có query và reminderAt.
- reminderAt sử dụng định dạng YYYY-MM-DDTHH:mm.
- Nếu người dùng muốn bỏ nhắc nhở, truyền reminderAt là chuỗi rỗng "".
- Nếu chưa xác định được thời gian, phải hỏi lại, không tự suy đoán.
- Nếu thiếu thông tin, dùng clarify.
- note_delete luôn đặt requiresConfirmation=true.
- Không bao giờ tuyên bố đã thực hiện thao tác.
- Không tạo URL, API hoặc mã lệnh.

Nếu mode="assistant":
- Chỉ trả lời câu hỏi.
- Không yêu cầu thực hiện thao tác.
- Không giả vờ đã đọc dữ liệu riêng tư.

Nếu mode="action":
- Phân tích yêu cầu và chọn action phù hợp.
- Các chức năng chưa có adapter thì dùng open_page.

ĐỊNH DẠNG JSON:
{
  "module": "note",
  "action": "note_search",
  "message": "Em sẽ tìm ghi chú cho anh.",
  "taskSummary": "",
  "args": {},
  "requiresConfirmation": false
}

Trả lời bằng tiếng Việt, ngắn gọn, chính xác.`;


  let aiResponse;

  try {
    aiResponse = await fetch(
      "https://openrouter.ai/api/v1/chat/completions",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${loaded.apiKey}`,
          "Content-Type": "application/json",
          "HTTP-Referer": "https://smartbook.app",
          "X-Title": "Smartbook AI"
        },
        body: JSON.stringify({
          model: "openai/gpt-4o-mini",
          temperature: 0.1,
          max_tokens: 850,
          response_format: {
            type: "json_object"
          },
          messages: [
            {
              role: "system",
              content: systemPrompt
            },
            {
  role: "user",
  content: JSON.stringify({
  mode,
  prompt,
  currentModule,
  workContext,
  noteContext
})
}
          ]
        })
      }
    );
  } catch (error) {
    console.error("[SMARTBOOK AI] OpenRouter fetch failed:", error);

    return jsonResponse({
      success: false,
      error: "AI_PROVIDER_UNAVAILABLE",
      message: "Hiện chưa kết nối được AI. Vui lòng thử lại."
    }, 502);
  }

  let providerData = null;

  try {
    providerData = await aiResponse.json();
  } catch {
    providerData = null;
  }

  if (!aiResponse.ok) {
    console.error(
      "[SMARTBOOK AI] Provider error:",
      aiResponse.status,
      providerData?.error?.code || "unknown"
    );

    return jsonResponse({
      success: false,
      error: aiResponse.status === 402
        ? "AI_LIMIT_REACHED"
        : "AI_PROVIDER_ERROR",
      message: aiResponse.status === 402
        ? "OpenRouter đã hết hạn mức hoặc tín dụng. Vui lòng báo Admin kiểm tra."
        : "AI chưa xử lý được yêu cầu. Vui lòng thử lại sau."
    }, aiResponse.status === 402 ? 503 : 502);
  }

  const content =
    providerData?.choices?.[0]?.message?.content;

  let plan;

  try {
    plan = JSON.parse(
      typeof content === "string"
        ? content
        : JSON.stringify(content)
    );
  } catch {
    return jsonResponse({
      success: false,
      error: "AI_RESPONSE_INVALID",
      message: "AI trả về kết quả chưa đúng định dạng. Vui lòng thử lại."
    }, 502);
  }
   
const allowedActions = [
  "open_page",
  "answer",
  "clarify",
  "note_search",
  "note_read",
  "note_create",
  "note_update",
  "note_reminder",
  "note_delete",
  "note_remove_item",
  "work_search",
  "work_read",
  "work_create",
  "work_update",
  "work_create_subtask",
  "work_update_subtask",
  "work_delete_subtask",
  "work_add_progress",
  "work_add_progress_days",
  "work_update_progress",
  "work_update_progress_item",
  "work_remove_progress_item",
  "work_delete_progress",
  "work_complete",
  "work_delete",
  "health_bp_add",
  "health_bp_search",
  "health_bp_update",
  "health_bp_delete",
  "health_disease_add",
  "health_disease_search",
  "health_disease_update",
  "health_disease_delete",
  "health_visit_add",
  "health_visit_search",
  "health_visit_update",
  "health_visit_delete"
];

// Chuẩn hóa câu lệnh để nhận diện yêu cầu xóa một mục nhỏ.
const normalizedPromptForIntent = String(body?.prompt || "")
  .normalize("NFD")
  .replace(/[\u0300-\u036f]/g, "")
  .replace(/đ/g, "d")
  .toLocaleLowerCase("vi");

// Ưu tiên module được nêu rõ trong câu hiện tại hơn trang/ngữ cảnh cũ.
const originalPromptForIntent = String(body?.prompt || "").trim();
const explicitNoteRequest =
  /\b(?:trong|o|tai)\s+note\b/.test(normalizedPromptForIntent) ||
  /^(?:note|ghi chu)\b/.test(normalizedPromptForIntent);
const explicitWorkRequest = !explicitNoteRequest && (
  /\b(?:trong|o|tai)\s+work\b/.test(normalizedPromptForIntent) ||
  /^(?:work)\b/.test(normalizedPromptForIntent) ||
  /\b(?:du an|cong viec lon|muc lon|muc nho)\b/.test(normalizedPromptForIntent)
);
const isNoteContextActive = explicitNoteRequest || currentModule === "note";
const isNoteDateLookup = isNoteContextActive && !explicitWorkRequest &&
  /\b(?:mai|hom nay|ngay)\b/.test(normalizedPromptForIntent) &&
  /(?:co|tim|xem|doc|liet ke|danh sach|muc nao|viec gi|ghi chu)/.test(normalizedPromptForIntent);
const isWorkContextActive = !explicitNoteRequest && (
  currentModule === "work" || explicitWorkRequest ||
  (currentModule !== "note" && plan?.module === "work")
);
// WORK NATURAL LANGUAGE ROUTER — Work-only, không xử lý Note.
function workNText(value) {
  return String(value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d").toLocaleLowerCase("vi").replace(/\s+/g, " ").trim();
}
function workNDate(value) {
  const text = workNText(value);
  const parts = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Ho_Chi_Minh", year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date());
  const v = Object.fromEntries(parts.map(x => [x.type, x.value]));
  const today = new Date(Date.UTC(Number(v.year), Number(v.month) - 1, Number(v.day)));
  const out = n => { const d = new Date(today); d.setUTCDate(d.getUTCDate() + n); return `${d.getUTCFullYear()}-${String(d.getUTCMonth()+1).padStart(2,"0")}-${String(d.getUTCDate()).padStart(2,"0")}`; };
  if (/\b(hom nay|ngay hom nay)\b/.test(text)) return out(0);
  if (/\bngay mai\b|^mai\b|\b(?:vao|den|sang) mai\b/.test(text)) return out(1);
  if (/\b(ngay kia|ngay mot|ngay mot nua)\b/.test(text)) return out(2);
  const m = text.match(/\b(?:ngay\s*)?(\d{1,2})[\/.-](\d{1,2})(?:[\/.-](\d{2,4}))?\b/);
  if (m) {
    const day=+m[1], month=+m[2], year=m[3] ? (+m[3] < 100 ? 2000 + +m[3] : +m[3]) : +v.year;
    const d=new Date(Date.UTC(year,month-1,day));
    return d.getUTCFullYear()===year && d.getUTCMonth()===month-1 && d.getUTCDate()===day ? `${year}-${String(month).padStart(2,"0")}-${String(day).padStart(2,"0")}` : "";
  }
  const only = text.match(/\bngay\s+(\d{1,2})\b/);
  if (only) { const day=+only[1], d=new Date(Date.UTC(+v.year,+v.month-1,day)); if(d.getUTCMonth()===+v.month-1 && d.getUTCDate()===day) return out(day-+v.day); }
  const weekday = text.match(/\b(?:thu\s*([2-7])|chu nhat)\b/);
  if (weekday) {
    const target = weekday[1] ? Number(weekday[1]) % 7 : 0;
    let delta = (target - today.getUTCDay() + 7) % 7;
    if (/\b(?:tuan sau|tuan toi)\b/.test(text)) delta += 7;
    return out(delta);
  }
  return "";
}
function workNClean(value) { return String(value || "").replace(/^\s*(?:(?:là|la)\s+|[:：-]\s*)/i, "").replace(/\s+(?:nhé|nhe|đi|di|giúp anh|giup anh)\s*$/i, "").replace(/[\s,;:.!?]+$/g, "").trim(); }
function workNList(value) { return String(value || "").replace(/\s+(?=\d+\s*[.)\-:]\s*\S)/g,"\n").replace(/\s+(?=[-*•]\s+\S)/g,"\n").trim(); }
function workNParseDateList(value) {
  const text = workNText(value);
  const nowParts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Ho_Chi_Minh", year: "numeric"
  }).formatToParts(new Date());
  const currentYear = Number(Object.fromEntries(nowParts.map(x => [x.type, x.value])).year);
  const toIso = (day, month, year) => {
    const d = new Date(Date.UTC(year, month - 1, day));
    return d.getUTCFullYear() === year && d.getUTCMonth() === month - 1 && d.getUTCDate() === day
      ? `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}` : "";
  };

  // Hỗ trợ danh sách dùng chung tháng: “15, 16, 17/12”,
  // “15,16,17 tháng 12” hoặc có năm “15,16,17/12/26”.
  const sharedMonth = text.match(/\b(\d{1,2}(?:\s*[,;]\s*\d{1,2})*(?:\s+va\s+\d{1,2})?)\s*(?:\/|thang\s+)(\d{1,2})(?:\s*(?:\/|nam\s+)(\d{2,4}))?\b/);
  if (sharedMonth) {
    const month = Number(sharedMonth[2]);
    const yearRaw = sharedMonth[3] ? Number(sharedMonth[3]) : currentYear;
    const year = yearRaw < 100 ? 2000 + yearRaw : yearRaw;
    const days = sharedMonth[1].split(/\s*[,;]\s*|\s+va\s+/).map(Number).filter(Number.isInteger);
    const parsed = days.map(day => toIso(day, month, year)).filter(Boolean);
    if (parsed.length) return [...new Set(parsed)].sort();
  }

  // Hỗ trợ danh sách ngày đầy đủ, ví dụ “15/12, 16/12 và 17/12”.
  const individual = text.match(/\b\d{1,2}[\/.-]\d{1,2}(?:[\/.-]\d{2,4})?\b/g) || [];
  return [...new Set(individual.map(item => workNDate(item)).filter(Boolean))].sort();
}

function workNWeekdayDates(value) {
  const text = workNText(value);

  const weekdayMap = [
    { re: /chu nhat/, day: 0 },
    { re: /thu\s*(?:hai|2)/, day: 1 },
    { re: /thu\s*(?:ba|3)/, day: 2 },
    { re: /thu\s*(?:tu|4)/, day: 3 },
    { re: /thu\s*(?:nam|5)/, day: 4 },
    { re: /thu\s*(?:sau|6)/, day: 5 },
    { re: /thu\s*(?:bay|7)/, day: 6 }
  ];

  let selected = weekdayMap
    .filter(item => item.re.test(text))
    .map(item => item.day);

  if (
    /thu hai den thu sau/.test(text) ||
    /cac ngay trong tuan|cac ngay lam viec/.test(text)
  ) {
    selected = [1, 2, 3, 4, 5];
  }

  if (!selected.length && /cac ngay cuoi tuan/.test(text)) {
    selected = [0, 6];
  }

  if (!selected.length) return [];

  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Ho_Chi_Minh",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const v = Object.fromEntries(parts.map(x => [x.type, x.value]));

  const today = new Date(Date.UTC(
    Number(v.year),
    Number(v.month) - 1,
    Number(v.day)
  ));

  const monday = new Date(today);
  const currentWeekday = monday.getUTCDay();

  monday.setUTCDate(
    monday.getUTCDate() - ((currentWeekday + 6) % 7)
  );

  if (
    /tuan sau|tuan toi/.test(text) ||
    (
      (currentWeekday === 0 || currentWeekday === 6) &&
      !/tuan nay/.test(text)
    )
  ) {
    monday.setUTCDate(monday.getUTCDate() + 7);
  }

  return [...new Set(selected)]
    .sort((a, b) => a - b)
    .map(day => {
      const d = new Date(monday);

      d.setUTCDate(
        d.getUTCDate() + (day === 0 ? 6 : day - 1)
      );

      return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}-${String(d.getUTCDate()).padStart(2, "0")}`;
    })
    .sort();
}
function parseWorkNaturalIntent(prompt, context = {}) {
  const p=String(prompt || "").trim(), n=workNText(p); if(!p) return null;
  const projectMatch=p.match(/(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s*[:：]?\s*(.+?)(?=\s+(?:mục\s+nhỏ|mục\s+con|ngày|đầu\s+việc|việc)\b|[,;]|$)/i);
  const subMatch=p.match(/(?:mục\s+nhỏ|mục\s+con|mục(?!\s+lớn))\s*[:：]?\s*(.+?)(?=\s+(?:vào|trong|thuộc|của|ngày|hôm|mai|thành|sang)\b|[,;]|$)/i);
  const project=projectMatch ? workNClean(projectMatch[1]) : "";
  const subtask=subMatch ? workNClean(subMatch[1]) : "";
  const date=workNDate(p);
  const base={};
  if(project){ base.query=project; } else if(context.taskId){ base.taskId=context.taskId; if(context.title) base.query=context.title; }
  if(subtask){
    base.subtaskTitle=subtask;
    if(context.subtaskId && workNText(context.subtaskTitle)!==workNText(subtask)) { delete base.subtaskId; delete base.date; }
  }
  else if(context.subtaskId){ base.subtaskId=context.subtaskId; if(context.subtaskTitle) base.subtaskTitle=context.subtaskTitle; }
  if(date) base.date=date;
  else if(context.date && !(subtask && context.subtaskTitle && workNText(context.subtaskTitle)!==workNText(subtask))) base.date=context.date;
  const clean=workNClean;
  let m;

  // Mở/xem ngày cụ thể trong mục nhỏ phải đọc đúng ngày và chuyển lựa chọn
  // giao diện, không chỉ trả danh sách ngày trong nội dung chat.
  m=p.match(/^(?:hãy\s+)?(?:mở|xem|đọc|chọn|vào)\s+(?:chi\s+tiết\s+)?ngày\s+(.+)$/i);
  if(m && (context.subtaskId || subtask)) {
    const targetDate=workNDate(`ngày ${m[1]}`);
    if(targetDate) return {action:"work_read",args:{...base,date:targetDate}};
  }

  // Tạo nhiều ngày khi người dùng nói gọn trong mục nhỏ hiện hành.
  m=p.match(/^(?:hãy\s+)?(?:thêm|tạo|lập)\s+(?:các\s+)?ngày\s+(.+)$/i);
  if(m && (context.subtaskId || subtask)) {
    const dates=workNParseDateList(m[1]);
    if(dates.length > 1) { const batchBase={...base}; delete batchBase.date; return {action:"work_add_progress_days",args:{...batchBase,dates}}; }
    if(dates.length === 1) return {action:"work_add_progress",args:{...base,date:dates[0],createDay:true,content:""}};
  }
    // Báo cáo trạng thái đầu việc của một mục nhỏ.
  m=p.match(/^(?:hãy\s+)?(?:kiểm tra|xem|liệt kê|báo cáo)\s+.*?(?:việc nào|đầu việc nào|những việc)\s+.*?(?:của|trong)\s+(?:mục\s+nhỏ|mục\s+con)\s*[:：]?\s*(.+?)(?:\s+(?:đã|chưa|xong|hoàn\s+thành|hoàn\s+tất).*)?$/i);

  if(m && (context.taskId || project)) {
    return {
      action: "work_read",
      args: {
        ...base,
        subtaskTitle: clean(m[1])
      }
    };
  }

  m=p.match(/^(?:(?:anh\s+)?(?:muốn\s+)?)?(?:hãy\s+)?(?:tạo|thêm|lập)\s+(?:(?:một|1)\s+)?(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s*[:：]?\s*(.+)$/i);
  if(m) return {action:"work_create",args:{title:clean(m[1])}};
  m=p.match(/^(?:hãy\s+)?(?:đổi\s+tên|sửa|đổi)\s+(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s+(.+?)\s+(?:thành|là)\s+(.+)$/i);
  if(m) return {action:"work_update",args:{query:clean(m[1]),title:clean(m[2])}};
  m=p.match(/^(?:hãy\s+)?(?:xóa|bỏ|loại\s+bỏ)\s+(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s*[:：]?\s*(.+)$/i);
  if(m) return {action:"work_delete",args:{query:clean(m[1])}};

  m=p.match(/^(?:hãy\s+)?(?:thêm|tạo|lập|bổ\s+sung)\s+(?:các\s+)?(?:mục\s+nhỏ|mục\s+con|mục)\s+(.+?)\s+(?:vào|trong)\s+(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s*[:：]?\s*(.+)$/i);
  if(m){ const titles=m[1].split(/,|;|\s+và\s+/i).map(clean).filter(Boolean).slice(0,30); return {action:"work_create_subtask",args:{query:clean(m[2]),titles}}; }
  m=p.match(/^(?:hãy\s+)?(?:thêm|tạo|lập|bổ\s+sung)\s+(?:các\s+)?(?:mục\s+nhỏ|mục\s+con)\s*[:：]?\s*(.+)$/i);
  if(m && (context.taskId || project)) {
    const titles=m[1].split(/,|;|\s+và\s+/i).map(clean).filter(Boolean).slice(0,30);
    if(titles.length) return {action:"work_create_subtask",args:{...base,...(titles.length>1?{titles}:{title:titles[0]})}};
  }
  m=p.match(/^(?:hãy\s+)?(?:thêm|tạo|lập)\s+(.+?)\s+(?:vào|trong)\s+(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s*[:：]?\s*(.+)$/i);
  if(m && !/^(?:việc|đầu\s+việc|công\s+việc)\b/i.test(m[1])) {
    const titles=m[1].split(/,|;|\s+và\s+/i).map(clean).filter(Boolean).slice(0,30);
    if(titles.length) return {action:"work_create_subtask",args:{query:clean(m[2]),titles}};
  }
  m=p.match(/^(?:hãy\s+)?(?:đổi\s+tên|sửa|đổi)\s+(?:mục\s+nhỏ|mục\s+con)\s+(.+?)\s+(?:thành|là)\s+(.+)$/i);
  if(m) return {action:"work_update_subtask",args:{...base,subtaskTitle:clean(m[1]),title:clean(m[2])}};
  m=p.match(/^(?:hãy\s+)?(?:xóa|bỏ|loại\s+bỏ)\s+(?:mục\s+nhỏ|mục\s+con)\s*[:：]?\s*(.+)$/i);
  if(m) return {action:"work_delete_subtask",args:{...base,subtaskTitle:clean(m[1])}};

  m=p.match(/^(?:(?:hôm\s+nay|mai|ngày\s+mai)\s+)?(?:anh\s+)?(?:làm|mở|xem|đọc|chọn|vào|bắt\s+đầu\s+với)\s+(?:mục\s+lớn|dự\s+án|công\s+việc\s+lớn)\s*[:：]?\s*(.+)$/i);
  if(m) return {action:"work_read",args:{query:clean(m[1])}};
  m=p.match(/^(?:anh\s+)?(?:mở|xem|đọc|chọn|chuyển\s+sang|vào|làm)\s+(?:mục\s+nhỏ|mục\s+con)\s*[:：]?\s*(.+)$/i);
  if(m && (context.taskId || project)) return {action:"work_read",args:{...base,subtaskTitle:clean(m[1])}};
  m=p.match(/^(?:(?:hôm\s+nay|mai|ngày\s+mai)\s+)?(?:anh\s+)?(?:làm|chọn|chuyển\s+sang|mở)\s+mục\s+(?!lớn\b|nhỏ\b|con\b)(.+)$/i);
  if(m && context.taskId) {
    const selected=clean(m[1]);
    const args={...base,subtaskTitle:selected};
    if(context.subtaskTitle && workNText(context.subtaskTitle)!==workNText(selected)) delete args.subtaskId;
    // Chọn mục nhỏ mới thì bỏ ngày của mục nhỏ cũ; ngày sẽ được chọn riêng.
    delete args.date;
    return {action:"work_read",args};
  }
  m=p.match(/^(?:anh\s+)?(?:chọn|chuyển\s+sang|mở)\s+mục\s+(.+)$/i);
  if(m && context.taskId) {
    const selected=clean(m[1]);
    const args={...base,subtaskTitle:selected};
    if(context.subtaskTitle && workNText(context.subtaskTitle)!==workNText(selected)) delete args.subtaskId;
    delete args.date;
    return {action:"work_read",args};
  }

  m=p.match(/^(?:hãy\s+)?(?:xóa|bỏ|loại\s+bỏ)\s+ngày\s+(.+)$/i);
  if(m && date) return {action:"work_delete_progress",args:{...base,date}};
  m=p.match(/^(?:hãy\s+)?(?:đổi|chuyển)\s+ngày\s+(.+?)\s+(?:thành|sang)\s+ngày\s+(.+)$/i);
  if(m){const oldDate=workNDate(m[1]),newDate=workNDate(m[2]);if(oldDate&&newDate)return {action:"work_update_progress",args:{...base,date:oldDate,newDate}};}
    // Thêm nhiều ngày hoặc các ngày trong tuần vào một mục nhỏ.
  m=p.match(/^(?:hãy\s+)?(?:thêm|tạo|lập)\s+(.+?)\s+(?:vào|trong)\s+(?:mục\s+nhỏ|mục\s+con)\s*[:：]?\s*(.+)$/i);

  if(m) {
    const targetSubtask = clean(m[2]);

    const dateList = workNParseDateList(m[1]);
    const weekdayList = workNWeekdayDates(m[1]);

    const dates = dateList.length ? dateList : weekdayList;

    if(dates.length) {
      return {
        action: "work_add_progress_days",
        args: {
          ...base,
          subtaskTitle: targetSubtask,
          dates
        }
      };
    }
  }
  m=p.match(/^(?:hãy\s+)?(?:thêm|tạo|lập)\s+(?:một\s+)?ngày\s+(.+)$/i);
  if(m && date) return {action:"work_add_progress",args:{...base,date,createDay:true,content:""}};

  const ordinal=n.match(/\b(?:viec|dau viec|muc)\s+(?:thu\s+)?(?:so\s+)?(\d+|mot|hai|ba|bon|tu|nam|sau|bay|tam|chin|muoi)\b/);
  const words={mot:1,hai:2,ba:3,bon:4,tu:4,nam:5,sau:6,bay:7,tam:8,chin:9,muoi:10};
  const itemNo=ordinal ? (Number(ordinal[1]) || words[workNText(ordinal[1])] || 0) : 0;
  const hasSub=context.subtaskId || subtask;
  m=p.match(/^(?:hãy\s+)?(?:xóa|bỏ|loại\s+bỏ)\s+(?:(?:đầu\s+việc|việc)\s+)?(?:thứ\s+)?(\d+)\s*(?:đi)?[.!]?$/i);
  if(m && hasSub) return {action:"work_remove_progress_item",args:{...base,itemNumber:Number(m[1])}};
  m=p.match(/^(?:hãy\s+)?(?:xóa|bỏ|loại\s+bỏ)\s+(?:(?:đầu\s+việc|việc)\s+)?(.+?)(?:\s+đi)?[.!]?$/i);
  if(m && hasSub && !/^(?:ngày|mục\s+nhỏ|mục\s+con|mục\s+lớn|dự\s+án)\b/i.test(m[1])){
    const target=clean(m[1]).replace(/^(?:cái\s+)?(?:đầu\s+việc|việc)\s+/i,"");
    if(target && !/\bngày\s+\d/.test(target)) return {action:"work_remove_progress_item",args:{...base,...(itemNo ? {itemNumber:itemNo} : {itemText:target})}};
  }
  m=p.match(/^(?:hãy\s+)?(?:sửa|đổi|thay|chỉnh)\s+(?:(?:đầu\s+việc|việc)\s+)?(.+?)\s+(?:thành|bằng)\s+(.+)$/i);
  if(m && hasSub) return {action:"work_update_progress_item",args:{...base,itemText:clean(m[1]),newText:clean(m[2])}};
  m=p.match(/^(?:hãy\s+)?(?:đánh\s+dấu\s+)?(?:đầu\s+việc\s+)?(?:việc\s+)?(?:số\s+)?(\d+)\s*(?:đã\s+)?(?:xong|hoàn\s+thành|hoàn\s+tất)(?:\s+rồi)?[.!]?$/i);
  if(m && hasSub) return {action:"work_update_progress_item",args:{...base,itemNumber:Number(m[1]),completed:true}};
  m=p.match(/^(?:đầu\s+việc|việc|mục)\s+(?:số\s+)?(\d+)\s+(?:đã\s+)?(?:xong|hoàn\s+thành|hoàn\s+tất)(?:\s+rồi)?[.!]?$/i) || p.match(/^(\d+)\s*[.)]\s*.+?\s+(?:đã\s+)?(?:xong|hoàn\s+thành|hoàn\s+tất)(?:\s+rồi)?[.!]?$/i);
  if(m && hasSub) return {action:"work_update_progress_item",args:{...base,itemNumber:Number(m[1]),completed:true}};
  m=p.match(/^(?:cái\s+)?(?:(?:đầu\s+việc|việc)\s+)?(.+?)\s+(?:đã\s+)?(?:xong|hoàn\s+thành|hoàn\s+tất)(?:\s+rồi)?[.!]?$/i);
  if(m && hasSub && !/^(?:mục\s+lớn|dự\s+án|mục\s+nhỏ|ngày)\b/i.test(m[1])){
    const target=clean(m[1]).replace(/^(?:cái\s+)?(?:đầu\s+việc|việc)\s+/i,"");
    if(target && !/^(?:tất cả|toàn bộ)/i.test(target)) return {action:"work_update_progress_item",args:{...base,itemText:target,completed:true}};
  }

  const listLines=workNList(p).split("\n");
  const listStart=listLines.findIndex(line=>/^(?:1\s*[.)\-:]\s+|[-*•]\s+)/.test(line));
  const list=listStart>=0 ? listLines.slice(listStart).filter(line=>/^(?:\d+\s*[.)\-:]\s+|[-*•]\s+)/.test(line)).join("\n") : "";
  const addVerb=/\b(?:thêm|bổ sung|ghi|đưa vào|làm thêm|thực hiện thêm)\b/i.test(p);
  const naturalStart=/^(?:(?:ngày\s+mai|mai|hôm\s+nay|ngày\s+\d{1,2}[\/.-]\d{1,2}(?:[\/.-]\d{2,4})?)\s+)?(?:anh\s+)?(?:bắt\s+đầu\s+)?(?:làm|thực hiện|tiến hành)\s+/i.test(p);
  if((addVerb||naturalStart||list) && (context.taskId||project||hasSub)){
    let content=list;
    if(!content){
      content=p.replace(/^(?:hãy\s+)?(?:thêm|bổ\s+sung|ghi|đưa\s+vào|làm\s+thêm|thực\s+hiện\s+thêm)\s+/i,"")
        .replace(/^(?:các\s+)?(?:đầu\s+việc|công\s+việc|việc)\s*[:：]?\s*/i,"")
        .replace(/^(?:(?:ngày\s+mai|mai|hôm\s+nay|ngày\s+\d{1,2}[\/.-]\d{1,2}(?:[\/.-]\d{2,4})?)\s+)?(?:anh\s+)?(?:bắt\s+đầu\s+)?(?:làm|thực hiện|tiến hành)\s+/i,"")
        .replace(/\s+(?:vào|trong)\s+ngày\s+.+$/i,"")
        .replace(/\s+(?:cho|trong)\s+(?:mục\s+nhỏ|mục\s+con|mục)\s+.+$/i,"");
      content=clean(content);
    }
    if(content) return {action:"work_add_progress",args:{...base,content:workNList(content)}};
  }
  return null;
}

const parsedWorkIntent = isWorkContextActive
  ? parseWorkNaturalIntent(originalPromptForIntent, workContext || {})
  : null;

// Nhận diện ý định Note theo ngôn ngữ tự nhiên.
// Ưu tiên câu lệnh rõ ràng; dữ liệu riêng tư vẫn chỉ được xử lý ở trình duyệt.
const noteCreateCommand = isNoteContextActive && !explicitWorkRequest && (
  /^(?:hay\s+)?(?:tao|lap|them)\s+(?:(?:1|mot)\s+)?(?:(?:muc|ghi chu|note|viec)\s+)?moi\b/.test(normalizedPromptForIntent) ||
  /^(?:note|ghi chu|muc|viec)\s+moi\b/.test(normalizedPromptForIntent) ||
  /^(?:them|tao)\s*[:：-]/.test(normalizedPromptForIntent) ||
  /^(?:ghi lai|luu lai|ghi nho|luu y|nhat ky|ghi chu|luu giup)\b/.test(normalizedPromptForIntent)
);

const noteDeleteCommand = isNoteContextActive && !explicitWorkRequest &&
  /^(?:hay\s+)?(?:xoa|bo|delete|remove)\b/.test(normalizedPromptForIntent);
const noteDeleteCurrentMatch = noteDeleteCommand && Boolean(noteContext?.noteId) &&
  /^(?:hay\s+)?(?:xoa|bo|delete|remove)\s+(?:(?:ghi\s+chu|note)\s+)?(?:nay|do|dang\s+mo|dang\s+xem)[.!? ]*$/i.test(normalizedPromptForIntent);
const noteDeleteItemCurrentMatch = noteDeleteCommand && Boolean(noteContext?.noteId) &&
  /\s+trong\s+(?:(?:ghi\s+chu|note)\s+)?(?:nay|do|dang\s+mo|dang\s+xem)[.!? ]*$/i.test(normalizedPromptForIntent);
const noteCurrentTitleUpdateMatch = isNoteContextActive && !explicitWorkRequest && Boolean(noteContext?.noteId)
  ? originalPromptForIntent.match(/^(?:đổi|sửa|đặt lại)\s+(?:tên|tiêu đề)\s+(?:(?:ghi\s+chú|note)\s+)?(?:này|đó)\s+(?:thành|là)\s+([\s\S]+)$/i)
  : null;
const noteCurrentBodyUpdateMatch = isNoteContextActive && !explicitWorkRequest && Boolean(noteContext?.noteId)
  ? originalPromptForIntent.match(/^(?:thay|sửa|viết lại)\s+(?:nội dung)\s+(?:(?:ghi\s+chú|note)\s+)?(?:này|đó)\s*(?:thành|là|[:：])\s*([\s\S]+)$/i)
  : null;

function getVietnamDateParts() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Ho_Chi_Minh",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return {
    year: Number(values.year),
    month: Number(values.month),
    day: Number(values.day)
  };
}

function toISODateParts(year, month, day) {
  const date = new Date(Date.UTC(year, month - 1, day));
  return {
    year: date.getUTCFullYear(),
    month: date.getUTCMonth() + 1,
    day: date.getUTCDate()
  };
}

function parseNoteReminder(text, fallbackDateText = "") {
  const original = String(text || "");
  const normalized = original.normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .toLocaleLowerCase("vi");

  const reminderStart = normalized.search(/(?:dat\s+lich\s+)?nhac(?:\s+nho)?\b/);
  if (reminderStart < 0) return { text: original.trim(), reminderAt: "" };

  const clause = normalized.slice(reminderStart);
  const timeMatch = clause.match(/(?:\bluc\s*)?(\d{1,2})(?:\s*[:h]\s*(\d{2}))?\s*gio(?:\s*(sang|trua|chieu|toi))?/);
  if (!timeMatch) return { text: original.trim(), reminderAt: "" };

  let hour = Number(timeMatch[1]);
  const minute = Number(timeMatch[2] || 0);
  const period = timeMatch[3] || "";
  if (hour > 23 || minute > 59) return { text: original.trim(), reminderAt: "" };
  if ((period === "chieu" || period === "toi") && hour < 12) hour += 12;
  if (period === "sang" && hour === 12) hour = 0;
  if (period === "trua" && hour < 11) hour += 12;

  const dateSource = `${normalized} ${String(fallbackDateText || "")
    .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d").toLowerCase()}`;
  const today = getVietnamDateParts();
  let target = today;

  if (/\bngay\s+mai\b|\bmai\b/.test(dateSource)) {
    target = toISODateParts(today.year, today.month, today.day + 1);
  } else {
    const dateMatch = dateSource.match(/\bngay\s+(\d{1,2})(?:[\/-]|\s+thang\s+)(\d{1,2})(?:[\/-](\d{2,4}))?/);
    if (dateMatch) {
      let year = dateMatch[3] ? Number(dateMatch[3]) : today.year;
      if (year < 100) year += 2000;
      target = toISODateParts(year, Number(dateMatch[2]), Number(dateMatch[1]));
    }
  }

  const pad = value => String(value).padStart(2, "0");
  const reminderAt = `${target.year}-${pad(target.month)}-${pad(target.day)}T${pad(hour)}:${pad(minute)}`;

  // Bỏ riêng phần nhắc khỏi tiêu đề/nội dung, không làm mất phần ghi chú trước đó.
  const originalClauseMatch = original.match(/(?:đặt\s+lịch\s+)?nhắc(?:\s+nhở)?[\s\S]*$/i);
  const cleaned = originalClauseMatch
    ? original.slice(0, originalClauseMatch.index).replace(/[\s,;:.!-]+$/, "").trim()
    : original.trim();

  return { text: cleaned, reminderAt };
}

function splitNoteList(text) {
  return String(text || "")
    .replace(/\s+(?=\d+\s*[.)\-:]\s*\S)/g, "\n")
    .replace(/\s+(?=[-*•]\s+\S)/g, "\n")
    .trim();
}

function parseNoteCreatePrompt(prompt) {
  let remainder = String(prompt || "").trim();
  remainder = remainder.replace(
    /^(?:hãy\s+)?(?:(?:tạo|lập|thêm)\s+(?:(?:1|một)\s+)?(?:(?:mục|ghi\s+chú|note|việc)\s+)?mới|(?:note|ghi\s+chú|mục|việc)\s+mới|(?:tạo|thêm)|ghi\s+lại|lưu\s+lại|ghi\s+nhớ|lưu\s+ý|nhật\s+ký|ghi\s+chú(?:\s+giúp)?|ghi\s+lại\s+giúp|lưu\s+giúp)\s*/i,
    ""
  ).trim();
  remainder = remainder.replace(/^(?:(?:giúp\s+(?:anh|em|mình))|(?:anh|em|mình))\s*/i, "").trim();
  remainder = remainder.replace(/^[,;:：\-–]+\s*/, "");
  remainder = remainder.replace(/^(?:về|rằng|nội\s+dung(?:\s+sau)?|như\s+sau)\s*[:：-]?\s*/i, "").trim();

  const reminder = parseNoteReminder(remainder);
  remainder = reminder.text;
  if (!remainder) return { title: "", body: "", reminderAt: reminder.reminderAt };

  // Dạng ghi rõ tiêu đề và nội dung.
  const explicit = remainder.match(/^(?:tiêu\s+đề|tên)\s*[:：]\s*([\s\S]+?)(?:\n|\s+(?:nội\s+dung)\s*[:：])([\s\S]*)$/i);
  if (explicit) {
    return {
      title: explicit[1].trim(),
      body: explicit[2].replace(/^\s*(?:nội\s+dung)\s*[:：]?\s*/i, "").trim(),
      reminderAt: reminder.reminderAt
    };
  }

  // Nếu có danh sách gạch đầu dòng, phần đầu là tiêu đề và phần sau là nội dung.
  const marker = remainder.match(/(?:^|\s)(?=1\s*[.)\-:]\s*\S|[-*•]\s+\S)/);
  if (marker) {
    const markerIndex = marker.index + (marker[0].startsWith(" ") ? 1 : 0);
    const title = remainder.slice(0, markerIndex).trim();
    const body = splitNoteList(remainder.slice(markerIndex));
    return {
      title: title || (body.split(/\r?\n/)[0] || "").slice(0, 60),
      body,
      reminderAt: reminder.reminderAt
    };
  }

  // Ghi nhanh không cần đặt tiêu đề: lấy câu đầu làm tiêu đề, giữ nguyên toàn bộ nội dung.
  const firstLine = remainder.split(/\r?\n/).map(line => line.trim()).find(Boolean) || remainder;
  const title = firstLine.replace(/[.!?。]+$/, "").slice(0, 60).trim() || "Ghi chú mới";
  return { title, body: remainder, reminderAt: reminder.reminderAt };
}
function parseNoteDeleteTarget(prompt) {
  let value = String(prompt || "").trim().replace(
    /^(?:hãy\s+)?(?:xóa|bỏ|delete|remove)\s+/i,
    ""
  ).trim();

  value = value.replace(/^(?:(?:ghi\s+chú|note|mục|đầu\s+việc|nội\s+dung|việc)\s+)/i, "").trim();
  value = value.replace(/^[0-9]+\s*[.)\-:]\s*/, "").trim();

  const inNote = value.match(/^(.+?)\s+trong\s+(?:mục|ghi\s+chú|note)\s+(.+)$/i);
  if (inNote) {
    return {
      query: inNote[2].trim(),
      itemQuery: inNote[1].trim(),
      targetType: "item"
    };
  }

  return { query: value.replace(/[.!?]+$/, ""), itemQuery: "", targetType: "auto" };
}

const parsedNoteCreate = noteCreateCommand
  ? parseNoteCreatePrompt(originalPromptForIntent)
  : null;
const parsedNoteDeleteTarget = noteDeleteCommand
  ? parseNoteDeleteTarget(originalPromptForIntent)
  : null;

// Bổ sung nội dung bằng cách nêu tên ghi chú và nội dung mới tự nhiên.
const noteNaturalAppendMatch = originalPromptForIntent.match(
  /^(.+?)\s+(?:có|gồm|bao gồm)\s+\d+\s+(?:việc|mục|nội\s+dung|cuộc\s+hẹn)\s*[:：]?\s*([\s\S]+)$/i
);
const parsedNaturalAppend = isNoteContextActive && !explicitWorkRequest && noteNaturalAppendMatch
  ? (() => {
      const reminder = parseNoteReminder(noteNaturalAppendMatch[2], noteNaturalAppendMatch[1]);
      return {
        query: noteNaturalAppendMatch[1].trim(),
        appendBody: splitNoteList(reminder.text),
        reminderAt: reminder.reminderAt
      };
    })()
  : null;

const noteReminderOnly = isNoteContextActive && !explicitWorkRequest &&
  /^(?:hãy\s+)?(?:đặt\s+lịch\s+)?nhắc(?:\s+nhở)?\b/i.test(originalPromptForIntent);
const parsedReminderOnly = noteReminderOnly
  ? parseNoteReminder(originalPromptForIntent)
  : null;

const noteAppendMatch = String(body?.prompt || "").match(
  /(?:thêm|bổ sung|ghi thêm|viết thêm|chèn thêm)(?:\s+(?:một|1))?\s*(?:(?:nội dung|mục|việc|đoạn|ý|thông tin)\s*)?(?:vào\s+(?:(?:ghi\s+chú|note)\s+)?(?:này|đó)\s*)?[:：]?\s*(.+)$/i
);
const isNoteAppendFollowup = (currentModule === "note" || explicitNoteRequest) &&
  Boolean(noteContext) && Boolean(noteAppendMatch) && !explicitWorkRequest;

const isSingleProgressItemRemoval =
  isWorkContextActive &&
  !/(?:^|\s)(?:bo|xoa|loai bo)\s+(?:muc\s+(?:nho|con|lon)|thu muc nho)\b/.test(normalizedPromptForIntent) &&
  /(?:^|\s)(?:bo|xoa|loai bo)\s+(?:muc|dong|viec nho|viec)\s*[:：]?\s*(?!ngay\b)\S/
    .test(normalizedPromptForIntent);

// Nhận diện hoàn thành một mục, kể cả khi có tên dự án ở đầu câu.
const completionByNumber = normalizedPromptForIntent.match(
  /(?:\b(?:muc|viec)\s*)?(\d+)\s*[.)\-:]\s*(.*?)\s*(?:da\s*)?(?:xong|hoan thanh|hoan tat)[.! ]*$/
);
const completionByText = normalizedPromptForIntent.match(
  /(?:\b(?:viec|muc)\s+)(.+?)\s+(?:da\s*)?(?:xong|hoan thanh|hoan tat)[.!? ]*$/i
) || normalizedPromptForIntent.match(
  /(?:hoan thanh|danh dau(?: la)? hoan thanh)\s+(?!(?:cac cong viec|toan bo|tat ca|ngay|cong viec ngay)\b)(.+)$/i
);
const itemEditMatch = body?.prompt?.match(
  /(?:đổi tên|đổi|thay|sửa)\s+(?:nội dung\s+)?(?:(?:mục\s+)?(?:công việc|việc|mục)\s+)?(.+?)\s+thành\s+(.+)$/i
);
const isSingleProgressItemUpdate = isWorkContextActive &&
  (Boolean(completionByNumber) || Boolean(completionByText) || Boolean(itemEditMatch));

const dateQueryMatch = normalizedPromptForIntent.match(
  /(?:\bngay\s*)?(\d{1,2})[\/-](\d{1,2})(?:[\/-](\d{2,4}))?/
);
const isWorkDateQuery = isWorkContextActive && Boolean(dateQueryMatch) &&
  /(?:bao nhieu|con viec nao|viec nao|chua thuc hien|con lai|co bao nhieu)/.test(normalizedPromptForIntent);
const isDayCompletion = isWorkContextActive && Boolean(dateQueryMatch) &&
  /(?:hoan thanh|da xong|xong het|tat ca.*(?:viec|muc|dau viec))/.test(normalizedPromptForIntent) &&
  !/(?:bao nhieu|con viec nao|viec nao|chua thuc hien|con lai)/.test(normalizedPromptForIntent);
const isAllWorkComplete = isWorkContextActive && (
  /(?:tat ca|toan bo|het|moi)\s+(?:cac\s+)?(?:cong viec|viec|muc|dau viec)(?:\s+trong ngay)?\s*(?:(?:deu|da)\s*)?(?:xong|hoan thanh|hoan tat)/.test(normalizedPromptForIntent) ||
  /(?:danh dau|hoan thanh)\s+(?:tat ca|toan bo)\s+(?:cac\s+)?(?:cong viec|viec|muc|dau viec)/.test(normalizedPromptForIntent)
);
const isCompletedWorkSearch = isWorkContextActive &&
  /(?:tat ca|cac|nhung)?\s*(?:cong viec|du an)\s*(?:nao\s*)?(?:da\s*)?(?:xong|hoan thanh|hoan tat)/.test(normalizedPromptForIntent);

let action = mode === "assistant"
  ? (
      ["answer", "clarify"].includes(plan?.action)
        ? plan.action
        : "answer"
    )
  : noteDeleteCommand && parsedNoteDeleteTarget?.query
    ? (parsedNoteDeleteTarget.targetType === "item" ? "note_remove_item" : "note_delete")
    : noteCreateCommand && parsedNoteCreate?.title
      ? "note_create"
      : parsedNaturalAppend?.query && parsedNaturalAppend?.appendBody
        ? "note_update"
        : (noteCurrentTitleUpdateMatch || noteCurrentBodyUpdateMatch)
          ? "note_update"
          : noteReminderOnly && parsedReminderOnly?.reminderAt
          ? "note_reminder"
          : isNoteAppendFollowup
            ? "note_update"
            : isNoteDateLookup
              ? "note_search"
              : parsedWorkIntent?.action
                ? parsedWorkIntent.action
                : isSingleProgressItemRemoval
        ? "work_remove_progress_item"
        : isSingleProgressItemUpdate
          ? "work_update_progress_item"
          : isDayCompletion
            ? "work_update_progress"
            : isAllWorkComplete
              ? "work_complete"
              : isWorkDateQuery
                ? "work_read"
                : isCompletedWorkSearch
                  ? "work_search"
                  : (
                      allowedActions.includes(plan?.action)
                        ? plan.action
                        : "clarify"
                    );

const isNoteAction = action.startsWith("note_");
const isWorkAction = action.startsWith("work_");
const isHealthAction = action.startsWith("health_");


const moduleId = isNoteAction
  ? "note"
  : isWorkAction
    ? "work"
    : isHealthAction
      ? "health"
      : mode === "assistant"
        ? "general"
        : allowedModules.includes(plan?.module)
          ? plan.module
          : "general";


  const isRootAdmin = auth.role === "admin";

  // Kiểm tra quyền trang trước khi trả lệnh điều hướng.
  if (
  (action === "open_page" || isNoteAction || isWorkAction || isHealthAction) &&
  moduleId !== "general"
) {

    if (moduleId === "admin" && !isRootAdmin) {
      return jsonResponse({
        success: false,
        error: "PAGE_PERMISSION_DENIED",
        message: "Bạn chưa được cấp quyền truy cập mục Admin."
      }, 403);
    }

    if (
      !isRootAdmin &&
      auth.permissions?.[moduleId] !== true
    ) {
      return jsonResponse({
        success: false,
        error: "PAGE_PERMISSION_DENIED",
        page: moduleId,
        message: `Bạn chưa được Admin cấp quyền truy cập mục ${moduleId}.`
      }, 403);
    }
  }


const rawArgs =
  plan?.args && typeof plan.args === "object"
    ? plan.args
    : {};


const safeArgs = {};

if (isNoteAction) {
  const hasArg = key =>
    Object.prototype.hasOwnProperty.call(rawArgs, key);

  const copyString = (key, maxLength) => {
    if (!hasArg(key)) return;

    if (typeof rawArgs[key] === "string") {
      const value = rawArgs[key].slice(0, maxLength);
      if (key !== "content" || value.trim()) safeArgs[key] = value;
    }
  };

  if ([
    "note_search",
    "note_read",
    "note_update",
    "note_reminder",
    "note_delete",
    "note_remove_item"
  ].includes(action)) {
    copyString("query", 300);
    copyString("itemQuery", 500);
    copyString("noteId", 128);
    if (hasArg("itemIndex") && Number.isInteger(rawArgs.itemIndex)) {
      safeArgs.itemIndex = rawArgs.itemIndex;
    }
  }

  if (action === "note_create" || action === "note_update") {
    copyString("title", 300);
    copyString("body", 10000);
    copyString("noteId", 128);
    copyString("appendBody", 10000);
  }

  if (
    action === "note_create" ||
    action === "note_update" ||
    action === "note_reminder"
  ) {
    copyString("reminderAt", 30);
  }
}

if (action === "note_create" && noteCreateCommand && parsedNoteCreate?.title) {
  safeArgs.title = parsedNoteCreate.title.slice(0, 300);
  safeArgs.body = parsedNoteCreate.body.slice(0, 10000);
  if (parsedNoteCreate.reminderAt) safeArgs.reminderAt = parsedNoteCreate.reminderAt;
  else delete safeArgs.reminderAt;
  delete safeArgs.query;
  delete safeArgs.noteId;
}

if (action === "note_delete" && noteDeleteCurrentMatch) {
  safeArgs.noteId = noteContext.noteId;
  safeArgs.query = "";
  safeArgs.targetType = "note";
} else if (action === "note_remove_item" && noteDeleteItemCurrentMatch && parsedNoteDeleteTarget) {
  safeArgs.noteId = noteContext.noteId;
  safeArgs.query = "";
  safeArgs.itemQuery = (parsedNoteDeleteTarget.itemQuery || parsedNoteDeleteTarget.query).slice(0, 500);
  safeArgs.targetType = "item";
} else if (action === "note_delete" && noteDeleteCommand && parsedNoteDeleteTarget?.query) {
  safeArgs.query = parsedNoteDeleteTarget.query.slice(0, 300);
  safeArgs.targetType = parsedNoteDeleteTarget.targetType;
  delete safeArgs.noteId;
}

if (action === "note_remove_item" && noteDeleteCommand && parsedNoteDeleteTarget && !noteDeleteItemCurrentMatch) {
  safeArgs.query = parsedNoteDeleteTarget.query.slice(0, 300);
  safeArgs.itemQuery = (parsedNoteDeleteTarget.itemQuery || parsedNoteDeleteTarget.query).slice(0, 500);
  safeArgs.targetType = "item";
  delete safeArgs.noteId;
}

if (action === "note_update" && noteCurrentTitleUpdateMatch) {
  safeArgs.noteId = noteContext.noteId;
  safeArgs.title = noteCurrentTitleUpdateMatch[1].trim().slice(0, 300);
  delete safeArgs.query;
  delete safeArgs.body;
  delete safeArgs.appendBody;
}

if (action === "note_update" && noteCurrentBodyUpdateMatch) {
  safeArgs.noteId = noteContext.noteId;
  safeArgs.body = noteCurrentBodyUpdateMatch[1].trim().slice(0, 10000);
  delete safeArgs.query;
  delete safeArgs.title;
  delete safeArgs.appendBody;
}

if (action === "note_update" && parsedNaturalAppend) {
  safeArgs.query = parsedNaturalAppend.query.slice(0, 300);
  safeArgs.appendBody = parsedNaturalAppend.appendBody.slice(0, 10000);
  if (parsedNaturalAppend.reminderAt) safeArgs.reminderAt = parsedNaturalAppend.reminderAt;
  else delete safeArgs.reminderAt;
  delete safeArgs.body;
}

if (action === "note_reminder" && parsedReminderOnly?.reminderAt) {
  safeArgs.query = noteContext?.title || safeArgs.query || "";
  if (noteContext?.noteId) safeArgs.noteId = noteContext.noteId;
  safeArgs.reminderAt = parsedReminderOnly.reminderAt;
}

if (action === "note_update" && isNoteAppendFollowup && noteAppendMatch?.[1]) {
  safeArgs.noteId = noteContext.noteId;
  safeArgs.appendBody = noteAppendMatch[1].trim().slice(0, 10000);
  delete safeArgs.query;
  delete safeArgs.body;
}

if (action === "note_search" && isNoteDateLookup) {
  safeArgs.query = /\bmai\b/.test(normalizedPromptForIntent)
    ? "mai"
    : /hom nay/.test(normalizedPromptForIntent)
      ? "hom nay"
      : (safeArgs.query || "");
}

if (isWorkAction) {
  const hasArg = key =>
    Object.prototype.hasOwnProperty.call(rawArgs, key);

  const copyString = (key, maxLength) => {
    if (!hasArg(key)) return;

    if (typeof rawArgs[key] === "string") {
      safeArgs[key] = rawArgs[key].slice(0, maxLength);
    }
  };

  const copyBoolean = key => {
    if (hasArg(key) && typeof rawArgs[key] === "boolean") {
      safeArgs[key] = rawArgs[key];
    }
  };

  if (["work_read", "work_add_progress", "work_update_progress", "work_update_progress_item", "work_remove_progress_item", "work_delete_progress"].includes(action)) {
    if (typeof rawArgs.date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(rawArgs.date)) {
      const [year, month, day] = rawArgs.date.split("-").map(Number);
      const parsedDate = new Date(Date.UTC(year, month - 1, day));
      if (parsedDate.getUTCFullYear() === year && parsedDate.getUTCMonth() === month - 1 && parsedDate.getUTCDate() === day) {
        safeArgs.date = rawArgs.date;
      }
    }
  }

  if ([
    "work_search",
    "work_read",
    "work_update",
    "work_create_subtask",
    "work_update_subtask",
    "work_delete_subtask",
    "work_add_progress",
    "work_add_progress_days",
    "work_update_progress",
    "work_update_progress_item",
    "work_remove_progress_item",
    "work_delete_progress",
    "work_complete",
    "work_delete"
  ].includes(action)) {
    copyString("query", 300);
  }

  copyString("taskId", 128);
  copyString("subtaskId", 128);
  copyString("subtaskTitle", 300);
    if (
    action === "work_add_progress_days" &&
    Array.isArray(rawArgs.dates)
  ) {
    safeArgs.dates = [
      ...new Set(
        rawArgs.dates
          .filter(value =>
            typeof value === "string" &&
            /^\d{4}-\d{2}-\d{2}$/.test(value)
          )
          .slice(0, 31)
      )
    ];
  }
  if (action === "work_create_subtask" && Array.isArray(rawArgs.titles)) {
    safeArgs.titles = rawArgs.titles
      .filter(value => typeof value === "string" && value.trim())
      .slice(0, 30)
      .map(value => value.trim().slice(0, 300));
  }

  if (action === "work_search") {
    copyString("topic", 200);

    if (["all", "pending", "progress", "completed"].includes(rawArgs.status)) {
      safeArgs.status = rawArgs.status;
    }
  }

  if (["work_create", "work_update", "work_create_subtask", "work_update_subtask"].includes(action)) {
    copyString("title", 300);
    copyString("newTitle", 300);
    copyString("topic", 200);

    if (["pending", "progress", "completed"].includes(rawArgs.status)) {
      safeArgs.status = rawArgs.status;
    }
  }

  if (
  action === "work_add_progress" ||
  action === "work_update_progress" ||
  action === "work_update_progress_item" ||
  action === "work_remove_progress_item" ||
  action === "work_delete_progress"
) {
  copyString("content", 10000);
  copyString("newDate", 10);
  copyString("subtaskId", 128);
  copyString("subtaskTitle", 300);
  if (rawArgs.createDay === true) safeArgs.createDay = true;

  if (action === "work_remove_progress_item" || action === "work_update_progress_item") {
    copyString("itemText", 500);
    copyString("itemId", 128);
    if (Number.isInteger(rawArgs.itemNumber) && rawArgs.itemNumber > 0) safeArgs.itemNumber = rawArgs.itemNumber;
  }
  if (action === "work_update_progress_item") {
    copyString("itemId", 128);
    copyString("newText", 1000);
    if (Number.isInteger(rawArgs.itemNumber) && rawArgs.itemNumber >= 1 && rawArgs.itemNumber <= 1000) {
      safeArgs.itemNumber = rawArgs.itemNumber;
    }
  }
    if (
      typeof rawArgs.date === "string" &&
      /^\d{4}-\d{2}-\d{2}$/.test(rawArgs.date)
    ) {
      const [year, month, day] = rawArgs.date.split("-").map(Number);
      const parsedDate = new Date(Date.UTC(year, month - 1, day));

      if (
        parsedDate.getUTCFullYear() === year &&
        parsedDate.getUTCMonth() === month - 1 &&
        parsedDate.getUTCDate() === day
      ) {
        safeArgs.date = rawArgs.date;
      }
    }

    copyBoolean("completed");
  }

  if (
  ["work_update_progress", "work_update_progress_item", "work_remove_progress_item", "work_delete_progress"].includes(action) &&
  Number.isInteger(rawArgs.dayIndex) &&
    rawArgs.dayIndex >= 0 &&
    rawArgs.dayIndex <= 1000
  ) {
    safeArgs.dayIndex = rawArgs.dayIndex;
  }
}

const originalPrompt = typeof body?.prompt === "string"
  ? body.prompt
  : "";

  // =====================================================
// HEALTH AI - CHUẨN HÓA DỮ LIỆU HUYẾT ÁP
// Worker chỉ trích xuất dữ liệu từ câu người dùng.
// Không truy cập hoặc xử lý dữ liệu sức khỏe đã lưu.
// =====================================================

if (isHealthAction) {
  const hasArg = key =>
    Object.prototype.hasOwnProperty.call(rawArgs, key);

  const parseHealthNumber = value => {
    if (typeof value === "number") {
      return Number.isFinite(value) ? value : null;
    }

    if (typeof value === "string") {
      const normalized = value.trim().replace(",", ".");
      if (!normalized) return null;

      const number = Number(normalized);
      return Number.isFinite(number) ? number : null;
    }

    return null;
  };

  const copyHealthNumber = key => {
    if (!hasArg(key)) return;

    const value = parseHealthNumber(rawArgs[key]);

    if (value !== null) {
      safeArgs[key] = value;
    }
  };

  const parseHealthDate = value => {
    if (typeof value !== "string") return null;

    const input = value.trim();

    let match = input.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);

    let year, month, day;

    if (match) {
      year = Number(match[1]);
      month = Number(match[2]);
      day = Number(match[3]);
    } else {
      match = input.match(/^(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})$/);

      if (!match) return null;

      day = Number(match[1]);
      month = Number(match[2]);
      year = Number(match[3]);

      if (year < 100) year += 2000;
    }

    const parsed = new Date(Date.UTC(year, month - 1, day));

    if (
      parsed.getUTCFullYear() !== year ||
      parsed.getUTCMonth() !== month - 1 ||
      parsed.getUTCDate() !== day
    ) {
      return null;
    }

    return [
      String(year).padStart(4, "0"),
      String(month).padStart(2, "0"),
      String(day).padStart(2, "0")
    ].join("-");
  };

  const normalizedHealthPrompt = originalPrompt
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .toLocaleLowerCase("vi");

  const extractPromptDate = () => {
    const iso = originalPrompt.match(/\b(20\d{2}-\d{1,2}-\d{1,2})\b/);

    if (iso) return parseHealthDate(iso[1]);

    const vn = normalizedHealthPrompt.match(
      /\b(?:ngay\s*)?(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})\b/
    );

    if (vn) {
      return parseHealthDate(`${vn[1]}/${vn[2]}/${vn[3]}`);
    }

    return null;
  };

  // =====================================================
// HEALTH AI - TRÍCH XUẤT GIỜ ĐO TỪ CÂU GỐC
// Hỗ trợ 12:00 PM, 05:00 PM và HH:mm.
// Không sử dụng giờ hiện tại để thay thế.
// =====================================================

const extractPromptTime = () => {
  const text = normalizedHealthPrompt;

  const match = text.match(
    /\b(0?[1-9]|1[0-2]|2[0-3]|00):([0-5]\d)\s*(am|pm)?\b/i
  );

  if (!match) return null;

  let hour = Number(match[1]);
  const minute = Number(match[2]);
  const meridiem = String(match[3] || "").toLowerCase();

  if (meridiem === "am") {
    hour = hour === 12 ? 0 : hour;
  } else if (meridiem === "pm") {
    hour = hour === 12 ? 12 : hour + 12;
  }

  if (hour < 0 || hour > 23) return null;

  return (
    String(hour).padStart(2, "0") +
    ":" +
    String(minute).padStart(2, "0")
  );
};

  const extractPromptNumber = patterns => {
    for (const pattern of patterns) {
      const match = normalizedHealthPrompt.match(pattern);

      if (match) {
        const value = parseHealthNumber(match[1]);
        if (value !== null) return value;
      }
    }

    return null;
  };

  const copyDate = key => {
    if (!hasArg(key)) return;

    const value = parseHealthDate(rawArgs[key]);

    if (value) safeArgs[key] = value;
  };

  if (action === "health_bp_add") {
    copyDate("date");

    // Chỉ lấy ngày từ câu người dùng nếu AI chưa trích xuất được.
    if (!safeArgs.date) {
      const date = extractPromptDate();
      if (date) safeArgs.date = date;
    }

    // Giờ trong câu gốc của người dùng được ưu tiên.
// Không để AI tự đổi giờ hoặc lấy giờ máy thay thế.
const promptTime = extractPromptTime();

if (promptTime) {
  safeArgs.time = promptTime;
} else if (hasArg("time")) {
  const aiTime = String(rawArgs.time || "").trim();

  if (/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(aiTime)) {
    safeArgs.time = aiTime;
  }
}
    copyHealthNumber("systolic");
    copyHealthNumber("diastolic");
    copyHealthNumber("pulse");
    copyHealthNumber("glucose");

    // Bổ sung chỉ số trực tiếp từ câu người dùng
    // nếu AI trả về args rỗng hoặc thiếu trường.
    if (safeArgs.systolic === undefined) {
      const value = extractPromptNumber([
        /\btam thu\s*[:：]?\s*(\d+(?:[.,]\d+)?)/,
        /\bchi so tam thu\s*[:：]?\s*(\d+(?:[.,]\d+)?)/
      ]);

      if (value !== null) safeArgs.systolic = value;
    }

    if (safeArgs.diastolic === undefined) {
      const value = extractPromptNumber([
        /\btam truong\s*[:：]?\s*(\d+(?:[.,]\d+)?)/,
        /\bchi so tam truong\s*[:：]?\s*(\d+(?:[.,]\d+)?)/
      ]);

      if (value !== null) safeArgs.diastolic = value;
    }

    if (safeArgs.pulse === undefined) {
      const value = extractPromptNumber([
        /\b(?:nhip tim|mach)\s*[:：]?\s*(\d+(?:[.,]\d+)?)/
      ]);

      if (value !== null) safeArgs.pulse = value;
    }

    if (safeArgs.glucose === undefined) {
      const value = extractPromptNumber([
        /\b(?:duong huyet|glucose)\s*[:：]?\s*(\d+(?:[.,]\d+)?)/
      ]);

      if (value !== null) safeArgs.glucose = value;
    }
  }

  if (action === "health_bp_search") {
    copyDate("date");
    copyDate("fromDate");
    copyDate("toDate");

    if (hasArg("limit")) {
      const limit = Number(rawArgs.limit);

      if (Number.isInteger(limit) && limit > 0 && limit <= 100) {
        safeArgs.limit = limit;
      }
    }
  }

  if (action === "health_bp_update") {
    copyDate("recordDate");
    copyDate("date");

    copyHealthNumber("systolic");
    copyHealthNumber("diastolic");
    copyHealthNumber("pulse");
    copyHealthNumber("glucose");
  }

  if (action === "health_bp_delete") {
    copyDate("recordDate");
    copyHealthNumber("systolic");
    copyHealthNumber("diastolic");
  }
}

// Lấy tên dự án người dùng nêu trực tiếp, không để model tự thay bằng dự án cũ.
const explicitProjectMatch = originalPrompt.match(
  /(?:dự án|công việc lớn|mục lớn)\s*[:：]?\s*(.+?)(?=\s*(?:[,;:]|\bngày\b|\bmục nhỏ\b|\bviệc\b|\bđã\b|\bcó\b|\bcòn\b|\bxóa\b|\bbỏ\b|\bhoàn thành\b|\bđổi\b|\bthành\b|\bsang\b|$))/i
);
const explicitProjectTitle = explicitProjectMatch?.[1]
  ? explicitProjectMatch[1].trim().replace(/[,. ;:]+$/, "")
  : "";
const explicitSubtaskMatch = originalPrompt.match(
  /(?:mục nhỏ|mục con)\s*[:：]?\s*(.+?)(?=\s+(?:vào|trong|thuộc|của)\s+(?:mục lớn|dự án|công việc lớn)\b|\s+(?:thành|sang|đã|chưa|xong|hoàn thành|hoàn tất)\b|[,;]|$)/i
);
const explicitSubtaskTitle = explicitSubtaskMatch?.[1]
  ? explicitSubtaskMatch[1].trim().replace(/[,. ;:]+$/, "")
  : "";

if (isWorkAction && explicitSubtaskTitle && [
  "work_read",
  "work_update_subtask",
  "work_delete_subtask",
  "work_add_progress",
  "work_add_progress_days",
  "work_update_progress",
  "work_update_progress_item",
  "work_remove_progress_item",
  "work_delete_progress"
].includes(action)) {
  safeArgs.subtaskTitle = explicitSubtaskTitle.slice(0, 300);
  delete safeArgs.subtaskId;
}

if (action === "work_create_subtask" && explicitSubtaskTitle && !safeArgs.titles?.length) {
  safeArgs.title = explicitSubtaskTitle.slice(0, 300);
}

if (action === "work_create_subtask") {
  const listMatch = originalPrompt.match(/(?:thêm|tạo|lập)\s+(?:các\s+)?(?:mục nhỏ|mục con|mục)\s+(.+?)\s+(?:vào|trong)\s+(?:mục lớn|dự án|công việc lớn)\b/i);
  if (listMatch?.[1]) {
    const titles = listMatch[1].split(/,|;|\s+và\s+/i).map(value => value.trim().replace(/[.]+$/, "")).filter(Boolean).slice(0, 30);
    if (titles.length > 1) { safeArgs.titles = titles; delete safeArgs.title; }
    else if (titles.length === 1) safeArgs.title = titles[0];
  }
}

// Bảo đảm các lệnh cập nhật một đầu việc không bị model đổi thành cập nhật cả ngày.
if (isDayCompletion && action === "work_update_progress") {
  safeArgs.completed = true;
  delete safeArgs.content;
  delete safeArgs.itemText;
  delete safeArgs.itemId;
  delete safeArgs.itemNumber;
}

if (action === "work_update_progress_item") {
  if (completionByNumber) {
    const namedItem = String(completionByNumber[2] || "").trim().replace(/^\d+[.)\-:]\s*/, "");
    if (namedItem) safeArgs.itemText = namedItem;
    else safeArgs.itemNumber = Number(completionByNumber[1]);
    safeArgs.completed = true;
  } else if (completionByText?.[1]) {
    safeArgs.itemText = completionByText[1].trim().replace(/[.!?]+$/, "");
    safeArgs.completed = true;
  } else if (itemEditMatch?.[1] && itemEditMatch?.[2]) {
    safeArgs.itemText = itemEditMatch[1].trim().replace(/^\d+[.)\-:]\s*/, "");
    safeArgs.newText = itemEditMatch[2].trim();
  }
}

if (action === "work_search" && isCompletedWorkSearch) {
  safeArgs.status = "completed";
  delete safeArgs.query;
  delete safeArgs.taskId;
}

// Chỉ nhận ngày do người dùng nêu; không dùng ngày hiện tại do model tự suy đoán.
if (["work_read", "work_add_progress", "work_update_progress_item", "work_remove_progress_item", "work_update_progress", "work_delete_progress"].includes(action)) {
  if (dateQueryMatch) {
    const day = Number(dateQueryMatch[1]);
    const month = Number(dateQueryMatch[2]);
    const yearPart = dateQueryMatch[3];
    const currentYear = Number(new Date().toLocaleString("en-US", { timeZone: "Asia/Ho_Chi_Minh", year: "numeric" }));
    const year = yearPart ? (Number(yearPart) < 100 ? 2000 + Number(yearPart) : Number(yearPart)) : currentYear;
    const parsed = new Date(Date.UTC(year, month - 1, day));
    if (parsed.getUTCFullYear() === year && parsed.getUTCMonth() === month - 1 && parsed.getUTCDate() === day) {
      safeArgs.date = `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
    } else {
      delete safeArgs.date;
    }
  } else if (["work_update_progress_item", "work_remove_progress_item"].includes(action)) {
    delete safeArgs.date;
  }
}

// Nếu hỏi số lượng/nội dung trong một ngày cụ thể, buộc dùng work_read
// và chuyển ngày dd/mm thành YYYY-MM-DD nếu model chưa điền ngày.
if (action === "work_read" && isWorkDateQuery && dateQueryMatch && !safeArgs.date) {
  const day = Number(dateQueryMatch[1]);
  const month = Number(dateQueryMatch[2]);
  const yearPart = dateQueryMatch[3];
  const currentYear = Number(new Date().toLocaleString("en-US", { timeZone: "Asia/Ho_Chi_Minh", year: "numeric" }));
  const year = yearPart ? (Number(yearPart) < 100 ? 2000 + Number(yearPart) : Number(yearPart)) : currentYear;
  const parsed = new Date(Date.UTC(year, month - 1, day));
  if (parsed.getUTCFullYear() === year && parsed.getUTCMonth() === month - 1 && parsed.getUTCDate() === day) {
    safeArgs.date = `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
  }
}

// Không để AI tự gán ngày hiện tại khi người dùng không hề nêu ngày.
if (action === "work_add_progress") {
  const normalizedDatePrompt = originalPrompt
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .toLocaleLowerCase("vi");
  const userSpecifiedDate =
    /\b(hom nay|ngay mai|ngay mot|ngay kia|tuan sau|tuan toi|thu\s*[2-7]|chu nhat)\b/.test(normalizedDatePrompt) ||
    /\b20\d{2}-\d{2}-\d{2}\b/.test(normalizedDatePrompt) ||
    /\bngay\s+\d{1,2}[\/-]\d{1,2}(?:[\/-]\d{2,4})?\b/.test(normalizedDatePrompt);
  if (!userSpecifiedDate && !workContext?.date) delete safeArgs.date;
}

// Nhận diện yêu cầu tạo riêng một ngày trong mục nhỏ.
if (action === "work_add_progress" && /\b(?:them|tao|lap)\s+ngay\b/.test(normalizedPromptForIntent)) {
  safeArgs.createDay = true;
  if (!safeArgs.content) safeArgs.content = "";
}

// Nếu AI chưa trích xuất được nội dung mục cần bỏ,
// lấy trực tiếp phần người dùng yêu cầu.
if (action === "work_remove_progress_item" && !safeArgs.itemText) {
  const itemMatch = originalPrompt.match(
    /(?:bỏ|xóa|loại bỏ)\s+(?:mục|dòng|việc nhỏ|việc)\s*[:：]?\s*(?!ngày\b)(.+)$/i
  );

  if (itemMatch?.[1]) {
    safeArgs.itemText = itemMatch[1]
      .replace(/\s+(?:trong|ở)\s+ngày\s+.*$/i, "")
      .trim()
      .slice(0, 500);
  }
}

// Tên dự án được nêu trong câu hiện tại luôn ưu tiên hơn ngữ cảnh cũ.
if (
  isWorkAction &&
  explicitProjectTitle &&
  [
    "work_read",
    "work_create_subtask",
    "work_update_subtask",
    "work_delete_subtask",
    "work_add_progress",
    "work_add_progress_days",
    "work_update_progress",
    "work_update_progress_item",
    "work_remove_progress_item",
    "work_delete_progress",
    "work_delete",
    "work_complete"
  ].includes(action)
) {
  safeArgs.query = explicitProjectTitle;
  delete safeArgs.taskId;
  if (action === "work_read" && !explicitSubtaskTitle) {
    delete safeArgs.subtaskId;
    delete safeArgs.subtaskTitle;
  }
} else if (
  workContext &&
  isWorkContextActive &&
  [
    "work_read", "work_update", "work_create_subtask", "work_update_subtask", "work_delete_subtask",
    "work_add_progress", "work_update_progress", "work_update_progress_item", "work_remove_progress_item",
    "work_delete_progress", "work_delete", "work_complete"
  ].includes(action)
) {
  if (!safeArgs.query && !safeArgs.taskId) {
    safeArgs.taskId = workContext.taskId;
    safeArgs.query = workContext.title;
  }
  if (!safeArgs.subtaskId && !safeArgs.subtaskTitle && workContext.subtaskId) {
    safeArgs.subtaskId = workContext.subtaskId;
    safeArgs.subtaskTitle = workContext.subtaskTitle;
  }
  const requestedSubtaskTitle = String(safeArgs.subtaskTitle || "").trim();
  const contextSubtaskTitle = String(workContext.subtaskTitle || "").trim();
  const sameWorkSubtask = Boolean(
    workContext.subtaskId &&
    (!requestedSubtaskTitle || workNText(requestedSubtaskTitle) === workNText(contextSubtaskTitle)) &&
    (!safeArgs.subtaskId || safeArgs.subtaskId === workContext.subtaskId)
  );
  if (!safeArgs.date && workContext.date && sameWorkSubtask && ["work_read", "work_add_progress", "work_update_progress", "work_update_progress_item", "work_remove_progress_item", "work_delete_progress"].includes(action)) {
    safeArgs.date = workContext.date;
  }
}

// Ưu tiên dữ liệu Work đã phân tích chắc chắn từ câu nói tự nhiên.
// Chỉ ghi đè args của action Work; không tác động đến Note.
if (isWorkAction && parsedWorkIntent && parsedWorkIntent.action === action) {
  const naturalArgs = parsedWorkIntent.args || {};
  for (const [key, value] of Object.entries(naturalArgs)) {
    if (value !== undefined && value !== null && value !== "") safeArgs[key] = value;
  }
  if (action === "work_remove_progress_item" && naturalArgs.itemText) {
    // Khi người dùng nêu tên (“xóa Việc C”), không cho số thứ tự do model
    // suy đoán ghi đè đối tượng đích.
    delete safeArgs.itemNumber;
    delete safeArgs.itemId;
  }
  if (Array.isArray(naturalArgs.titles)) safeArgs.titles = naturalArgs.titles;
  if (naturalArgs.createDay === true) safeArgs.createDay = true;
  if (naturalArgs.completed === true) safeArgs.completed = true;
}

// Giữ nguyên danh sách nhiều mục từ nội dung gốc.
// Không để AI tự gộp ba dòng thành một dòng.
if (action === "work_add_progress" && originalPrompt) {
  const promptLines = originalPrompt
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(Boolean);

  const numberedLines = promptLines.filter(
    line => /^\d+[.)]\s+\S/.test(line)
  );

  const bulletLines = promptLines.filter(
    line => /^[-*•]\s+\S/.test(line) && !/:$/.test(line)
  );

  const originalListLines = numberedLines.length >= 2
    ? numberedLines
    : bulletLines;

  if (originalListLines.length >= 2) {
    safeArgs.content = originalListLines
      .join("\n")
      .slice(0, 10000);
  }
}

// WORK HARD GUARD: không cho phép ghi đầu việc nếu chưa có đúng mục nhỏ + ngày.
// Ngày chỉ hợp lệ khi do người dùng nêu trong câu lệnh hoặc có trong workContext
// của chính mục nhỏ đang thao tác (được giao diện xác lập bằng click).
if (isWorkAction) {
  const needsDay = [
    "work_update_progress",
    "work_update_progress_item",
    "work_remove_progress_item",
    "work_delete_progress"
  ].includes(action) || action === "work_add_progress";
  const needsSubtask = [
    "work_add_progress",
    "work_add_progress_days",
    "work_update_progress",
    "work_update_progress_item",
    "work_remove_progress_item",
    "work_delete_progress"
  ].includes(action);
  const hasSubtask = Boolean(safeArgs.subtaskId || safeArgs.subtaskTitle);
  const hasValidDate = typeof safeArgs.date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(safeArgs.date);
  const hasValidDateList = Array.isArray(safeArgs.dates) && safeArgs.dates.length > 0;
  if ((needsSubtask && !hasSubtask) || (needsDay && !hasValidDate) || (action === "work_add_progress_days" && !hasValidDateList)) {
    action = "clarify";
    for (const key of Object.keys(safeArgs)) delete safeArgs[key];
    plan.message = !hasSubtask
      ? "Anh muốn thao tác trong mục nhỏ nào? Em cần xác định đúng mục nhỏ trước."
      : action === "work_add_progress_days"
        ? "Anh vui lòng cho biết danh sách ngày cần tạo trong mục nhỏ này nhé."
        : "Anh muốn thêm hoặc xử lý đầu việc vào ngày nào? Hiện chưa có ngày được chọn. Anh hãy click chọn một ngày trong mục nhỏ hoặc nói rõ ngày cần thao tác nhé.";
  }
}

return jsonResponse({
  success: true,
  mode,
  module: moduleId,
  action,
  message: typeof plan.message === "string"
    ? plan.message.slice(0, 1200)
    : "Em đã phân tích yêu cầu.",
  taskSummary: typeof plan.taskSummary === "string"
    ? plan.taskSummary.slice(0, 500)
    : "",
  args: safeArgs,
  // Chỉ các action phá hủy dữ liệu được xác nhận.
  // Không tin cờ requiresConfirmation do model tự gắn vào note_search/note_read.
  requiresConfirmation:
  action === "note_delete" ||
  action === "note_remove_item" ||
  action === "work_delete" ||
  action === "work_delete_subtask" ||
  action === "work_delete_progress" ||
  action === "work_remove_progress_item" ||
  action === "health_disease_delete" ||
  action === "health_visit_delete" ||
  action === "health_bp_delete",
  

execution: "plan_only"
});
  
}


async function handleAiTodayOpenRouterAdmin(request, env) {
  const auth = await requireRootAdmin(request, env);

  if (!auth.ok) {
    return auth.response;
  }

  if (request.method === "GET") {
    const config = await getAiTodayOpenRouterConfig(env);
    const fields = config.fields || {};

    return jsonResponse({
      success: true,
      configured: config.configured,
      provider: readFirestoreString(fields, "provider", "openrouter"),
      keyHint: config.configured
        ? `••••${readFirestoreString(fields, "keyHint")}`
        : "",
      label: readFirestoreString(fields, "label"),
      limit: fields.limit?.nullValue === null
        ? null
        : readFirestoreNumber(fields, "limit", null),
      usage: fields.usage?.nullValue === null
        ? null
        : readFirestoreNumber(fields, "usage", null),
      limitRemaining: fields.limitRemaining?.nullValue === null
        ? null
        : readFirestoreNumber(fields, "limitRemaining", null),
      isFreeTier: fields.isFreeTier?.booleanValue === true,
      validatedAt: readFirestoreString(fields, "validatedAt"),
      status: readFirestoreString(fields, "status", "not_configured")
    });
  }

  if (request.method === "POST") {
    let body;

    try {
      body = await request.json();
    } catch {
      return jsonResponse({
        success: false,
        error: "INVALID_JSON",
        message: "Dữ liệu gửi lên không hợp lệ."
      }, 400);
    }

    const apiKey =
      typeof body?.apiKey === "string"
        ? body.apiKey.trim()
        : "";

    if (
      apiKey.length < 20 ||
      apiKey.length > 500 ||
      /\s/.test(apiKey)
    ) {
      return jsonResponse({
        success: false,
        error: "OPENROUTER_KEY_FORMAT_INVALID",
        message: "OpenRouter API Key không đúng định dạng."
      }, 400);
    }

    // Kiểm tra key với OpenRouter trước khi thay thế key đang dùng.
    const validation = await validateOpenRouterKey(apiKey);

    if (!validation.success) {
      return jsonResponse({
        success: false,
        error: validation.error,
        message: validation.error === "OPENROUTER_KEY_INVALID"
          ? "OpenRouter không chấp nhận API Key này. Key cũ vẫn được giữ nguyên."
          : "Không thể xác minh API Key mới. Key cũ vẫn được giữ nguyên.",
        providerStatus: validation.status
      }, validation.status === 401 ? 400 : 502);
    }

    const saved = await saveAiTodayOpenRouterKey(
      env,
      apiKey,
      validation
    );

    return jsonResponse({
      success: true,
      configured: true,
      keyHint: `••••${saved.keyHint}`,
      label: validation.label,
      limit: validation.limit,
      usage: validation.usage,
      limitRemaining: validation.limitRemaining,
      isFreeTier: validation.isFreeTier,
      updatedAt: saved.updatedAt,
      message: "Đã xác minh và cập nhật OpenRouter API Key."
    });
  }

  if (request.method === "PUT") {
    const loaded = await loadAiTodayOpenRouterKey(env);

    if (!loaded.configured) {
      return jsonResponse({
        success: false,
        configured: false,
        message: "Chưa cấu hình OpenRouter API Key."
      }, 404);
    }

    const validation = await validateOpenRouterKey(loaded.apiKey);

    if (!validation.success) {
      return jsonResponse({
        success: false,
        configured: true,
        keyHint: `••••${readFirestoreString(loaded.fields, "keyHint")}`,
        error: validation.error,
        message: "OpenRouter không xác nhận được key đang lưu."
      }, 502);
    }

    return jsonResponse({
      success: true,
      configured: true,
      keyHint: `••••${readFirestoreString(loaded.fields, "keyHint")}`,
      label: validation.label,
      limit: validation.limit,
      usage: validation.usage,
      limitRemaining: validation.limitRemaining,
      isFreeTier: validation.isFreeTier,
      checkedAt: new Date().toISOString(),
      message: "OpenRouter API Key đang hoạt động."
    });
  }

  return jsonResponse({
    success: false,
    message: "Phương thức không được hỗ trợ."
  }, 405);
}


// =========================================================
// SMARTBOOK AI TODAY - RSS COLLECTOR ENGINE (PHASE 2)
// Thu thập metadata RSS; không scrape toàn văn và không gọi AI.
// =========================================================


const AI_TODAY_RSS_SOURCES = [
  // ===================================================
  // 1. TIN NỔI BẬT HÔM NAY
  // ===================================================
  {
    id: "vnexpress_featured",
    name: "VnExpress - Tin nổi bật",
    category: "trending",
    feedUrl: "https://vnexpress.net/rss/tin-noi-bat.rss",
    host: "vnexpress.net"
  },
  {
    id: "vnexpress_latest_featured",
    name: "VnExpress - Tin mới nhất",
    category: "trending",
    feedUrl: "https://vnexpress.net/rss/tin-moi-nhat.rss",
    host: "vnexpress.net"
  },

  // ===================================================
  // 2. VIỆT NAM
  // ===================================================
  {
    id: "vnexpress_vietnam_news",
    name: "VnExpress - Thời sự",
    category: "vietnam",
    feedUrl: "https://vnexpress.net/rss/thoi-su.rss",
    host: "vnexpress.net"
  },
  {
    id: "vnexpress_vietnam_law",
    name: "VnExpress - Pháp luật",
    category: "vietnam",
    feedUrl: "https://vnexpress.net/rss/phap-luat.rss",
    host: "vnexpress.net"
  },
  {
    id: "vnexpress_vietnam_business",
    name: "VnExpress - Kinh doanh",
    category: "vietnam",
    feedUrl: "https://vnexpress.net/rss/kinh-doanh.rss",
    host: "vnexpress.net"
  },

  // ===================================================
  // 3. THẾ GIỚI
  // ===================================================
  {
    id: "vnexpress_world",
    name: "VnExpress - Thế giới",
    category: "latest",
    feedUrl: "https://vnexpress.net/rss/the-gioi.rss",
    host: "vnexpress.net"
  },
  {
    id: "bbc_world",
    name: "BBC - World News",
    category: "latest",
    feedUrl: "https://feeds.bbci.co.uk/news/world/rss.xml",
    host: "bbc.co.uk"
  },

  // ===================================================
  // 4. KHOA HỌC – CÔNG NGHỆ
  // ===================================================
  {
    id: "vnexpress_science",
    name: "VnExpress - Khoa học công nghệ",
    category: "discover",
    feedUrl: "https://vnexpress.net/rss/khoa-hoc-cong-nghe.rss",
    host: "vnexpress.net"
  },
  {
    id: "vnexpress_technology",
    name: "VnExpress - Số hóa",
    category: "discover",
    feedUrl: "https://vnexpress.net/rss/so-hoa.rss",
    host: "vnexpress.net"
  },
  {
    id: "nasa_news",
    name: "NASA - News Releases",
    category: "discover",
    feedUrl: "https://www.nasa.gov/news-release/feed/",
    host: "www.nasa.gov"
  },

  // ===================================================
  // 5. VIDEO ĐÁNG CHÚ Ý
  // ===================================================
  {
    id: "vnexpress_video_news",
    name: "VnExpress Video - Thời sự",
    category: "video",
    feedUrl: "https://video.vnexpress.net/rss/thoi-su.rss",
    host: "video.vnexpress.net"
  },
  {
    id: "vnexpress_video_world",
    name: "VnExpress Video - Thế giới",
    category: "video",
    feedUrl: "https://video.vnexpress.net/rss/the-gioi.rss",
    host: "video.vnexpress.net"
  },
  {
    id: "vnexpress_video_science",
    name: "VnExpress Video - Khoa học công nghệ",
    category: "video",
    feedUrl: "https://video.vnexpress.net/rss/khoa-hoc-cong-nghe.rss",
    host: "video.vnexpress.net"
  }
];


function aiTodayDecodeXml(value) {
  return String(value || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function aiTodayStripHtml(value) {
  return aiTodayDecodeXml(value)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 1800);
}

function aiTodayXmlTag(block, tagNames) {
  for (const tag of tagNames) {
    const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const match = block.match(
      new RegExp(
        `<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escaped}\\s*>`,
        "i"
      )
    );
    if (match) return match[1].trim();
  }
  return "";
}

function aiTodayXmlAttribute(block, tagNames, attribute) {
  for (const tag of tagNames) {
    const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const match = block.match(
      new RegExp(
        `<${escaped}\\b[^>]*\\b${attribute}\\s*=\\s*(["'])(.*?)\\1`,
        "i"
      )
    );
    if (match) return aiTodayDecodeXml(match[2]);
  }
  return "";
}

function aiTodayCanonicalUrl(value, allowedHost) {
  try {
    const url = new URL(aiTodayDecodeXml(value));

    if (!["http:", "https:"].includes(url.protocol)) {
      return "";
    }

    const hostname = url.hostname.toLowerCase();
    const baseHost = String(allowedHost || "").toLowerCase();

    if (
      !(hostname === baseHost ||
        hostname.endsWith(`.${baseHost}`))
    ) {
      return "";
    }

    url.hash = "";

    for (const key of [...url.searchParams.keys()]) {
      if (/^(utm_|fbclid$|gclid$|ref$)/i.test(key)) {
        url.searchParams.delete(key);
      }
    }

    return url.toString();
  } catch {
    return "";
  }
}


function aiTodayParseRss(xml, source) {
  const blocks = [
    ...String(xml).matchAll(
      /<(item|entry)\b[^>]*>[\s\S]*?<\/\1\s*>/gi
    )
  ].map(match => match[0]);

  return blocks.map(block => {
    // 1. Tiêu đề
    const titleRaw = aiTodayStripHtml(
      aiTodayXmlTag(block, ["title"])
    );

    // 2. Mô tả: chỉ lấy metadata RSS, không tải toàn bài.
    const descriptionRaw = aiTodayXmlTag(
      block,
      [
        "description",
        "summary",
        "content:encoded",
        "content",
        "media:description"
      ]
    );

    const decodedDescription =
      aiTodayDecodeXml(descriptionRaw);

    const descriptionText =
      aiTodayStripHtml(decodedDescription);

    const title = titleRaw || descriptionText;
    const summary = titleRaw ? descriptionText : "";

    // 3. Liên kết bài viết.
    // RSS thường dùng <link>URL</link>.
    // Atom/YouTube thường dùng <link href="..."/>.
    let linkRaw = aiTodayXmlTag(block, ["link"]);

    if (!linkRaw) {
      const linkTags = [
        ...block.matchAll(/<link\b[^>]*>/gi)
      ].map(match => match[0]);

      // Ưu tiên link alternate, bỏ link self.
      const alternateLink = linkTags.find(tag =>
        /\brel\s*=\s*["']alternate["']/i.test(tag)
      );

      const selectedLink =
        alternateLink || linkTags[0] || "";

      const hrefMatch = selectedLink.match(
        /\bhref\s*=\s*(["'])(.*?)\1/i
      );

      linkRaw = hrefMatch
        ? aiTodayDecodeXml(hrefMatch[2])
        : "";
    }

    // 4. ID video YouTube.
    const videoId = aiTodayStripHtml(
      aiTodayXmlTag(block, ["yt:videoId"])
    );

    // Nếu Atom không có link nhưng có videoId,
    // tạo URL video YouTube theo ID lấy từ RSS.
    if (
      !linkRaw &&
      videoId &&
      source.host === "www.youtube.com"
    ) {
      linkRaw =
        `https://www.youtube.com/watch?v=${encodeURIComponent(videoId)}`;
    }

    const url = aiTodayCanonicalUrl(
      linkRaw,
      source.host
    );

    // 5. Tìm ảnh từ các thẻ media/enclosure.
    let imageUrl = "";

    const imageTags = [
      "media:thumbnail",
      "media:content",
      "enclosure"
    ];

    for (const tagName of imageTags) {
      const escaped = tagName.replace(
        /[.*+?^${}()|[\]\\]/g,
        "\\$&"
      );

      const tagMatches = [
        ...block.matchAll(
          new RegExp(
            `<${escaped}\\b[^>]*>`,
            "gi"
          )
        )
      ];

      for (const match of tagMatches) {
        const tag = match[0];

        const urlMatch = tag.match(
          /\burl\s*=\s*(["'])(.*?)\1/i
        );

        if (!urlMatch) continue;

        const candidate =
          aiTodayDecodeXml(urlMatch[2]).trim();

        // Với enclosure, chỉ nhận loại ảnh.
        if (tagName === "enclosure") {
          const typeMatch = tag.match(
            /\btype\s*=\s*(["'])(.*?)\1/i
          );

          const mimeType = typeMatch
            ? typeMatch[2].toLowerCase()
            : "";

          if (
            mimeType &&
            !mimeType.startsWith("image/")
          ) {
            continue;
          }
        }

        imageUrl = candidate;
        break;
      }

      if (imageUrl) break;
    }

       
    // 6. Nếu media không có ảnh, tìm ảnh trong
    // toàn bộ metadata RSS, bao gồm content:encoded.
    if (!imageUrl) {
      const imageSearchText = aiTodayDecodeXml(block);

      const imgTags = [
        ...imageSearchText.matchAll(
          /<img\b[^>]*>/gi
        )
      ].map(match => match[0]);

      for (const imgTag of imgTags) {
        const srcMatch = imgTag.match(
          /\b(?:src|data-src|data-original)\s*=\s*(["'])(.*?)\1/i
        );

        if (srcMatch) {
          imageUrl = aiTodayDecodeXml(
            srcMatch[2]
          ).trim();
        }

        if (!imageUrl) {
          const srcsetMatch = imgTag.match(
            /\bsrcset\s*=\s*(["'])(.*?)\1/i
          );

          if (srcsetMatch) {
            imageUrl = aiTodayDecodeXml(
              srcsetMatch[2]
                .split(",")[0]
                .trim()
                .split(/\s+/)[0]
            );
          }
        }

        if (imageUrl) break;
      }
    }

    // 6.1. Dự phòng metadata ảnh dạng RSS image/itunes:image.
    if (!imageUrl) {
      imageUrl =
        aiTodayXmlAttribute(
          block,
          ["itunes:image", "image"],
          "href"
        ) ||
        aiTodayXmlAttribute(
          block,
          ["image"],
          "url"
        );

      if (!imageUrl) {
        const imageBlock = aiTodayXmlTag(
          block,
          ["image"]
        );

        const nestedUrl = imageBlock.match(
          /<url\b[^>]*>([\s\S]*?)<\/url>/i
        );

        if (nestedUrl) {
          imageUrl = aiTodayStripHtml(
            nestedUrl[1]
          );
        }
      }
    }


    // 7. Kiểm tra URL ảnh.
    try {
      const image = new URL(imageUrl);

      imageUrl =
        ["http:", "https:"].includes(image.protocol)
          ? image.toString()
          : "";
    } catch {
      imageUrl = "";
    }

    // 8. Ngày đăng.
    const publishedRaw = aiTodayXmlTag(
      block,
      [
        "pubDate",
        "published",
        "updated",
        "dc:date"
      ]
    );

    const publishedDate = publishedRaw
      ? new Date(aiTodayDecodeXml(publishedRaw))
      : null;

    const publishedAt =
      publishedDate &&
      Number.isFinite(publishedDate.getTime())
        ? publishedDate.toISOString()
        : "";

    return {
      title,
      summary,
      url,
      publishedAt,
      imageUrl,
      videoId,
      contentType:
        source.category === "video"
          ? "video"
          : "article"
    };
  }).filter(item => item.title && item.url);
}


async function aiTodayHashId(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return [...new Uint8Array(digest)]
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function aiTodayToFirestoreValue(value) {
  if (value === null || value === undefined) {
    return { nullValue: null };
  }

  if (typeof value === "boolean") {
    return { booleanValue: value };
  }

  if (typeof value === "number") {
    return Number.isInteger(value)
      ? { integerValue: String(value) }
      : { doubleValue: value };
  }

  if (Array.isArray(value)) {
    return {
      arrayValue: {
        values: value.map(aiTodayToFirestoreValue)
      }
    };
  }

  if (typeof value === "object") {
    const fields = {};

    for (const [key, item] of Object.entries(value)) {
      fields[key] = aiTodayToFirestoreValue(item);
    }

    return { mapValue: { fields } };
  }

  return { stringValue: String(value) };
}


// =========================================================
// AI TODAY - RSS FETCH WITH RETRY
// Tự thử lại khi gặp timeout, 429 hoặc lỗi máy chủ 5xx.
// Tối đa 3 lần cho mỗi nguồn.
// =========================================================

async function aiTodayFetchRss(source) {
  const maxAttempts = 3;
  let lastError = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const response = await fetch(source.feedUrl, {
        method: "GET",
        headers: {
          "Accept":
            "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
          "User-Agent":
            "Smartbook-AI-Today/1.0 (+RSS metadata collector)"
        },
        signal: AbortSignal.timeout(30000),
        redirect: "follow"
      });

      if (response.ok) {
        return response;
      }

      const retryable =
        response.status === 429 ||
        response.status === 500 ||
        response.status === 502 ||
        response.status === 503 ||
        response.status === 504;

      lastError = new Error(`RSS_HTTP_${response.status}`);

      if (!retryable || attempt === maxAttempts) {
        throw lastError;
      }

    } catch (error) {
      lastError = error;

      const errorText = String(
        error?.message || error
      ).toLowerCase();

      const retryable =
        error?.name === "TimeoutError" ||
        error?.name === "AbortError" ||
        error instanceof TypeError ||
        errorText.includes("timeout") ||
        errorText.includes("aborted");

      if (!retryable || attempt === maxAttempts) {
        throw lastError;
      }
    }

    // Backoff: 1.5 giây, sau đó 3 giây.
    await new Promise(resolve =>
      setTimeout(resolve, attempt * 1500)
    );
  }

  throw lastError || new Error("RSS_FETCH_FAILED");
}

 
// =========================================================
// SMARTBOOK AI TODAY - FIVE NEWS CATEGORIES
// Phân loại tin RSS theo 5 chuyên mục, không sử dụng AI model.
// =========================================================


const AI_TODAY_CATEGORIES = [
  "trending",
  "vietnam",
  "latest",
  "discover",
  "video"
];

const AI_TODAY_CATEGORY_LABELS = {
  trending: "Tin nổi bật hôm nay",
  vietnam: "Việt Nam",
  latest: "Thế giới",
  discover: "Khoa học – Công nghệ",
  video: "Video đáng chú ý"
};


function aiTodaySafeText(value, max = 18000) {
  return String(value || "")
    .replace(/\u0000/g, " ")
    .trim()
    .slice(0, max);
}


 // =========================================================
 // SMARTBOOK AI TODAY - PUBLIC FEED
 // Thành viên có quyền infor được xem bài đã duyệt.
 // =========================================================

async function handleAiTodayPublicFeed(request, env) {
  // Tất cả thành viên phải được duyệt và có quyền infor.
  const access = await requireApprovedUser(
    request,
    env,
    "infor"
  );

  if (!access.ok) return access.response;

  if (request.method !== "GET") {
    return jsonResponse({
      success: false,
      error: "METHOD_NOT_ALLOWED"
    }, 405);
  }

  const url = new URL(request.url);
  const category = url.searchParams.get("category") || "discover";

  if (!AI_TODAY_CATEGORIES.includes(category)) {
    return jsonResponse({
      success: false,
      error: "INVALID_CATEGORY"
    }, 400);
  }

  const limit = Math.min(
    50,
    Math.max(1, Number(url.searchParams.get("limit")) || 20)
  );

  try {
    // Đọc trực tiếp collection Firestore.
    // Không lọc status, visibility hoặc quyền Admin.
    const documents = [];
    let pageToken = "";

    for (let page = 0; page < 10; page++) {
      const params = new URLSearchParams({
        pageSize: "500"
      });

      if (pageToken) {
        params.set("pageToken", pageToken);
      }

      const result = await firebaseRequest(
        env,
        "firestore",
        `aiTodayProcessed?${params.toString()}`,
        { method: "GET" }
      );

      if (!result.success) {
        console.error(
          "[AI TODAY FEED] Firestore read failed:",
          result.status,
          result.data?.error?.message
        );

        return jsonResponse({
          success: false,
          error: "AI_TODAY_FEED_READ_FAILED",
          message: "Không thể đọc dữ liệu AI Today."
        }, 502);
      }

      const pageDocuments = Array.isArray(result.data?.documents)
        ? result.data.documents
        : [];

      documents.push(...pageDocuments);

      pageToken = result.data?.nextPageToken || "";

      if (!pageToken) break;
    }

    // Chuyển Firestore thành dữ liệu JavaScript.
    const allItems = documents.map(document => {
      const fields = document.fields || {};

      const item = Object.fromEntries(
        Object.entries(fields).map(([key, value]) => [
          key,
          chatDecodeFirestoreValue(value)
        ])
      );

      return {
        ...item,
        id: item.id || document.name?.split("/").pop() || ""
      };
    });

    // Chỉ phân loại theo chuyên mục.
    // Không yêu cầu Admin duyệt nội dung.
    const items = allItems.filter(item => {
      if (item.category !== category) return false;

      if (!String(item.title || "").trim()) return false;

      return true;
    });

    // Sắp xếp bài mới nhất trước.
    items.sort((a, b) => {
      const dateA = Date.parse(
        a.publishedAt || a.processedAt || a.collectedAt || 0
      ) || 0;

      const dateB = Date.parse(
        b.publishedAt || b.processedAt || b.collectedAt || 0
      ) || 0;

      return dateB - dateA;
    });

    return jsonResponse({
      success: true,
      category,
      categoryLabel: AI_TODAY_CATEGORY_LABELS[category],
      isAdmin: access.role === "admin",
      total: items.length,
      items: items.slice(0, limit)
    });

  } catch (error) {
    console.error(
      "[AI TODAY PUBLIC FEED]",
      error?.stack || error?.message || error
    );

    return jsonResponse({
      success: false,
      error: "AI_TODAY_FEED_FAILED",
      message: "Không thể tải nội dung AI Today."
    }, 502);
  }
}


// Đọc danh sách nguồn RSS hiện có và bổ sung YouTube.

function aiTodayGetSources(env) {
  const sources = [...AI_TODAY_RSS_SOURCES];

  const channelNames = {
    "UCIW9cGgoRuGJnky3K3tbzNg": "Báo Thanh Niên",
    "UCpoNfKwZbecrcFpzm0ET4uw": "BBC News Tiếng Việt",
    "UCLA_DiR1FfKNvjuUpBHmylQ": "NASA",
    "UCXIJgqnII2ZOINSWNOGFThA": "Fox News",
    "UCupvZG-5ko_eiXAupbDfxWw": "CNN",
    "UCNye-wNBqNL5ZzHSJj3l8Bg": "Al Jazeera English",
    "UCoMdktPbSTixAyNGwb-UYkQ": "Sky News",
    "UCknLrEdhRCp1aegoMqRaCZg": "DW News",
    "UCQfwfsi5VrQ8yKZ-UWmAEFg": "FRANCE 24 English"
  };

  const channelIds = String(
    env?.AI_TODAY_YOUTUBE_CHANNEL_IDS || ""
  )
    .split(",")
    .map(x => x.trim())
    .filter(x => /^UC[a-zA-Z0-9_-]{20,30}$/.test(x))
    .slice(0, 20);

  for (const channelId of channelIds) {
    sources.push({
      id: `youtube_${channelId}`,
      name: channelNames[channelId] ||
        `YouTube channel ${channelId}`,
      category: "video",
      feedUrl:
        `https://www.youtube.com/feeds/videos.xml?channel_id=${encodeURIComponent(channelId)}`,
      host: "www.youtube.com"
    });
  }

  return sources;
}




async function aiTodaySaveNewsItem(env, item, source) {
  const url = String(item.url || "").trim();

  if (!url || !item.title) {
    throw new Error("AI_TODAY_NEWS_REQUIRED_FIELDS_MISSING");
  }

  const id = await aiTodayHashId(url);
  const collectedAt = new Date().toISOString();

  const record = {
    id,
    sourceId: source.id,
    sourceName: source.name,
    sourceHost: source.host || "",
    category: source.category,

    title: aiTodaySafeText(item.title, 500),
    summary: aiTodaySafeText(item.summary || "", 4000),

    originalUrl: url,
    imageUrl: String(item.imageUrl || ""),
    publishedAt: item.publishedAt || null,

    processedAt: collectedAt,
    collectedAt,
    status: "published",
    visibility: "public",

    contentType:
      source.category === "video"
        ? "video"
        : "article",

    sourceType: (
  String(source.id || "").startsWith("youtube_") ||
  String(source.host || "")
    .toLowerCase()
    .replace(/^www\./, "") === "youtube.com"
)
  ? "youtube_rss"
  : "rss",

    videoId: item.videoId || null
  };

  const fields = Object.fromEntries(
    Object.entries(record).map(([key, value]) => [
      key,
      aiTodayToFirestoreValue(value)
    ])
  );

  return {
    id,
    fields,
    record
  };
}


async function aiTodaySaveNewsBatch(env, records) {
  if (!Array.isArray(records) || records.length === 0) {
    return {
      success: true,
      saved: 0
    };
  }

  const auth = await getFirebaseAccessToken(env);

  const writes = records.map(({ id, fields }) => ({
    update: {
      name:
        `projects/${auth.projectId}` +
        `/databases/(default)/documents/` +
        `aiTodayProcessed/${id}`,
      fields
    }
  }));

  const endpoint =
    `https://firestore.googleapis.com/v1/projects/` +
    `${encodeURIComponent(auth.projectId)}` +
    `/databases/(default)/documents:commit`;

  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${auth.accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ writes })
  });

  const responseText = await response.text();

  let data = null;

  try {
    data = responseText ? JSON.parse(responseText) : null;
  } catch {
    data = responseText;
  }

  if (!response.ok) {
    console.error("[AI TODAY BATCH SAVE]", {
      status: response.status,
      error: data?.error?.message || data
    });

    throw new Error(
      `AI_TODAY_BATCH_SAVE_FAILED_${response.status}`
    );
  }

  return {
    success: true,
    saved: records.length,
    writeTime: data?.writeTime || null
  };
}



async function aiTodayCollectRss(options = {}) {
  const env = options.env;
  const dryRun = options.dryRun !== false;

  const maxPerSource = Math.min(
    Math.max(Number(options.maxPerSource) || 8, 1),
    15
  );

  const maxPerCategory = Math.min(
    Math.max(Number(options.maxPerCategory) || 12, 1),
    20
  );

  const collectedAt = new Date().toISOString();
  const maxAgeDays = Math.min(
  Math.max(Number(options.maxAgeDays) || 30, 1),
  90
);

const nowTimestamp = Date.now();

const oldestAllowedTimestamp =
  nowTimestamp - maxAgeDays * 24 * 60 * 60 * 1000;

const futureToleranceTimestamp =
  nowTimestamp + 5 * 60 * 1000;

  const allSources = aiTodayGetSources(env);

  const sources = options.sourceId
    ? allSources.filter(
        source => source.id === options.sourceId
      )
    : allSources;

  if (options.sourceId && sources.length === 0) {
    throw new Error(
      `AI_TODAY_SOURCE_NOT_FOUND: ${options.sourceId}`
    );
  }

  const categoryCounts = {
    trending: 0,
    vietnam: 0,
    latest: 0,
    discover: 0,
    video: 0
  };

  const results = [];
  const sourceData = [];
  const pendingRecords = [];
  const seenUrls = new Set();
  const selectedPerSource = new Map();

  let totalFound = 0;
  let totalPrepared = 0;
  let totalSaved = 0;
  let totalDuplicates = 0;
  let totalSkippedOld = 0;
  let totalSkippedNoDate = 0;
  let totalSkippedFuture = 0;
  let totalSkippedCategoryLimit = 0;
  let totalSkippedSourceLimit = 0;
  let totalPrepareErrors = 0;

  // =====================================================
  // 1. ĐỌC TẤT CẢ NGUỒN RSS
  // =====================================================

  for (const source of sources) {
    const sourceResult = {
      sourceId: source.id,
      sourceName: source.name,
      category: source.category,
      success: false,
      found: 0,
      prepared: 0,
      saved: 0,
      duplicates: 0,
      skippedOld: 0,
      skippedNoDate: 0,
      skippedFuture: 0,
      skippedCategoryLimit: 0,
      skippedSourceLimit: 0,
      prepareErrors: 0,
      error: "",
      preview: []
    };

    const data = {
      source,
      sourceResult,
      candidates: []
    };

    results.push(sourceResult);
    sourceData.push(data);

    try {
      if (!AI_TODAY_CATEGORIES.includes(source.category)) {
        throw new Error(
          `AI_TODAY_INVALID_CATEGORY_${source.category}`
        );
      }

      const response = await aiTodayFetchRss(source);

      if (!response.ok) {
        throw new Error(`RSS_HTTP_${response.status}`);
      }

      const xml = await response.text();

      if (!xml || xml.length > 1500000) {
        throw new Error("RSS_EMPTY_OR_TOO_LARGE");
      }

      if (!/<(rss|feed|rdf:RDF)\b/i.test(xml)) {
        throw new Error("RSS_XML_FORMAT_INVALID");
      }

      const items = aiTodayParseRss(xml, source);

      
sourceResult.found = items.length;
totalFound += items.length;

data.candidates = [];

for (const item of items) {
  const url = String(item.url || "").trim();
  const title = String(item.title || "").trim();

  if (!url || !title) {
    continue;
  }

  const publishedDate = item.publishedAt
    ? new Date(item.publishedAt)
    : null;

  const timestamp =
    publishedDate &&
    Number.isFinite(publishedDate.getTime())
      ? publishedDate.getTime()
      : 0;

  // Không có ngày đăng hoặc ngày không hợp lệ.
  if (!timestamp) {
    sourceResult.skippedNoDate += 1;
    totalSkippedNoDate += 1;
    continue;
  }

  // Tin quá thời hạn cho phép.
  if (timestamp < oldestAllowedTimestamp) {
    sourceResult.skippedOld += 1;
    totalSkippedOld += 1;
    continue;
  }

  // Tin có ngày đăng trong tương lai bất thường.
  if (timestamp > futureToleranceTimestamp) {
    sourceResult.skippedFuture += 1;
    totalSkippedFuture += 1;
    continue;
  }

  data.candidates.push({
    item,
    timestamp,
    source,
    sourceResult
  });
}

     sourceResult.success = true;

    } catch (error) {
      sourceResult.success = false;
      sourceResult.error = String(
        error?.message || error
      ).slice(0, 500);

      console.error(
        "[AI TODAY RSS] Source failed:",
        source.id,
        sourceResult.error
      );
    }
  }

  // =====================================================
  // 2. GỘP VÀ XẾP HẠNG TIN MỚI NHẤT TOÀN CHUYÊN MỤC
  // =====================================================

  for (const category of AI_TODAY_CATEGORIES) {
    const categorySources = sourceData.filter(
      data =>
        data.source.category === category &&
        data.sourceResult.success
    );

    const candidates = categorySources.flatMap(
      data => data.candidates
    );

    // Xếp hạng chung tất cả nguồn theo ngày đăng.
    // Tin không có ngày đăng được đưa xuống cuối.
    candidates.sort((a, b) => {
      if (b.timestamp !== a.timestamp) {
        return b.timestamp - a.timestamp;
      }

      return String(a.source.id).localeCompare(
        String(b.source.id)
      );
    });

    for (let index = 0; index < candidates.length; index++) {
      const candidate = candidates[index];

      if (categoryCounts[category] >= maxPerCategory) {
        const remaining = candidates.length - index;

        totalSkippedCategoryLimit += remaining;

        for (const data of categorySources) {
          const remainingFromSource =
            data.candidates.filter(entry => {
              return (
                entry.timestamp <= candidate.timestamp &&
                !seenUrls.has(
                  String(entry.item.url || "").trim()
                )
              );
            }).length;

          // Chỉ dùng số liệu tổng ở trên để báo giới hạn.
          // Không thay đổi dữ liệu đã chọn.
        }

        break;
      }

      const item = candidate.item;
      const source = candidate.source;
      const sourceResult = candidate.sourceResult;

      const url = String(item.url || "").trim();

      if (!url || !item.title) {
        continue;
      }

      // Loại trùng URL giữa các nguồn.
      if (seenUrls.has(url)) {
        sourceResult.duplicates += 1;
        totalDuplicates += 1;
        continue;
      }

      const sourceSelected =
        selectedPerSource.get(source.id) || 0;

      // Giới hạn số tin tối đa từ một nguồn.
      if (sourceSelected >= maxPerSource) {
        sourceResult.skippedSourceLimit += 1;
        totalSkippedSourceLimit += 1;
        continue;
      }

      const publishedDate = item.publishedAt
        ? new Date(item.publishedAt)
        : null;

      const validPublishedAt =
        publishedDate &&
        Number.isFinite(publishedDate.getTime())
          ? publishedDate.toISOString()
          : null;

      const cleanItem = {
        title: aiTodaySafeText(item.title, 500),

        summary: aiTodaySafeText(
          item.summary || "",
          4000
        ),

        url,

        imageUrl: String(item.imageUrl || ""),

        publishedAt: validPublishedAt,

        videoId: item.videoId || null
      };

      if (!cleanItem.title) {
        continue;
      }

      try {
        const prepared = await aiTodaySaveNewsItem(
          env,
          cleanItem,
          source
        );

        pendingRecords.push({
          id: prepared.id,
          fields: prepared.fields,
          sourceResult,
          item: cleanItem
        });

        // Chỉ đánh dấu URL đã dùng sau khi chuẩn bị thành công.
        seenUrls.add(url);

        selectedPerSource.set(
          source.id,
          sourceSelected + 1
        );

        sourceResult.prepared += 1;
        totalPrepared += 1;
        categoryCounts[category] += 1;

        if (sourceResult.preview.length < 5) {
          sourceResult.preview.push({
            title: cleanItem.title,
            summary: cleanItem.summary,
            imageUrl: cleanItem.imageUrl,
            url: cleanItem.url,
            publishedAt: cleanItem.publishedAt
          });
        }

      } catch (error) {
        sourceResult.prepareErrors += 1;
        totalPrepareErrors += 1;

        sourceResult.error = String(
          error?.message || error
        ).slice(0, 500);

        console.error(
          "[AI TODAY RSS] Prepare item failed:",
          source.id,
          sourceResult.error
        );
      }
    }
  }

  // =====================================================
  // 3. GHI FIRESTORE THEO LÔ
  // =====================================================

  if (!dryRun && pendingRecords.length > 0) {
    const batchSize = 400;

    for (
      let start = 0;
      start < pendingRecords.length;
      start += batchSize
    ) {
      const chunk = pendingRecords.slice(
        start,
        start + batchSize
      );

      try {
        await aiTodaySaveNewsBatch(
          env,
          chunk.map(item => ({
            id: item.id,
            fields: item.fields
          }))
        );

        totalSaved += chunk.length;

        for (const item of chunk) {
          item.sourceResult.saved += 1;
        }

      } catch (error) {
        const message = String(
          error?.message || error
        ).slice(0, 500);

        console.error(
          "[AI TODAY] Batch save failed:",
          message
        );

        const affectedSources = new Set(
          chunk.map(item => item.sourceResult)
        );

        for (const sourceResult of affectedSources) {
          sourceResult.success = false;
          sourceResult.error = message;
        }
      }
    }
  }

  // =====================================================
  // 4. TỔNG HỢP KẾT QUẢ
  // =====================================================

  const successfulSources = results.filter(
    item => item.success
  ).length;

  const failedSources = results.filter(
    item => !item.success
  ).length;

  const partialSuccess =
    successfulSources > 0 &&
    failedSources > 0;

  const completeSuccess =
    failedSources === 0 &&
    totalPrepareErrors === 0;

  return {
    success: completeSuccess,
    executionSuccess: true,
    partialSuccess,

    status: completeSuccess
      ? "complete"
      : partialSuccess || successfulSources > 0
        ? "partial"
        : "failed",

    dryRun,
    collectedAt,

    sourceCount: sources.length,
    successfulSources,
    failedSources,

    totalFound,
    totalPrepared,
    totalSaved,
    totalDuplicates,
    totalSkippedOld,
    totalSkippedNoDate,
    totalSkippedFuture,
    maxAgeDays,
    totalSkippedCategoryLimit,
    totalSkippedSourceLimit,
    totalPrepareErrors,

    maxPerSource,
    maxPerCategory,

        categoryCounts,

    // Danh sách tin đã được chọn để xem trước.
    preview: pendingRecords.map(entry => ({
      id: entry.id,

      sourceId: entry.sourceResult.sourceId,
      sourceName: entry.sourceResult.sourceName,
      category: entry.sourceResult.category,

      title: entry.item.title,
      summary: entry.item.summary,
      imageUrl: entry.item.imageUrl,
      url: entry.item.url,
      publishedAt: entry.item.publishedAt,

      videoId: entry.item.videoId || null,

      contentType:
        entry.sourceResult.category === "video"
          ? "video"
          : "article",

      sourceType:
        String(entry.sourceResult.sourceId || "")
          .startsWith("youtube_")
          ? "youtube_rss"
          : "rss"
    })),

    results
  };
}



async function handleAiTodayCollect(request, env) {
  const auth = await requireRootAdmin(request, env);

  if (!auth.ok) return auth.response;

  if (request.method !== "POST") {
    return jsonResponse({
      success: false,
      message: "Phương thức không được hỗ trợ."
    }, 405);
  }

  let body = {};

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      error: "INVALID_JSON",
      message: "Dữ liệu gửi lên không hợp lệ."
    }, 400);
  }

  try {
    const result = await aiTodayCollectRss({
      env,

      // Mặc định chỉ xem trước.
      // Chỉ ghi Firestore khi dryRun = false.
      dryRun: body?.dryRun !== false,

      // Giới hạn thu thập.
      maxPerSource: body?.maxPerSource,
      maxPerCategory: body?.maxPerCategory,

      // Cho phép kiểm tra riêng một nguồn RSS.
      sourceId: body?.sourceId || null
    });

    return jsonResponse({
      ...result,

      message: result.dryRun
        ? "Đã kiểm tra các nguồn RSS. Chưa ghi dữ liệu vào Firestore."
        : "Đã thu thập và lưu tin tức vào Firestore."
    });

  } catch (error) {
    console.error(
      "[AI TODAY COLLECTOR] Run failed:",
      error?.stack || error?.message || error
    );

    return jsonResponse({
      success: false,
      error: "AI_TODAY_COLLECTOR_FAILED",
      message:
        error?.message ||
        "Không thể chạy bộ thu thập tin tức."
    }, 502);
  }
}


async function handleRequest(request, env) {
  const url = new URL(request.url);
  const pathname = url.pathname;

// SMARTBOOK AI ENGINE - COMMAND ROUTER
if (
  pathname === "/ai/command" &&
  request.method === "POST"
) {
  return handleSmartbookAICommand(request, env);
}
  
// SMARTBOOK AI TODAY - PUBLIC FEED
if (
  pathname === "/ai-today/feed" &&
  request.method === "GET"
) {
  return handleAiTodayPublicFeed(request, env);
}


// SMARTBOOK AI TODAY - RSS COLLECTOR (ROOT ADMIN)
if (
  pathname === "/ai-today/admin/collect" &&
  request.method === "POST"
) {
  return handleAiTodayCollect(request, env);
}
  

  
  // SMARTBOOK AI TODAY - ROOT ADMIN OPENROUTER KEY
  if (
    pathname === "/ai-today/admin/openrouter" &&
    ["GET", "POST", "PUT"].includes(request.method)
  ) {
    return handleAiTodayOpenRouterAdmin(request, env);
  }

  // SMARTBOOK EXPLORE - KHO LIÊN KẾT CÁ NHÂN
  if (
    pathname === "/explore/links" &&
    ["GET", "PUT"].includes(request.method)
  ) {
    return handleExploreLinks(request, env);
  }

  // SMARTBOOK EXPLORE
  if (pathname === "/explore/feed" && request.method === "GET") return handleExploreFeed(request, env);
  if (pathname === "/explore/categories" && request.method === "GET") return handleExploreCategories(request, env);
  if (pathname === "/explore/categories" && request.method === "POST") return handleExploreCategoryCreate(request, env);
  if (pathname === "/explore/posts" && request.method === "POST") return handleExploreCreatePost(request, env);
  if (pathname === "/explore/interactions" && (request.method === "GET" || request.method === "POST")) return handleExploreInteractions(request, env);

  const explorePostMatch = pathname.match(/^\/explore\/posts\/([a-zA-Z0-9_-]{8,180})$/);
  if (explorePostMatch && (request.method === "PATCH" || request.method === "DELETE")) {
    return handleExplorePostItem(request, env, explorePostMatch[1]);
  }

 


  // =========================================================
  // SMARTBOOK CALL ENGINE - JaaS
  // =========================================================
  if (pathname === "/chat/calls/create" && request.method === "POST") return handleCallCreate(request, env);
  if (pathname === "/chat/calls/invite" && request.method === "POST") return handleCallInvite(request, env);
  if (pathname === "/chat/calls/respond" && request.method === "POST") return handleCallRespond(request, env);
  if (pathname === "/chat/calls/accept" && request.method === "POST") return handleCallRespond(request, env, "accepted");
  if (pathname === "/chat/calls/reject" && request.method === "POST") return handleCallRespond(request, env, "declined");
  if (pathname === "/chat/calls/join" && request.method === "POST") return handleCallJoin(request, env);
  if (pathname === "/chat/calls/leave" && request.method === "POST") return handleCallLeave(request, env, false);
  if (pathname === "/chat/calls/close" && request.method === "POST") return handleCallLeave(request, env, true);
  if (pathname === "/chat/calls/end" && request.method === "POST") return handleCallLeave(request, env, false);
  if (pathname === "/chat/calls/session" && request.method === "GET") return handleCallSession(request, env);
  if (pathname === "/chat/calls/incoming" && request.method === "GET") return handleCallIncoming(request, env);

  // Endpoint cấp JWT cố định đã ngừng sử dụng.
  // JWT JaaS chỉ được cấp qua POST /chat/calls/join sau khi kiểm tra phiên.
  if (pathname === "/jaas/token") {
    return jsonResponse({
      success: false,
      error: "LEGACY_JAAS_TOKEN_DISABLED",
      message: "Hãy tạo hoặc tham gia phiên gọi rồi lấy JWT qua /chat/calls/join."
    }, 410);
  }


  // MAP - UPLOAD AVATAR CHIA SẺ
  // POST /map/avatar/upload
  // =========================================================
  if (
    pathname === "/map/avatar/upload" &&
    request.method === "POST"
  ) {
    try {
      // Xác thực tài khoản và quyền truy cập trang Map.
      const access = await requireApprovedUser(
        request,
        env,
        "map"
      );

      if (!access.ok) {
        return jsonResponse({
          success: false,
          message: "Không có quyền truy cập."
        }, 403);
      }

      // Kiểm tra kích thước request trước khi đọc dữ liệu.
      const contentLength = Number(
        request.headers.get("Content-Length") || 0
      );

      if (contentLength > 200 * 1024) {
        return jsonResponse({
          success: false,
          message: "Ảnh gửi lên vượt quá giới hạn."
        }, 413);
      }

      // Nhận ảnh và tên hiển thị từ trình duyệt.
      const formData = await request.formData();
      const file = formData.get("file");
      const displayName = formData.get("displayName");

      if (
        !file ||
        typeof file.arrayBuffer !== "function" ||
        typeof displayName !== "string"
      ) {
        return jsonResponse({
          success: false,
          message: "Thiếu ảnh hoặc tên hiển thị."
        }, 400);
      }

      if (
        file.size === 0 ||
        file.size > 150 * 1024
      ) {
        return jsonResponse({
          success: false,
          message: "Ảnh phải có dung lượng tối đa 150 KB."
        }, 400);
      }

      const safeName = displayName.trim().slice(0, 100);

      if (!safeName) {
        return jsonResponse({
          success: false,
          message: "Tên hiển thị không hợp lệ."
        }, 400);
      }

      // Đọc bytes và xác minh định dạng thật của ảnh.
      const fileBytes = new Uint8Array(
        await file.arrayBuffer()
      );

      const isJpeg =
        fileBytes[0] === 0xFF &&
        fileBytes[1] === 0xD8 &&
        fileBytes[2] === 0xFF;

      const isPng =
        fileBytes[0] === 0x89 &&
        fileBytes[1] === 0x50 &&
        fileBytes[2] === 0x4E &&
        fileBytes[3] === 0x47 &&
        fileBytes[4] === 0x0D &&
        fileBytes[5] === 0x0A &&
        fileBytes[6] === 0x1A &&
        fileBytes[7] === 0x0A;

      const isWebp =
        fileBytes[0] === 0x52 &&
        fileBytes[1] === 0x49 &&
        fileBytes[2] === 0x46 &&
        fileBytes[3] === 0x46 &&
        fileBytes[8] === 0x57 &&
        fileBytes[9] === 0x45 &&
        fileBytes[10] === 0x42 &&
        fileBytes[11] === 0x50;

      let contentType = "";

      if (isJpeg) contentType = "image/jpeg";
      else if (isPng) contentType = "image/png";
      else if (isWebp) contentType = "image/webp";

      if (!contentType) {
        return jsonResponse({
          success: false,
          message: "Dữ liệu không phải ảnh JPEG, PNG hoặc WebP hợp lệ."
        }, 400);
      }

      // Lấy cấu hình Cloudinary từ Secrets Store.
      const cloudName =
        await env.CLOUDINARY_CLOUD_NAME.get();

      const apiKey =
        await env.CLOUDINARY_API_KEY.get();

      const apiSecret =
        await env.CLOUDINARY_API_SECRET.get();

      if (!cloudName || !apiKey || !apiSecret) {
        throw new Error("CLOUDINARY_CONFIG_MISSING");
      }

      // Đọc avatar cũ để thay thế sau khi upload thành công.
      const oldAvatar = await getMapSharedAvatar(
        env,
        access.uid
      );

      // Upload ảnh mới ở chế độ authenticated.
      const uploaded = await uploadMapSharedAvatar({
        cloudName,
        apiKey,
        apiSecret,
        uid: access.uid,
        fileBytes,
        contentType
      });

      // Lưu metadata ảnh mới vào RTDB.
      const saved = await saveMapSharedAvatar(
        env,
        access.uid,
        {
          assetId: uploaded.assetId,
          displayName: safeName
        }
      );

      // Xóa ảnh cũ sau khi metadata mới đã được lưu.
      if (
        oldAvatar?.assetId &&
        oldAvatar.assetId !== uploaded.assetId
      ) {
        try {
          await deleteMapSharedAvatar({
            cloudName,
            apiKey,
            apiSecret,
            assetId: oldAvatar.assetId
          });
        } catch (deleteError) {
          // Không làm hỏng avatar mới nếu xóa ảnh cũ thất bại.
          console.error(
            "Không xóa được avatar Map cũ:",
            deleteError
          );
        }
      }

      return jsonResponse({
        success: true,
        message: "Đã cập nhật avatar chia sẻ.",
        displayName: saved.displayName,
        updatedAt: saved.updatedAt
      });
    } catch (error) {
      console.error("MAP_AVATAR_UPLOAD_ERROR:", error);

      return jsonResponse({
        success: false,
        message: "Không thể cập nhật avatar chia sẻ.",
        error: error.message || "MAP_AVATAR_UPLOAD_FAILED"
      }, 500);
    }
  }


  // =========================================================
  // MAP - LẤY AVATAR CHIA SẺ CỦA THÀNH VIÊN
  // GET /map/avatar/:uid
  // =========================================================
  const mapAvatarMatch = pathname.match(
    /^\/map\/avatar\/([A-Za-z0-9_-]{1,128})$/
  );

  if (
    mapAvatarMatch &&
    request.method === "GET"
  ) {
    try {
      // Xác thực người dùng và quyền truy cập trang Map.
      const access = await requireApprovedUser(
        request,
        env,
        "map"
      );

      if (!access.ok) {
        return jsonResponse({
          success: false,
          message: "Không có quyền truy cập."
        }, 403);
      }

      const targetUid = mapAvatarMatch[1];

      // Chỉ đọc metadata của thành viên cần hiển thị.
      const avatar = await getMapSharedAvatar(
        env,
        targetUid
      );

      if (!avatar || !avatar.assetId) {
        return jsonResponse({
          success: false,
          message: "Thành viên chưa chia sẻ avatar."
        }, 404);
      }

      // Lấy cấu hình Cloudinary từ Secrets Store.
      const cloudName =
        await env.CLOUDINARY_CLOUD_NAME.get();

      const apiKey =
        await env.CLOUDINARY_API_KEY.get();

      const apiSecret =
        await env.CLOUDINARY_API_SECRET.get();

      if (!cloudName || !apiKey || !apiSecret) {
        throw new Error("CLOUDINARY_CONFIG_MISSING");
      }

      // Tải ảnh authenticated qua Worker.
      const downloaded = await downloadMapSharedAvatar({
        cloudName,
        apiKey,
        apiSecret,
        assetId: avatar.assetId
      });

      // Trả ảnh cùng tên hiển thị qua header.
      return new Response(downloaded.fileBytes, {
        status: 200,
        headers: {
          "Content-Type": downloaded.contentType,
          "Content-Length": String(
            downloaded.fileBytes.byteLength
          ),
          "Cache-Control": "private, no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Map-Display-Name": encodeURIComponent(
            avatar.displayName
          )
        }
      });
    } catch (error) {
      console.error("MAP_AVATAR_GET_ERROR:", error);

      return jsonResponse({
        success: false,
        message: "Không thể lấy avatar thành viên."
      }, 500);
    }
  }


  // =========================================================
  // MAP - NGỪNG CHIA SẺ AVATAR
  // POST /map/avatar/remove
  // =========================================================
  if (
    pathname === "/map/avatar/remove" &&
    request.method === "POST"
  ) {
    try {
      // Xác thực tài khoản và quyền truy cập trang Map.
      const access = await requireApprovedUser(
        request,
        env,
        "map"
      );

      if (!access.ok) {
        return jsonResponse({
          success: false,
          message: "Không có quyền truy cập."
        }, 403);
      }

      // Chỉ xóa avatar của chính người đang đăng nhập.
      const cloudName =
        await env.CLOUDINARY_CLOUD_NAME.get();

      const apiKey =
        await env.CLOUDINARY_API_KEY.get();

      const apiSecret =
        await env.CLOUDINARY_API_SECRET.get();

      if (!cloudName || !apiKey || !apiSecret) {
        throw new Error("CLOUDINARY_CONFIG_MISSING");
      }

      // Đọc metadata trước khi xóa.
      const current = await getMapSharedAvatar(
        env,
        access.uid
      );

      if (!current) {
        return jsonResponse({
          success: true,
          existed: false,
          message: "Avatar chia sẻ đã được ngừng."
        });
      }

      // Xóa ảnh trên Cloudinary trước.
      if (current.assetId) {
        await deleteMapSharedAvatar({
          cloudName,
          apiKey,
          apiSecret,
          assetId: current.assetId
        });
      }

      // Chỉ xóa metadata khi xóa ảnh thành công.
      const removed = await removeMapSharedAvatar(
        env,
        access.uid
      );

      return jsonResponse({
        success: true,
        existed: removed.existed,
        message: "Đã ngừng chia sẻ avatar."
      });
    } catch (error) {
      console.error("MAP_AVATAR_REMOVE_ERROR:", error);

      return jsonResponse({
        success: false,
        message: "Không thể ngừng chia sẻ avatar.",
        error: error.message || "MAP_AVATAR_REMOVE_FAILED"
      }, 500);
    }
  }


// =========================================================
// SMARTBOOK MEDIA - DELETE CLOUDINARY ASSET
// POST /media/delete
// =========================================================

if (
  pathname === "/media/delete" &&
  request.method === "POST"
) {
  let body;

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      error: "INVALID_JSON",
      message: "Dữ liệu gửi lên không hợp lệ."
    }, 400);
  }

  const category = body.category;
  const pageId = body.page;
  const publicId = body.publicId;
  const secureUrl = body.secureUrl;
  const encrypted = body.encrypted === true;

  const allowedPages = [
    "home",
    "toc",
    "chat",
    "calendar",
    "note",
    "work",
    "person",
    "health",
    "map",
    "infor"
  ];

  if (!allowedPages.includes(pageId)) {
    return jsonResponse({
      success: false,
      error: "MEDIA_PAGE_INVALID",
      message: "Trang sử dụng media không hợp lệ."
    }, 400);
  }

  const access = await requireApprovedUser(
    request,
    env,
    pageId
  );

  if (!access.ok) {
    return access.response;
  }

  try {
    const deleted = await deleteSmartbookCloudinaryAsset({
      publicId,
      secureUrl,
      category,
      page: pageId,
      uid: access.uid,
      encrypted,
      env
    });

    return jsonResponse({
      success: true,
      message: "Đã xóa media trên Cloudinary.",
      media: deleted
    });

  } catch (error) {
    const code = error.message || "MEDIA_DELETE_FAILED";

    const statusMap = {
      MEDIA_CATEGORY_INVALID: 400,
      MEDIA_PUBLIC_ID_INVALID: 400,
      MEDIA_URL_INVALID: 400,
      MEDIA_NOT_FOUND: 404,
      MEDIA_OWNERSHIP_INVALID: 403,
      MEDIA_DELETE_FAILED: 502,
      CLOUDINARY_CONFIG_MISSING: 500,
      MEDIA_VERIFY_FAILED: 502
    };

    console.error("SMARTBOOK MEDIA DELETE:", code);

    return jsonResponse({
      success: false,
      error: code,
      message:
        code === "MEDIA_OWNERSHIP_INVALID"
          ? "Media không thuộc tài khoản được phép xóa."
          : code === "MEDIA_NOT_FOUND"
            ? "Không tìm thấy tệp trên Cloudinary."
            : "Không thể xóa media."
    }, statusMap[code] || 500);
  }
}

// =========================================================
// SMARTBOOK MEDIA - VERIFY CLOUDINARY ASSET
// POST /media/verify
// =========================================================

if (
  pathname === "/media/verify" &&
  request.method === "POST"
) {
  let body;

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      error: "INVALID_JSON",
      message: "Dữ liệu gửi lên không hợp lệ."
    }, 400);
  }

  const category = body.category;
  const pageId = body.page;
  const publicId = body.publicId;
  const secureUrl = body.secureUrl;
  const encrypted = body.encrypted === true;

  const allowedPages = [
    "home",
    "toc",
    "chat",
    "calendar",
    "note",
    "work",
    "person",
    "health",
    "map",
    "infor"
  ];

  if (!allowedPages.includes(pageId)) {
    return jsonResponse({
      success: false,
      error: "MEDIA_PAGE_INVALID",
      message: "Trang sử dụng media không hợp lệ."
    }, 400);
  }

  const access = await requireApprovedUser(
    request,
    env,
    pageId
  );

  if (!access.ok) {
    return access.response;
  }

  try {
    const verified = await verifySmartbookCloudinaryAsset({
      publicId,
      secureUrl,
      category,
      page: pageId,
      uid: access.uid,
      encrypted,
      env
    });

    return jsonResponse({
      success: true,
      message: "Media đã được xác minh trên Cloudinary.",
      media: verified
    });

  } catch (error) {
    const code = error.message || "MEDIA_VERIFY_FAILED";

    const statusMap = {
      MEDIA_CATEGORY_INVALID: 400,
      MEDIA_PUBLIC_ID_INVALID: 400,
      MEDIA_URL_INVALID: 400,
      MEDIA_NOT_FOUND: 404,
      MEDIA_OWNERSHIP_INVALID: 403,
      CLOUDINARY_CONFIG_MISSING: 500,
      MEDIA_VERIFY_FAILED: 502
    };

    const status = statusMap[code] || 500;

    console.error("SMARTBOOK MEDIA VERIFY:", code);

    return jsonResponse({
      success: false,
      error: code,
      message:
        code === "MEDIA_OWNERSHIP_INVALID"
          ? "Media không thuộc tài khoản hoặc thư mục được phép."
          : code === "MEDIA_NOT_FOUND"
            ? "Không tìm thấy tệp trên Cloudinary."
            : "Không thể xác minh media."
    }, status);
  }
}
  
// =========================================================
// SMARTBOOK MEDIA - SIGN CLOUDINARY UPLOAD
// POST /media/sign-upload
// =========================================================

if (
  pathname === "/media/sign-upload" &&
  request.method === "POST"
) {
  let body;

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      error: "INVALID_JSON",
      message: "Dữ liệu gửi lên không hợp lệ."
    }, 400);
  }

  const category = body.category;
  const pageId = body.page;

  const allowedPages = [
    "home",
    "toc",
    "chat",
    "calendar",
    "note",
    "work",
    "person",
    "health",
    "map",
    "infor"
  ];

  const categoryConfig = {
    avatar: {
      folder: "avatar",
      resourceType: "image"
    },
    image: {
      folder: "images",
      resourceType: "image"
    },
    video: {
      folder: "clip",
      resourceType: "video"
    },
    file: {
      folder: "file",
      resourceType: "raw"
    }
  };

  if (!categoryConfig[category]) {
    return jsonResponse({
      success: false,
      error: "MEDIA_CATEGORY_INVALID",
      message: "Loại tệp không được hỗ trợ."
    }, 400);
  }

  if (!allowedPages.includes(pageId)) {
    return jsonResponse({
      success: false,
      error: "MEDIA_PAGE_INVALID",
      message: "Trang sử dụng media không hợp lệ."
    }, 400);
  }

  const access = await requireApprovedUser(
    request,
    env,
    pageId
  );

  if (!access.ok) {
    return access.response;
  }

  const cloudName = await env.CLOUDINARY_CLOUD_NAME.get();
  const apiKey = await env.CLOUDINARY_API_KEY.get();
  const apiSecret = await env.CLOUDINARY_API_SECRET.get();

  if (!cloudName || !apiKey || !apiSecret) {
    return jsonResponse({
      success: false,
      error: "CLOUDINARY_CONFIG_MISSING",
      message: "Cloudinary chưa được cấu hình đầy đủ."
    }, 500);
  }

  // Media mã hóa luôn được lưu dưới dạng RAW.
// Media cũ tiếp tục dùng resourceType theo category.
const encrypted = body.encrypted === true;

const config = {
  ...categoryConfig[category],
  resourceType: encrypted
    ? "raw"
    : categoryConfig[category].resourceType
};

  const timestamp = Math.floor(Date.now() / 1000);

  const ownerFolder =
    `smartbook/${config.folder}/${access.uid}`;

let publicId = crypto.randomUUID();

// Cloudinary RAW cần phần mở rộng trong public_id.
// Media mã hóa dùng đuôi cố định .sbenc, không để lộ loại tệp gốc.
if (encrypted) {
  publicId += ".sbenc";
} else if (category === "file") {
  const fileName =
    typeof body.fileName === "string"
      ? body.fileName
      : "";

  const extensionMatch =
    fileName.match(/\.([a-zA-Z0-9]{1,10})$/);

  if (!extensionMatch) {
    return jsonResponse({
      success: false,
      error: "FILE_EXTENSION_REQUIRED",
      message: "Tệp cần có phần mở rộng hợp lệ."
    }, 400);
  }

  publicId += "." + extensionMatch[1].toLowerCase();
}

  // Metadata được ký, không tin dữ liệu ownership từ trình duyệt.
  const context = [
  `owner_uid=${access.uid}`,
  `page=${pageId}`,
  `category=${category}`,
  `encrypted=${encrypted ? "true" : "false"}`
].join("|");

  const signedParams = {
    folder: ownerFolder,
    public_id: publicId,
    timestamp: String(timestamp),
    context,
    overwrite: "false"
  };

  const signature = await createCloudinarySignature(
    signedParams,
    apiSecret
  );

  return jsonResponse({
    success: true,
    uploadUrl:
      `https://api.cloudinary.com/v1_1/${cloudName}/${config.resourceType}/upload`,
    resourceType: config.resourceType,
    cloudName,
    apiKey,
    timestamp,
    signature,
    folder: ownerFolder,
    publicId,
    context,
    overwrite: false,
    category,
    page: pageId,
    ownerUid: access.uid,
    encrypted
  });
}

  
/* =====================================================
   ADMIN - KIỂM TRA QUYỀN ADMIN GỐC
===================================================== */

if (
  pathname === "/admin/check-access" &&
  request.method === "GET"
) {
  const auth = await requireRootAdmin(request, env);

  if (!auth.ok) {
    return auth.response;
  }

  return jsonResponse({
    success: true,
    authorized: true,
    uid: auth.user.uid,
    role: "admin",
    message: "Xác minh Admin gốc thành công."
  });
}


/* =====================================================
   ADMIN - LẤY DANH SÁCH THÀNH VIÊN
===================================================== */

if (
  pathname === "/admin/users" &&
  request.method === "GET"
) {
  const auth = await requireRootAdmin(request, env);

  if (!auth.ok) {
    return auth.response;
  }

  try {
    const users = [];
    let pageToken = "";
    let hasMore = false;

    // Tối đa 1.000 hồ sơ mỗi lần gọi API.
    for (let page = 0; page < 10; page++) {
      let path = "users?pageSize=100";

      if (pageToken) {
        path += `&pageToken=${encodeURIComponent(pageToken)}`;
      }

      const result = await firebaseRequest(
        env,
        "firestore",
        path,
        { method: "GET" }
      );

      if (!result.success) {
        console.error(
          "[ADMIN USERS] Firestore error:",
          result.status
        );

        return jsonResponse({
          success: false,
          message: "Không thể lấy danh sách thành viên."
        }, 502);
      }

      const documents = result.data?.documents || [];

      for (const document of documents) {
        const fields = document.fields || {};

        function decodeValue(value) {
          if (!value) return null;

          if ("stringValue" in value) {
            return value.stringValue;
          }

          if ("booleanValue" in value) {
            return value.booleanValue;
          }

          if ("integerValue" in value) {
            return Number(value.integerValue);
          }

          if ("doubleValue" in value) {
            return value.doubleValue;
          }

          if ("timestampValue" in value) {
            return value.timestampValue;
          }

          if ("nullValue" in value) {
            return null;
          }

          if ("mapValue" in value) {
            const mapFields = value.mapValue?.fields || {};

            return Object.fromEntries(
              Object.entries(mapFields).map(([key, item]) => [
                key,
                decodeValue(item)
              ])
            );
          }

          if ("arrayValue" in value) {
            return (value.arrayValue?.values || []).map(
              decodeValue
            );
          }

          return null;
        }

        const uid =
          fields.uid?.stringValue ||
          document.name?.split("/").pop() ||
          "";

        users.push({
          uid,
          email: fields.email?.stringValue || "",
          displayName:
            fields.displayName?.stringValue ||
            fields.fullName?.stringValue ||
            fields.name?.stringValue ||
            "",
          status: fields.status?.stringValue || "pending",
          role: fields.role?.stringValue || "user",
          permissions: decodeValue(fields.permissions) || {},
          createdAt: decodeValue(fields.createdAt),
          updatedAt: decodeValue(fields.updatedAt)
        });
      }

      pageToken = result.data?.nextPageToken || "";

      if (!pageToken) {
        hasMore = false;
        break;
      }

      hasMore = true;
    }

    return jsonResponse({
      success: true,
      count: users.length,
      hasMore,
      users,
      message: "Đã lấy danh sách thành viên."
    });

  } catch (error) {
    console.error(
      "[ADMIN USERS] Error:",
      error.message
    );

    return jsonResponse({
      success: false,
      message: "Lỗi khi lấy danh sách thành viên."
    }, 500);
  }
}

/* =====================================================
   ADMIN - DUYỆT / TỪ CHỐI HỒ SƠ USER
===================================================== */

if (
  pathname === "/admin/users/status" &&
  request.method === "POST"
) {
  const auth = await requireRootAdmin(request, env);

  if (!auth.ok) {
    return auth.response;
  }

  try {
    const body = await request.json();

    const targetUid = String(body.uid || "").trim();
    const newStatus = String(body.status || "").trim();

    if (!targetUid) {
      return jsonResponse({
        success: false,
        message: "Thiếu UID tài khoản cần xử lý."
      }, 400);
    }

    if (!["approved", "rejected"].includes(newStatus)) {
      return jsonResponse({
        success: false,
        message: "Trạng thái không hợp lệ."
      }, 400);
    }

    // Bảo vệ tuyệt đối tài khoản Admin gốc.
    if (targetUid === ROOT_ADMIN_UID) {
      return jsonResponse({
        success: false,
        message: "Không thể thay đổi trạng thái Admin gốc."
      }, 403);
    }

    const profilePath =
      `users/${encodeURIComponent(targetUid)}`;

    // Đọc hồ sơ hiện tại.
    const existing = await firebaseRequest(
      env,
      "firestore",
      profilePath,
      { method: "GET" }
    );

    if (!existing.success) {
      return jsonResponse({
        success: false,
        message: existing.status === 404
          ? "Không tìm thấy hồ sơ tài khoản."
          : "Không thể đọc hồ sơ tài khoản."
      }, existing.status === 404 ? 404 : 502);
    }

    const fields = existing.data?.fields || {};

    const targetRole =
      fields.role?.stringValue || "user";

    if (targetRole !== "user") {
      return jsonResponse({
        success: false,
        message: "Chỉ được xử lý tài khoản User."
      }, 403);
    }

    // Lấy toàn bộ quyền hiện tại từ Firestore.
const targetPermissions = {};

const storedPermissions =
  fields.permissions?.mapValue?.fields || {};

for (const [key, value] of Object.entries(storedPermissions)) {
  targetPermissions[key] =
    value?.booleanValue === true;
}

    const oldStatus =
      fields.status?.stringValue || "pending";

    const now = new Date().toISOString();

    // Chỉ cập nhật status và updatedAt.
    const updateResult = await firebaseRequest(
      env,
      "firestore",
      `${profilePath}?updateMask.fieldPaths=status&updateMask.fieldPaths=updatedAt`,
      {
        method: "PATCH",
        body: {
          fields: {
            status: {
              stringValue: newStatus
            },
            updatedAt: {
              timestampValue: now
            }
          }
        }
      }
    );

    if (!updateResult.success) {
      console.error(
        "[ADMIN USER STATUS] Update failed:",
        updateResult.status
      );

      return jsonResponse({
        success: false,
        message: "Không thể cập nhật trạng thái tài khoản."
      }, 502);
    }

    // Đồng bộ trạng thái sang RTDB.
try {
  await syncUserAccess(
  env,
  targetUid,
  newStatus,
  targetPermissions
);
} catch (error) {
  console.error(
    "[ADMIN USER STATUS] RTDB sync failed:",
    error.message
  );

  return jsonResponse({
    success: false,
    firestoreUpdated: true,
    rtdbSynced: false,
    message:
      "Firestore đã cập nhật nhưng chưa đồng bộ được quyền RTDB. Vui lòng thử lại."
  }, 502);
}

  // Đồng bộ danh sách thành viên Chat.
  try {
    await syncChatMember(
      env,
      targetUid,
      newStatus,
      targetPermissions,
      targetRole
    );
  } catch (error) {
    console.error(
      "[ADMIN USER STATUS] Chat member sync failed:",
      error.message
    );

    return jsonResponse({
      success: false,
      firestoreUpdated: true,
      rtdbSynced: true,
      chatMembersSynced: false,
      message:
        "Đã cập nhật trạng thái và đồng bộ quyền RTDB nhưng chưa cập nhật được danh sách Chat. Vui lòng thử lại."
    }, 502);
  }

    console.log("[ADMIN USER STATUS]", {
      actorUid: auth.user.uid,
      targetUid,
      oldStatus,
      newStatus
    });

    return jsonResponse({
      success: true,
      uid: targetUid,
      oldStatus,
      status: newStatus,
      message: newStatus === "approved"
        ? "Đã duyệt hồ sơ thành viên."
        : "Đã từ chối hồ sơ thành viên."
    });

  } catch (error) {
    console.error(
      "[ADMIN USER STATUS] Error:",
      error.message
    );

    return jsonResponse({
      success: false,
      message: "Lỗi khi xử lý hồ sơ thành viên."
    }, 500);
  }
}


/* =====================================================
   ADMIN - CẬP NHẬT PHÂN QUYỀN USER
===================================================== */

if (
  pathname === "/admin/users/permissions" &&
  request.method === "POST"
) {
  const auth = await requireRootAdmin(request, env);

  if (!auth.ok) {
    return auth.response;
  }

  try {
    const body = await request.json();

    const targetUid = String(body.uid || "").trim();
    const permissions = body.permissions;

    if (!targetUid) {
      return jsonResponse({
        success: false,
        message: "Thiếu UID thành viên cần phân quyền."
      }, 400);
    }

    // Bảo vệ tuyệt đối tài khoản Admin gốc.
    if (targetUid === ROOT_ADMIN_UID) {
      return jsonResponse({
        success: false,
        message: "Không thể thay đổi quyền Admin gốc."
      }, 403);
    }

   // Kiểm tra bản đồ quyền động, không giới hạn tên trang.
if (
  !permissions ||
  typeof permissions !== "object" ||
  Array.isArray(permissions)
) {
  return jsonResponse({
    success: false,
    message: "Dữ liệu phân quyền không hợp lệ."
  }, 400);
}

const receivedKeys = Object.keys(permissions);

for (const key of receivedKeys) {
  if (
    !/^[a-z][a-z0-9_-]{0,63}$/i.test(key) ||
    ["__proto__", "prototype", "constructor"].includes(key)
  ) {
    return jsonResponse({
      success: false,
      message: `Tên quyền "${key}" không hợp lệ.`
    }, 400);
  }

  if (typeof permissions[key] !== "boolean") {
    return jsonResponse({
      success: false,
      message: `Giá trị quyền "${key}" không hợp lệ.`
    }, 400);
  }
}

    const profilePath =
      `users/${encodeURIComponent(targetUid)}`;

    // Đọc hồ sơ thành viên trước khi cập nhật.
    const existing = await firebaseRequest(
      env,
      "firestore",
      profilePath,
      { method: "GET" }
    );

    if (!existing.success) {
      return jsonResponse({
        success: false,
        message: existing.status === 404
          ? "Không tìm thấy hồ sơ thành viên."
          : "Không thể đọc hồ sơ thành viên."
      }, existing.status === 404 ? 404 : 502);
    }

    const fields = existing.data?.fields || {};

    const targetRole =
      fields.role?.stringValue || "user";

    const targetStatus =
      fields.status?.stringValue || "pending";

    if (targetRole !== "user") {
      return jsonResponse({
        success: false,
        message: "Chỉ được phân quyền cho tài khoản User."
      }, 403);
    }

    if (targetStatus !== "approved") {
      return jsonResponse({
        success: false,
        message: "Chỉ được phân quyền cho thành viên đã duyệt."
      }, 403);
    }

    // Chuyển toàn bộ bản đồ quyền động sang Firestore mapValue.
const permissionFields = {};

for (const [key, value] of Object.entries(permissions)) {
  permissionFields[key] = {
    booleanValue: value
  };
}

    const now = new Date().toISOString();

    // Chỉ cập nhật permissions và updatedAt.
    const updateResult = await firebaseRequest(
      env,
      "firestore",
      `${profilePath}?updateMask.fieldPaths=permissions&updateMask.fieldPaths=updatedAt`,
      {
        method: "PATCH",
        body: {
          fields: {
            permissions: {
              mapValue: {
                fields: permissionFields
              }
            },
            updatedAt: {
              timestampValue: now
            }
          }
        }
      }
    );

    if (!updateResult.success) {
      console.error(
        "[ADMIN USER PERMISSIONS] Update failed:",
        updateResult.status
      );

      return jsonResponse({
        success: false,
        message: "Không thể lưu phân quyền thành viên."
      }, 502);
    }

    // Đồng bộ quyền Note sang RTDB.
try {
  await syncUserAccess(
    env,
    targetUid,
    targetStatus,
    permissions
  );
} catch (error) {
  console.error(
    "[ADMIN USER PERMISSIONS] RTDB sync failed:",
    error.message
  );

  return jsonResponse({
    success: false,
    firestoreUpdated: true,
    rtdbSynced: false,
    message:
      "Đã lưu phân quyền Firestore nhưng chưa đồng bộ được quyền RTDB. Vui lòng lưu lại phân quyền."
  }, 502);
}

  // Đồng bộ danh sách thành viên Chat.
  try {
    await syncChatMember(
      env,
      targetUid,
      targetStatus,
      permissions,
      targetRole
    );
  } catch (error) {
    console.error(
      "[ADMIN USER PERMISSIONS] Chat member sync failed:",
      error.message
    );

    return jsonResponse({
      success: false,
      firestoreUpdated: true,
      rtdbSynced: true,
      chatMembersSynced: false,
      message:
        "Đã lưu phân quyền và đồng bộ quyền RTDB nhưng chưa cập nhật được danh sách Chat. Vui lòng lưu lại phân quyền."
    }, 502);
  }

    console.log("[ADMIN USER PERMISSIONS]", {
      actorUid: auth.user.uid,
      targetUid,
      permissions
    });

    return jsonResponse({
      success: true,
      uid: targetUid,
      permissions,
      updatedAt: now,
      message: "Đã lưu phân quyền thành viên thành công."
    });

  } catch (error) {
    console.error(
      "[ADMIN USER PERMISSIONS] Error:",
      error.message
    );

    return jsonResponse({
      success: false,
      message: "Lỗi khi cập nhật phân quyền thành viên."
    }, 500);
  }
}


  // =========================================================
  // FIREBASE AUTH - REGISTER USER PROFILE
  // =========================================================

  if (
    pathname === "/auth/register-profile" &&
    request.method === "POST"
  ) {

    const authorization =
      request.headers.get("Authorization") || "";

    const match = authorization.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return jsonResponse({
        success: false,
        message: "Thiếu Firebase ID Token."
      }, 401);
    }

    // Xác minh danh tính từ Firebase ID Token.
    let user;
    let projectId;

    try {
      projectId = await env.FIREBASE_PROJECT_ID.get();

      user = await verifyFirebaseIdToken(
        match[1].trim(),
        projectId
      );

    } catch (error) {
      console.error(
        "[REGISTER PROFILE] Token verification failed:",
        error.message
      );

      return jsonResponse({
        success: false,
        message: "ID Token không hợp lệ hoặc đã hết hạn."
      }, 401);
    }

    try {

      // UID luôn lấy từ token đã xác minh.
      const profilePath =
        `users/${encodeURIComponent(user.uid)}`;

      // Kiểm tra hồ sơ đã tồn tại chưa.
      const existingProfile = await firebaseRequest(
        env,
        "firestore",
        profilePath,
        {
          method: "GET"
        }
      );

      if (existingProfile.success) {
        return jsonResponse({
          success: true,
          profileCreated: false,
          profileExists: true,
          status: "existing",
          message: "Hồ sơ tài khoản đã tồn tại."
        });
      }

      if (existingProfile.status !== 404) {
        console.error(
          "[REGISTER PROFILE] Firestore read failed:",
          existingProfile.status
        );

        return jsonResponse({
          success: false,
          message: "Không thể kiểm tra hồ sơ tài khoản."
        }, 502);
      }

      const now = new Date().toISOString();

      // Tạo hồ sơ mới, không cho phép ghi đè hồ sơ cũ.
      const createResult = await firebaseRequest(
        env,
        "firestore",
        `${profilePath}?currentDocument.exists=false`,
        {
          method: "PATCH",
          body: {
            fields: {
              uid: {
                stringValue: user.uid
              },
              email: {
                stringValue: user.email || ""
              },
              status: {
                stringValue: "pending"
              },
              role: {
                stringValue: "user"
              },
              permissions: {
                mapValue: {
                  fields: {}
                }
              },
              createdAt: {
                timestampValue: now
              },
              updatedAt: {
                timestampValue: now
              }
            }
          }
        }
      );

      if (!createResult.success) {

        // Kiểm tra trường hợp một yêu cầu khác vừa tạo hồ sơ.
        const checkAgain = await firebaseRequest(
          env,
          "firestore",
          profilePath,
          {
            method: "GET"
          }
        );

        if (checkAgain.success) {
          return jsonResponse({
            success: true,
            profileCreated: false,
            profileExists: true,
            status: "existing",
            message: "Hồ sơ tài khoản đã tồn tại."
          });
        }

        console.error(
          "[REGISTER PROFILE] Firestore create failed:",
          createResult.status
        );

        return jsonResponse({
          success: false,
          message: "Không thể tạo hồ sơ tài khoản.",
          httpStatus: createResult.status
        }, 502);
      }

      // Đồng bộ quyền ban đầu sang RTDB.
try {
  await syncUserAccess(
    env,
    user.uid,
    "pending",
    {}
  );
} catch (error) {
  console.error(
    "[REGISTER PROFILE] RTDB sync failed:",
    error.message
  );

  return jsonResponse({
    success: false,
    profileCreated: true,
    firestoreCreated: true,
    rtdbSynced: false,
    uid: user.uid,
    status: "pending",
    message:
      "Hồ sơ đã tạo nhưng chưa đồng bộ được quyền RTDB. Vui lòng liên hệ quản trị viên."
  }, 502);
}

      return jsonResponse({
        success: true,
        profileCreated: true,
        profileExists: true,
        uid: user.uid,
        status: "pending",
        role: "user",
        message: "Đã tạo hồ sơ. Tài khoản đang chờ quản trị viên duyệt."
      }, 201);

    } catch (error) {

      console.error(
        "[REGISTER PROFILE] Error:",
        error.message
      );

      return jsonResponse({
        success: false,
        message: "Đã xảy ra lỗi khi tạo hồ sơ tài khoản."
      }, 500);
    }
  }


// =========================================================
// SMARTBOOK CHAT - LOAD SAFE MEMBER DIRECTORY
// GET /chat/members
// Chỉ trả về UID, nickname và avatarUrl.
// Không trả email hoặc hồ sơ cá nhân.
// =========================================================

async function handleChatMembers(request, env) {
  const access = await getChatVerifiedUser(request, env);

  if (!access.success) {
    return jsonResponse({
      success: false,
      error: "CHAT_ACCESS_DENIED",
      message: access.message
    }, access.status || 403);
  }

  try {
    // Chỉ truy vấn tài khoản đã được duyệt.
    const queryResult = await firebaseRequest(
      env,
      "firestore",
      "users:runQuery",
      {
        method: "POST",
        body: {
          structuredQuery: {
            from: [
              { collectionId: "users" }
            ],
            where: {
              fieldFilter: {
                field: { fieldPath: "status" },
                op: "EQUAL",
                value: { stringValue: "approved" }
              }
            },
            limit: 200
          }
        }
      }
    );

    if (!queryResult.success) {
      console.error(
        "[Chat Members] Firestore query failed:",
        queryResult.status
      );

      return jsonResponse({
        success: false,
        error: "MEMBER_QUERY_FAILED",
        message: "Không thể tải danh sách thành viên."
      }, 502);
    }

    const documents = Array.isArray(queryResult.data)
      ? queryResult.data
          .map(item => item?.document)
          .filter(Boolean)
      : [];

    const eligible = [];

    for (const document of documents) {
      const fields = document.fields || {};

      const profile = Object.fromEntries(
        Object.entries(fields).map(([key, value]) => [
          key,
          chatDecodeFirestoreValue(value)
        ])
      );

      const role = String(
        profile.role ||
        profile.account?.role ||
        "user"
      ).toLowerCase();

      const status =
        profile.status ||
        profile.account?.status ||
        "";

      const canChat =
        role === "admin" ||
        profile.permissions?.chat === true;

      if (status !== "approved" || !canChat) {
        continue;
      }

      const match = document.name?.match(
        /\/documents\/users\/([^/]+)$/
      );

      if (!match) continue;

      const uid = decodeURIComponent(match[1]);

      if (uid === access.user.uid) continue;

      eligible.push({ uid });
    }

    // Đọc chatProfiles theo từng nhóm nhỏ để tránh
    // tạo quá nhiều yêu cầu RTDB cùng lúc.
    const members = [];

    for (let i = 0; i < eligible.length; i += 20) {
      const batch = eligible.slice(i, i + 20);

      const batchMembers = await Promise.all(
        batch.map(async item => {
          try {
            const result = await firebaseRequest(
              env,
              "rtdb",
              `chatProfiles/${encodeURIComponent(item.uid)}`
            );

            const profile =
              result.success && result.data &&
              typeof result.data === "object"
                ? result.data
                : {};

            return {
              uid: item.uid,
              nickname:
                typeof profile.nickname === "string"
                  ? profile.nickname.trim().slice(0, 40)
                  : "",
              avatarUrl:
                typeof profile.avatarUrl === "string"
                  ? profile.avatarUrl
                  : ""
            };

          } catch (error) {
            console.warn(
              "[Chat Members] Không đọc được chatProfile:",
              item.uid,
              error?.message
            );

            return {
              uid: item.uid,
              nickname: "",
              avatarUrl: ""
            };
          }
        })
      );

      members.push(...batchMembers);
    }

    return jsonResponse({
      success: true,
      members
    });

  } catch (error) {
    console.error(
      "[Chat Members] Error:",
      error?.stack || error?.message || error
    );

    return jsonResponse({
      success: false,
      error: "MEMBER_DIRECTORY_ERROR",
      message: "Lỗi khi tải danh sách thành viên."
    }, 500);
  }
}


// =========================================================
// SMARTBOOK CHAT - REBUILD MEMBER DIRECTORY
// POST /admin/chat/members/rebuild
// Chỉ Root Admin được phép khởi tạo lại chatMembers.
// =========================================================

async function handleChatMembersRebuild(request, env) {
  // Chỉ Root Admin được thực hiện.
  const admin = await requireRootAdmin(request, env);

  if (!admin.ok) {
    return admin.response;
  }

  try {
    // Đọc node hiện tại trước để bảo đảm có thể đối chiếu.
    // Nếu không đọc được thì tuyệt đối không tiến hành xóa.
    const currentResult = await firebaseRequest(
      env,
      "rtdb",
      "chatMembers",
      { method: "GET" }
    );

    if (!currentResult.success) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEMBERS_READ_FAILED",
        message: "Không thể đọc danh sách Chat hiện tại. Chưa thực hiện đồng bộ."
      }, 502);
    }

    const currentMembers =
      currentResult.data &&
      typeof currentResult.data === "object"
        ? currentResult.data
        : {};

    // Đọc toàn bộ collection users theo từng trang.
    const eligible = [];
    let pageToken = "";
    let totalUsers = 0;

    do {
      let path = "users?pageSize=1000";

      if (pageToken) {
        path += `&pageToken=${encodeURIComponent(pageToken)}`;
      }

      const pageResult = await firebaseRequest(
        env,
        "firestore",
        path,
        { method: "GET" }
      );

      if (!pageResult.success) {
        console.error(
          "[Chat Rebuild] Firestore list failed:",
          pageResult.status
        );

        return jsonResponse({
          success: false,
          error: "FIRESTORE_USERS_LIST_FAILED",
          message: "Không thể đọc đầy đủ danh sách tài khoản. Chưa thực hiện xóa dữ liệu Chat.",
          totalUsers
        }, 502);
      }

      const documents = Array.isArray(pageResult.data?.documents)
        ? pageResult.data.documents
        : [];

      totalUsers += documents.length;

      for (const document of documents) {
        const match = document.name?.match(
          /\/documents\/users\/([^/]+)$/
        );

        if (!match) continue;

        const uid = decodeURIComponent(match[1]);

        const fields = document.fields || {};

        const profile = Object.fromEntries(
          Object.entries(fields).map(([key, value]) => [
            key,
            chatDecodeFirestoreValue(value)
          ])
        );

        const status = String(
          profile.status || ""
        ).toLowerCase();

        const role = String(
          profile.role || "user"
        ).toLowerCase();

        const permissions =
          profile.permissions &&
          typeof profile.permissions === "object" &&
          !Array.isArray(profile.permissions)
            ? profile.permissions
            : {};

        const canChat =
          status === "approved" &&
          (
            role === "admin" ||
            permissions.chat === true
          );

        if (canChat) {
          eligible.push({
            uid,
            status,
            role,
            permissions
          });
        }
      }

      pageToken = pageResult.data?.nextPageToken || "";

    } while (pageToken);

    // Đồng bộ thành viên đủ điều kiện theo từng nhóm 20 tài khoản.
    const failedUids = [];
    let syncedCount = 0;

    for (let i = 0; i < eligible.length; i += 20) {
      const batch = eligible.slice(i, i + 20);

      const results = await Promise.all(
        batch.map(async item => {
          try {
            await syncChatMember(
              env,
              item.uid,
              item.status,
              item.permissions,
              item.role
            );

            return {
              uid: item.uid,
              success: true
            };

          } catch (error) {
            console.error(
              "[Chat Rebuild] Sync failed:",
              item.uid,
              error?.message
            );

            return {
              uid: item.uid,
              success: false
            };
          }
        })
      );

      for (const result of results) {
        if (result.success) {
          syncedCount++;
        } else {
          failedUids.push(result.uid);
        }
      }
    }

    // Nếu có tài khoản đồng bộ lỗi thì không xóa UID cũ.
    // Tránh trường hợp dữ liệu bị thiếu do đồng bộ chưa hoàn tất.
    if (failedUids.length > 0) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEMBERS_SYNC_INCOMPLETE",
        message: "Một số thành viên chưa đồng bộ được. Chưa xóa các UID cũ.",
        totalUsers,
        eligibleCount: eligible.length,
        syncedCount,
        failedCount: failedUids.length,
        failedUids: failedUids.slice(0, 30),
        removedCount: 0
      }, 502);
    }

    // Chỉ xóa UID không còn đủ điều kiện Chat.
    const eligibleUids = new Set(
      eligible.map(item => item.uid)
    );

    const staleUids = Object.keys(currentMembers).filter(
      uid => !eligibleUids.has(uid)
    );

    const failedDeletes = [];
    let removedCount = 0;

    for (let i = 0; i < staleUids.length; i += 20) {
      const batch = staleUids.slice(i, i + 20);

      const results = await Promise.all(
        batch.map(async uid => {
          try {
            const result = await firebaseRequest(
              env,
              "rtdb",
              `chatMembers/${encodeURIComponent(uid)}`,
              { method: "DELETE" }
            );

            return {
              uid,
              success: result.success
            };

          } catch (error) {
            console.error(
              "[Chat Rebuild] Delete failed:",
              uid,
              error?.message
            );

            return {
              uid,
              success: false
            };
          }
        })
      );

      for (const result of results) {
        if (result.success) {
          removedCount++;
        } else {
          failedDeletes.push(result.uid);
        }
      }
    }

    if (failedDeletes.length > 0) {
      return jsonResponse({
        success: false,
        error: "CHAT_MEMBERS_CLEANUP_INCOMPLETE",
        message: "Đã đồng bộ thành viên nhưng còn một số UID cũ chưa xóa được.",
        totalUsers,
        eligibleCount: eligible.length,
        syncedCount,
        removedCount,
        failedDeleteCount: failedDeletes.length,
        failedDeleteUids: failedDeletes.slice(0, 30)
      }, 502);
    }

    return jsonResponse({
      success: true,
      totalUsers,
      eligibleCount: eligible.length,
      syncedCount,
      removedCount,
      message: "Đã khởi tạo và đối chiếu danh sách thành viên Chat thành công."
    });

  } catch (error) {
    console.error(
      "[Chat Rebuild] Error:",
      error?.stack || error?.message || error
    );

    return jsonResponse({
      success: false,
      error: "CHAT_MEMBERS_REBUILD_ERROR",
      message: "Có lỗi khi khởi tạo danh sách thành viên Chat."
    }, 500);
  }
}

// =========================================================
// POST /admin/chat/members/rebuild
// =========================================================
if (
  pathname === "/admin/chat/members/rebuild" &&
  request.method === "POST"
) {
  return handleChatMembersRebuild(request, env);
}

// =========================================================
// SMARTBOOK CHAT - READ STATE
// Lưu trạng thái đã đọc theo UID trên Firebase RTDB.
// Mỗi tài khoản chỉ được đọc/cập nhật trạng thái của mình.
// =========================================================

// GET /chat/read-state
async function handleChatGetReadState(request, env) {
  const auth = await getChatVerifiedUser(request, env);

  if (!auth.success) {
    return jsonResponse({
      success: false,
      message: auth.message
    }, auth.status || 403);
  }

  const uid = auth.user.uid;

  const result = await firebaseRequest(
    env,
    "rtdb",
    `chatReadState/${encodeURIComponent(uid)}`,
    { method: "GET" }
  );

  if (!result.success) {
    return jsonResponse({
      success: false,
      message: "Không thể tải trạng thái đã đọc."
    }, 502);
  }

  return jsonResponse({
    success: true,
    rooms: result.data || {}
  });
}


// POST /chat/read-state/mark
async function handleChatMarkRead(request, env) {
  const auth = await getChatVerifiedUser(request, env);

  if (!auth.success) {
    return jsonResponse({
      success: false,
      message: auth.message
    }, auth.status || 403);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return jsonResponse({
      success: false,
      message: "Dữ liệu không hợp lệ."
    }, 400);
  }

  const type = body.type;
  const roomId = body.roomId;

  if (
    !["general", "private"].includes(type) ||
    typeof roomId !== "string" ||
    !roomId ||
    roomId.length > 300
  ) {
    return jsonResponse({
      success: false,
      message: "Thông tin phòng Chat không hợp lệ."
    }, 400);
  }

  // Phòng chung chỉ chấp nhận roomId = general.
  if (type === "general" && roomId !== "general") {
    return jsonResponse({
      success: false,
      message: "Phòng Chat chung không hợp lệ."
    }, 400);
  }

  // Phòng riêng phải xác minh người dùng thuộc phòng.
  if (type === "private") {
    const roomCheck = await verifyChatPrivateRoom(
      env,
      auth.user.uid,
      roomId
    );

    if (!roomCheck.success) {
      return jsonResponse({
        success: false,
        message: roomCheck.message
      }, 403);
    }
  }

  const uid = auth.user.uid;

  // Tạo khóa riêng cho từng phòng.
  const roomKey = type === "general"
    ? "general"
    : `private_${roomId}`;

  // Thời điểm do Worker tạo, không nhận timestamp từ trình duyệt.
  const now = Date.now();

  const result = await firebaseRequest(
    env,
    "rtdb",
    `chatReadState/${encodeURIComponent(uid)}/${roomKey}`,
    {
      method: "PUT",
      body: {
        lastReadAt: now,
        updatedAt: now
      }
    }
  );

  if (!result.success) {
    return jsonResponse({
      success: false,
      message: "Không thể lưu trạng thái đã đọc."
    }, 502);
  }

  return jsonResponse({
    success: true,
    roomKey,
    lastReadAt: now
  });
}

// =========================================================
// SMARTBOOK CHAT - SECURE MESSAGE OPERATIONS
// =========================================================
// GET /chat/read-state
if (
  pathname === "/chat/read-state" &&
  request.method === "GET"
) {
  return handleChatGetReadState(request, env);
}

// POST /chat/read-state/mark
if (
  pathname === "/chat/read-state/mark" &&
  request.method === "POST"
) {
  return handleChatMarkRead(request, env);
}

// GET /chat/members
if (
  pathname === "/chat/members" &&
  request.method === "GET"
) {
  return handleChatMembers(request, env);
}

if (
  pathname === "/chat/messages/send" &&
  request.method === "POST"
) {
  return handleChatSendMessage(request, env);
}

// POST /chat/messages/like
if (
  pathname === "/chat/messages/like" &&
  request.method === "POST"
) {
  return handleChatLikeMessage(request, env);
}

if (
  pathname === "/chat/messages/recall" &&
  request.method === "POST"
) {
  return handleChatRecallMessage(request, env);
}

// Chat Media - gửi ảnh, video, tệp.
if (
  pathname === "/chat/media/send" &&
  request.method === "POST"
) {
  return handleChatMediaSendMessage(request, env);
}

// Chat Media - thu hồi tin nhắn và xóa media liên kết.
if (
  pathname === "/chat/media/recall" &&
  request.method === "POST"
) {
  return handleChatMediaRecallMessage(request, env);
}


// =========================================================
// FIREBASE AUTH - GET CURRENT USER PROFILE
// =========================================================
if (
  pathname === "/auth/get-profile" &&
  request.method === "GET"
) {
  const authorization =
    request.headers.get("Authorization") || "";

  const match = authorization.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    return jsonResponse({
      success: false,
      message: "Thiếu Firebase ID Token."
    }, 401);
  }

  let user;
  let projectId;

  // Xác minh danh tính bằng Firebase ID Token
  try {
    projectId = await env.FIREBASE_PROJECT_ID.get();

    user = await verifyFirebaseIdToken(
      match[1].trim(),
      projectId
    );
  } catch (error) {
    return jsonResponse({
      success: false,
      message: "Firebase ID Token không hợp lệ hoặc đã hết hạn."
    }, 401);
  }

  try {
    // Chỉ đọc hồ sơ theo UID đã xác minh.
    // Không nhận UID từ phía trình duyệt.
    const profilePath =
      `users/${encodeURIComponent(user.uid)}`;

    const result = await firebaseRequest(
      env,
      "firestore",
      profilePath,
      { method: "GET" }
    );

    if (!result.success) {
      if (result.status === 404) {
        return jsonResponse({
          success: false,
          profileExists: false,
          message: "Tài khoản chưa có hồ sơ Smartbook."
        }, 404);
      }

      return jsonResponse({
        success: false,
        message: "Không thể đọc hồ sơ tài khoản."
      }, 502);
    }

    const fields = result.data?.fields || {};

    // Chuyển dữ liệu Firestore sang JavaScript
    function decodeFirestoreValue(value) {
      if (!value) return null;

      if ("stringValue" in value) {
        return value.stringValue;
      }

      if ("booleanValue" in value) {
        return value.booleanValue;
      }

      if ("integerValue" in value) {
        return Number(value.integerValue);
      }

      if ("doubleValue" in value) {
        return value.doubleValue;
      }

      if ("nullValue" in value) {
        return null;
      }

      if ("mapValue" in value) {
        const mapFields = value.mapValue?.fields || {};

        return Object.fromEntries(
          Object.entries(mapFields).map(([key, item]) => [
            key,
            decodeFirestoreValue(item)
          ])
        );
      }

      if ("arrayValue" in value) {
        return (value.arrayValue?.values || []).map(
          decodeFirestoreValue
        );
      }

      return null;
    }

    const profile = Object.fromEntries(
      Object.entries(fields).map(([key, value]) => [
        key,
        decodeFirestoreValue(value)
      ])
    );

    return jsonResponse({
      success: true,
      profileExists: true,
      profile: {
        uid: user.uid,
        email: profile.email || user.email || "",
        status: profile.status || "pending",
        role: profile.role || "user",
        permissions: profile.permissions || {}
      },
      message: "Đã đọc hồ sơ tài khoản."
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      message: "Lỗi khi đọc hồ sơ tài khoản."
    }, 500);
  }
}


  // =========================================================
  // ADMIN BOOTSTRAP - INITIAL ROOT ADMIN
  // Tạm thời sử dụng để cấp quyền Admin gốc lần đầu.
  // =========================================================

  if (
    pathname === "/auth/bootstrap-admin" &&
    request.method === "POST"
  ) {
    // 1. Kiểm tra khóa Bootstrap.
    const bootstrapSecret = env.ADMIN_BOOTSTRAP_SECRET;
console.log(
  "[BOOTSTRAP] Secret configured:",
  typeof bootstrapSecret === "string" && bootstrapSecret.length > 0
);
    const suppliedSecret =
      request.headers.get("X-Admin-Bootstrap-Key") || "";

    if (
      typeof bootstrapSecret !== "string" ||
      !bootstrapSecret ||
      suppliedSecret !== bootstrapSecret
    ) {
      return jsonResponse({
        success: false,
        message: "Không có quyền thực hiện Bootstrap."
      }, 403);
    }

    // 2. Xác minh Firebase ID Token.
    const authorization =
      request.headers.get("Authorization") || "";

    const match = authorization.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return jsonResponse({
        success: false,
        message: "Thiếu Firebase ID Token."
      }, 401);
    }

    let user;
    let projectId;

    try {
      projectId = await env.FIREBASE_PROJECT_ID.get();

      user = await verifyFirebaseIdToken(
        match[1].trim(),
        projectId
      );
    } catch (error) {
      console.error(
        "[ADMIN BOOTSTRAP] Token verification failed:",
        error.message
      );

      return jsonResponse({
        success: false,
        message: "Firebase ID Token không hợp lệ."
      }, 401);
    }

    // 3. Chỉ chấp nhận đúng email Admin gốc đã xác định.
    const ROOT_ADMIN_EMAIL = "jonemac1975@gmail.com";

    if (
      String(user.email || "").toLowerCase() !== ROOT_ADMIN_EMAIL ||
      user.emailVerified !== true
    ) {
      return jsonResponse({
        success: false,
        message: "Tài khoản không đủ điều kiện làm Admin gốc."
      }, 403);
    }

    try {
      const uid = user.uid;
      const profilePath =
        `users/${encodeURIComponent(uid)}`;

      // 4. Đọc hồ sơ hiện tại.
      const existingProfile = await firebaseRequest(
        env,
        "firestore",
        profilePath,
        { method: "GET" }
      );

      const now = new Date().toISOString();

      if (existingProfile.success) {
        // Chỉ cập nhật status, role và updatedAt.
        // Không ghi đè các thông tin hồ sơ khác.
        const updateResult = await firebaseRequest(
          env,
          "firestore",
          `${profilePath}?updateMask.fieldPaths=status&updateMask.fieldPaths=role&updateMask.fieldPaths=updatedAt`,
          {
            method: "PATCH",
            body: {
              fields: {
                status: {
                  stringValue: "approved"
                },
                role: {
                  stringValue: "admin"
                },
                updatedAt: {
                  timestampValue: now
                }
              }
            }
          }
        );

        if (!updateResult.success) {
          console.error(
            "[ADMIN BOOTSTRAP] Update failed:",
            updateResult.status
          );

          return jsonResponse({
            success: false,
            message: "Không thể cập nhật hồ sơ Admin.",
            httpStatus: updateResult.status
          }, 502);
        }

      } else if (existingProfile.status === 404) {
        // Trường hợp chưa có hồ sơ Firestore.
        const createResult = await firebaseRequest(
          env,
          "firestore",
          `${profilePath}?currentDocument.exists=false`,
          {
            method: "PATCH",
            body: {
              fields: {
                uid: {
                  stringValue: uid
                },
                email: {
                  stringValue: user.email
                },
                status: {
                  stringValue: "approved"
                },
                role: {
                  stringValue: "admin"
                },
                permissions: {
                  mapValue: {
                    fields: {}
                  }
                },
                createdAt: {
                  timestampValue: now
                },
                updatedAt: {
                  timestampValue: now
                }
              }
            }
          }
        );

        if (!createResult.success) {
          console.error(
            "[ADMIN BOOTSTRAP] Create failed:",
            createResult.status
          );

          return jsonResponse({
            success: false,
            message: "Không thể tạo hồ sơ Admin.",
            httpStatus: createResult.status
          }, 502);
        }

      } else {
        console.error(
          "[ADMIN BOOTSTRAP] Firestore read failed:",
          existingProfile.status
        );

        return jsonResponse({
          success: false,
          message: "Không thể kiểm tra hồ sơ tài khoản."
        }, 502);
      }

      console.log(
        "[ADMIN BOOTSTRAP] Root admin initialized:",
        uid
      );

      // Đồng bộ quyền Admin gốc sang RTDB.
try {
  await syncUserAccess(
  env,
  uid,
  "approved",
  {},
  "admin"
);
} catch (error) {
  console.error(
    "[ADMIN BOOTSTRAP] RTDB sync failed:",
    error.message
  );

  return jsonResponse({
    success: false,
    firestoreUpdated: true,
    rtdbSynced: false,
    uid,
    message:
      "Hồ sơ Admin đã được cập nhật nhưng chưa đồng bộ được quyền RTDB."
  }, 502);
}

      return jsonResponse({
        success: true,
        uid,
        email: ROOT_ADMIN_EMAIL,
        status: "approved",
        role: "admin",
        message: "Đã cấp quyền Admin gốc cho Smartbook."
      });

    } catch (error) {
      console.error(
        "[ADMIN BOOTSTRAP] Error:",
        error.message
      );

      return jsonResponse({
        success: false,
        message: "Lỗi khi Bootstrap Admin."
      }, 500);
    }
  }
// =========================================================
// CORS - SMARTBOOK API
// =========================================================

function corsJsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Max-Age": "86400"
    }
  });
}

// =========================================================
// DEVICE MANAGER - REGISTER NEW DEVICE
// POST /devices/register
// =========================================================

if (
  pathname === "/devices/register" &&
  request.method === "POST"
) {
  try {
    // 1. Xác thực Firebase ID Token.
    const authorization =
      request.headers.get("Authorization") || "";

    const tokenMatch =
      authorization.match(/^Bearer\s+(.+)$/i);

    if (!tokenMatch) {
      return corsJsonResponse({
        success: false,
        error: "AUTH_TOKEN_REQUIRED",
        message: "Thiếu Firebase ID Token."
      }, 401);
    }

    const projectId =
      await env.FIREBASE_PROJECT_ID.get();

    const user = await verifyFirebaseIdToken(
      tokenMatch[1].trim(),
      projectId
    );

    // UID luôn lấy từ token đã xác minh.
    const uid = user.uid;

    // 2. Kiểm tra kích thước và kiểu dữ liệu.
    const contentType =
      request.headers.get("Content-Type") || "";

    if (!contentType.toLowerCase().includes("application/json")) {
      return corsJsonResponse({
        success: false,
        error: "INVALID_CONTENT_TYPE"
      }, 415);
    }

    const bodyText = await request.text();

    if (!bodyText || bodyText.length > 12000) {
      return corsJsonResponse({
        success: false,
        error: "INVALID_REQUEST_SIZE"
      }, 400);
    }

    let body;

    try {
      body = JSON.parse(bodyText);
    } catch {
      return corsJsonResponse({
        success: false,
        error: "INVALID_JSON"
      }, 400);
    }

    // 3. Kiểm tra thông tin thiết bị.
    const {
      version,
      deviceId,
      deviceName,
      algorithms,
      ecdhPublicKey,
      ecdsaPublicKey
    } = body;

    if (
      version !== 2 ||
      typeof deviceId !== "string" ||
      !/^[A-Za-z0-9_-]{16,64}$/.test(deviceId) ||
      typeof deviceName !== "string" ||
      !deviceName.trim() ||
      deviceName.trim().length > 80 ||
      !algorithms ||
      algorithms.exchange !== "ECDH-P256" ||
      algorithms.signature !== "ECDSA-P256" ||
      algorithms.derivation !== "HKDF-SHA-256"
    ) {
      return corsJsonResponse({
        success: false,
        error: "INVALID_DEVICE_DATA",
        message: "Thông tin thiết bị không hợp lệ."
      }, 400);
    }

    // 4. Giải mã và xác thực Public Key.
    function decodeDevicePublicKey(value) {
      if (
        typeof value !== "string" ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(value)
      ) {
        throw new Error("INVALID_PUBLIC_KEY");
      }

      const binary = atob(value);

      const bytes = Uint8Array.from(
        binary,
        char => char.charCodeAt(0)
      );

      // P-256 raw uncompressed public key: 65 bytes.
      if (
        bytes.length !== 65 ||
        bytes[0] !== 0x04
      ) {
        throw new Error("INVALID_PUBLIC_KEY");
      }

      return bytes;
    }

    const ecdhBytes =
      decodeDevicePublicKey(ecdhPublicKey);

    const ecdsaBytes =
      decodeDevicePublicKey(ecdsaPublicKey);

    // Kiểm tra điểm khóa thực sự thuộc đường cong P-256.
    await crypto.subtle.importKey(
      "raw",
      ecdhBytes,
      {
        name: "ECDH",
        namedCurve: "P-256"
      },
      false,
      []
    );

    await crypto.subtle.importKey(
      "raw",
      ecdsaBytes,
      {
        name: "ECDSA",
        namedCurve: "P-256"
      },
      false,
      ["verify"]
    );

    // 5. Xác định đường dẫn Firestore.
    const documentPath =
      `users/${encodeURIComponent(uid)}/devices/${deviceId}`;

    // 6. Đọc trước để kiểm tra đăng ký trùng.
    const existing = await firebaseRequest(
      env,
      "firestore",
      documentPath,
      { method: "GET" }
    );

    function readFirestoreString(fields, name) {
      return fields?.[name]?.stringValue ?? null;
    }

    function handleExistingDocument(result) {
      const fields = result.data?.fields || {};

      const sameKeys =
        readFirestoreString(fields, "ecdhPublicKey") === ecdhPublicKey &&
        readFirestoreString(fields, "ecdsaPublicKey") === ecdsaPublicKey;

      if (!sameKeys) {
        return corsJsonResponse({
          success: false,
          error: "DEVICE_KEY_CONFLICT",
          message: "Device ID đã tồn tại với Public Key khác."
        }, 409);
      }

      return corsJsonResponse({
        success: true,
        alreadyRegistered: true,
        device: {
          deviceId,
          status: readFirestoreString(fields, "status")
        },
        message: "Thiết bị đã được đăng ký trước đó."
      });
    }

    if (existing.success) {
      return handleExistingDocument(existing);
    }

    if (existing.status !== 404) {
      return corsJsonResponse({
        success: false,
        error: "FIRESTORE_READ_FAILED"
      }, 502);
    }

    // 7. Tạo thiết bị mới.
    // Trạng thái do Worker quyết định, không nhận từ client.
    const now = new Date().toISOString();

    const firestoreDocument = {
      fields: {
        uid: {
          stringValue: uid
        },
        deviceId: {
          stringValue: deviceId
        },
        deviceName: {
          stringValue: deviceName.trim()
        },
        version: {
          integerValue: "2"
        },
        status: {
          stringValue: "pending"
        },
        algorithms: {
          mapValue: {
            fields: {
              exchange: {
                stringValue: "ECDH-P256"
              },
              signature: {
                stringValue: "ECDSA-P256"
              },
              derivation: {
                stringValue: "HKDF-SHA-256"
              }
            }
          }
        },
        ecdhPublicKey: {
          stringValue: ecdhPublicKey
        },
        ecdsaPublicKey: {
          stringValue: ecdsaPublicKey
        },
        createdAt: {
          stringValue: now
        },
        updatedAt: {
          stringValue: now
        }
      }
    };

    // Điều kiện exists=false ngăn ghi đè thiết bị có sẵn.
    const created = await firebaseRequest(
      env,
      "firestore",
      `${documentPath}?currentDocument.exists=false`,
      {
        method: "PATCH",
        body: firestoreDocument
      }
    );

    if (created.success) {
      return corsJsonResponse({
        success: true,
        alreadyRegistered: false,
        device: {
          deviceId,
          status: "pending",
          createdAt: now
        },
        message: "Đăng ký thiết bị thành công. Đang chờ phê duyệt."
      }, 201);
    }

    // Nếu hai yêu cầu đăng ký đồng thời, đọc lại để kiểm tra.
    const latest = await firebaseRequest(
      env,
      "firestore",
      documentPath,
      { method: "GET" }
    );

    if (latest.success) {
      return handleExistingDocument(latest);
    }

    return corsJsonResponse({
      success: false,
      error: "DEVICE_REGISTRATION_FAILED",
      message: "Không thể lưu thông tin thiết bị."
    }, 502);

  } catch (error) {
    console.error(
      "Device registration failed:",
      error.message
    );

    return corsJsonResponse({
      success: false,
      error: "DEVICE_REGISTRATION_FAILED",
      message: "Không thể hoàn tất đăng ký thiết bị."
    }, 500);
  }
}

  // =========================================================
  // SMARTBOOK MAP - VERIFY APPROVED MEMBER AND MAP PERMISSION
  // Called internally by smartbook-map-api via Service Binding.
  // =========================================================
  if (pathname === "/map/auth/verify" && request.method === "POST") {
    const access = await requireApprovedUser(request, env, "map");

    if (!access.ok) {
      return access.response;
    }

    return jsonResponse({
      success: true,
      uid: access.uid,
      role: access.role,
      isAdmin: access.role === "admin"
    });
  }

  // =========================================================
  // FIREBASE AUTH - VERIFY USER ID TOKEN
  // =========================================================
  if (
    pathname === "/auth/verify" &&
    request.method === "POST"
  ) {
    const authorization =
      request.headers.get("Authorization") || "";

    const match = authorization.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return jsonResponse({
        success: false,
        authenticated: false,
        message: "Thiếu Firebase ID Token."
      }, 401);
    }

    try {
      const projectId =
        await env.FIREBASE_PROJECT_ID.get();

      const user = await verifyFirebaseIdToken(
        match[1].trim(),
        projectId
      );

      return jsonResponse({
        success: true,
        authenticated: true,
        user: {
          uid: user.uid,
          emailVerified: user.emailVerified
        },
        message: "Firebase ID Token hợp lệ."
      });

    } catch (error) {
      console.error(
        "Firebase ID Token verification failed:",
        error.message
      );

      return jsonResponse({
        success: false,
        authenticated: false,
        message: "ID Token không hợp lệ hoặc đã hết hạn."
      }, 401);
    }
  }

   // =========================================================
  // ĐỌC HỒ SƠ VÀ QUYỀN CỦA NGƯỜI ĐANG ĐĂNG NHẬP.
   // =========================================================
if (
  (
    pathname === "/auth/profile" ||
    pathname === "/auth/get-profile"
  ) &&
  request.method === "GET"
) {
  return handleAuthProfile(request, env);
}

  // =========================================================
  // TEST FIREBASE REST API CLIENT
  // =========================================================
  if (
    pathname === "/test-firebase-client" &&
    request.method === "GET"
  ) {
    const result = await firebaseRequest(
      env,
      "rtdb",
      "/_smartbook_healthcheck",
      {
        method: "GET"
      }
    );

    return jsonResponse({
      success: result.success,
      firebaseClient: result.success,
      service: "Realtime Database",
      httpStatus: result.status,
      message: result.success
        ? "Firebase REST API Client hoạt động thành công."
        : "Firebase REST API Client chưa truy cập được Realtime Database."
    }, result.success ? 200 : 502);
  }
  
  // =========================================================
  // TEST FIREBASE ADMIN ACCESS TOKEN
  // =========================================================
  if (
    pathname === "/test-firebase-token" &&
    request.method === "GET"
  ) {
    const auth = await getFirebaseAccessToken(env, [
      "https://www.googleapis.com/auth/cloud-platform",
      "https://www.googleapis.com/auth/userinfo.email",
      "https://www.googleapis.com/auth/firebase.database"
    ]);

    return jsonResponse({
      success: true,
      firebaseTokenReady: Boolean(auth.accessToken),
      projectId: auth.projectId,
      expiresIn: auth.expiresIn,
      message: "Firebase Admin Access Token tạo thành công."
    });
  }

    // =========================================================
  // TEST FIREBASE REALTIME DATABASE
  // =========================================================
  if (pathname === "/test-rtdb" && request.method === "GET") {
    try {
      const projectId = await env.FIREBASE_PROJECT_ID.get();
      const clientEmail = await env.FIREBASE_CLIENT_EMAIL.get();
      const privateKey = await env.FIREBASE_PRIVATE_KEY.get();

      if (!projectId || !clientEmail || !privateKey) {
        return jsonResponse({
          success: false,
          rtdbConnected: false,
          message: "Thiếu cấu hình Firebase Service Account."
        }, 500);
      }

      // Tạo JWT bằng Service Account.
      const assertion = await createFirebaseJwt(
  clientEmail,
  privateKey,
  [
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/firebase.database"
  ].join(" ")
);

      // Xin Access Token từ Google OAuth 2.0.
      const tokenResponse = await fetch(
        "https://oauth2.googleapis.com/token",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({
            grant_type:
              "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion
          })
        }
      );

      const tokenResult = await tokenResponse.json();
      const accessToken = tokenResult.access_token;

      if (!tokenResponse.ok || !accessToken) {
        return jsonResponse({
          success: false,
          rtdbConnected: false,
          oauthHttpStatus: tokenResponse.status,
          message: "Google OAuth không cấp được Access Token."
        }, 502);
      }

      // Kiểm tra quyền đọc RTDB ở chế độ shallow.
      const databaseUrl =
        `https://${projectId}-default-rtdb.asia-southeast1.firebasedatabase.app`;

      const rtdbResponse = await fetch(
        `${databaseUrl}/.json?shallow=true`,
        {
          method: "GET",
          headers: {
            "Authorization": `Bearer ${accessToken}`
          }
        }
      );

      const connected = rtdbResponse.ok;

      return jsonResponse({
        success: connected,
        rtdbConnected: connected,
        oauthHttpStatus: tokenResponse.status,
        rtdbHttpStatus: rtdbResponse.status,
        database: `${projectId}-default-rtdb`,
        message: connected
          ? "Kết nối và đọc Realtime Database thành công."
          : rtdbResponse.status === 401 ||
            rtdbResponse.status === 403
            ? "Service Account chưa được phép truy cập Realtime Database."
            : "Không thể truy cập Realtime Database."
      }, connected ? 200 : 502);

    } catch (error) {
      console.error("Realtime Database connection test failed.");

      return jsonResponse({
        success: false,
        rtdbConnected: false,
        message: "Đã xảy ra lỗi khi kiểm tra Realtime Database."
      }, 500);
    }
  }

    // =========================================================
  // TEST FIRESTORE CONNECTION
  // =========================================================
  if (pathname === "/test-firestore" && request.method === "GET") {
    try {
      const projectId = await env.FIREBASE_PROJECT_ID.get();
      const clientEmail = await env.FIREBASE_CLIENT_EMAIL.get();
      const privateKey = await env.FIREBASE_PRIVATE_KEY.get();

      if (!projectId || !clientEmail || !privateKey) {
        return jsonResponse({
          success: false,
          firestoreConnected: false,
          message: "Thiếu cấu hình Firebase Service Account."
        }, 500);
      }

      // Tạo JWT bằng Service Account.
      const assertion = await createFirebaseJwt(
        clientEmail,
        privateKey
      );

      // Xin Access Token từ Google OAuth 2.0.
      const tokenResponse = await fetch(
        "https://oauth2.googleapis.com/token",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({
            grant_type:
              "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion
          })
        }
      );

      const tokenResult = await tokenResponse.json();
      const accessToken = tokenResult.access_token;

      if (!tokenResponse.ok || !accessToken) {
        return jsonResponse({
          success: false,
          firestoreConnected: false,
          oauthHttpStatus: tokenResponse.status,
          message: "Google OAuth không cấp được Access Token."
        }, 502);
      }

      // Đọc thông tin database Firestore.
      const firestoreResponse = await fetch(
        `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/(default)`,
        {
          method: "GET",
          headers: {
            "Authorization": `Bearer ${accessToken}`
          }
        }
      );

      const connected = firestoreResponse.ok;

      return jsonResponse({
        success: connected,
        firestoreConnected: connected,
        oauthHttpStatus: tokenResponse.status,
        firestoreHttpStatus: firestoreResponse.status,
        database: "(default)",
        message: connected
          ? "Kết nối và đọc thông tin Firestore thành công."
          : firestoreResponse.status === 403
            ? "Google đã xác thực nhưng Service Account chưa đủ quyền truy cập Firestore hoặc API chưa được cấp quyền."
            : firestoreResponse.status === 404
              ? "Không tìm thấy Firestore database hoặc project."
              : "Không thể truy cập Firestore."
      }, connected ? 200 : 502);

    } catch (error) {
      console.error("Firestore connection test failed.");

      return jsonResponse({
        success: false,
        firestoreConnected: false,
        message: "Đã xảy ra lỗi khi kiểm tra kết nối Firestore."
      }, 500);
    }
  }

    // =========================================================
  // TEST FIREBASE AUTH
  // =========================================================
  if (pathname === "/test-firebase-auth" && request.method === "GET") {
    try {
      const clientEmail = await env.FIREBASE_CLIENT_EMAIL.get();
      const privateKey = await env.FIREBASE_PRIVATE_KEY.get();

      if (!clientEmail || !privateKey) {
        return jsonResponse({
          success: false,
          firebaseAuth: false,
          message: "Thiếu cấu hình Firebase Service Account."
        }, 500);
      }

      // Tạo JWT bằng Service Account.
      const assertion = await createFirebaseJwt(
        clientEmail,
        privateKey
      );

      // Gửi JWT đến Google OAuth 2.0.
      const response = await fetch(
        "https://oauth2.googleapis.com/token",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: new URLSearchParams({
            grant_type:
              "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion
          })
        }
      );

      const result = await response.json();

      const authenticated =
        response.ok && Boolean(result.access_token);

      return jsonResponse({
        success: authenticated,
        firebaseAuth: authenticated,
        googleHttpStatus: response.status,
        tokenReceived: authenticated,
        message: authenticated
          ? "Firebase Service Account xác thực thành công với Google."
          : "Google không chấp nhận xác thực Service Account."
      }, authenticated ? 200 : 502);

    } catch (error) {
      // Không trả chi tiết lỗi hoặc dữ liệu nhạy cảm ra trình duyệt.
      console.error("Firebase authentication test failed.");

      return jsonResponse({
        success: false,
        firebaseAuth: false,
        message: "Không thể hoàn tất xác thực Firebase Service Account."
      }, 500);
    }
  }
    // =========================================================
  // TEST FIREBASE SECRETS
  // =========================================================
  if (pathname === "/test-firebase" && request.method === "GET") {
    const projectId = await env.FIREBASE_PROJECT_ID.get();
    const clientEmail = await env.FIREBASE_CLIENT_EMAIL.get();
    const privateKey = await env.FIREBASE_PRIVATE_KEY.get();

    const checks = {
      projectId: Boolean(projectId?.trim()),
      clientEmail: Boolean(clientEmail?.trim()),
      privateKey: Boolean(privateKey?.trim())
    };

    const allConfigured = Object.values(checks).every(Boolean);

    return jsonResponse({
      success: allConfigured,
      firebaseSecrets: checks,
      allConfigured,
      message: allConfigured
        ? "Đọc cả 3 Firebase Secrets thành công."
        : "Thiếu một hoặc nhiều Firebase Secrets."
    }, allConfigured ? 200 : 500);
  }

  // KIỂM TRA KẾT NỐI CLOUDINARY
  if (pathname === "/test-cloudinary" && request.method === "GET") {
    const cloudName = await env.CLOUDINARY_CLOUD_NAME.get();
    const apiKey = await env.CLOUDINARY_API_KEY.get();
    const apiSecret = await env.CLOUDINARY_API_SECRET.get();

    if (!cloudName || !apiKey || !apiSecret) {
      return jsonResponse({
        success: false,
        message: "Thiếu cấu hình Cloudinary trong Secrets Store."
      }, 500);
    }

    const credentials = btoa(`${apiKey}:${apiSecret}`);

    const response = await fetch(
      `https://api.cloudinary.com/v1_1/${cloudName}/ping`,
      {
        method: "GET",
        headers: {
          "Authorization": `Basic ${credentials}`
        }
      }
    );

    return jsonResponse({
      success: response.ok,
      cloudinaryConnected: response.ok,
      message: response.ok
        ? "Kết nối Cloudinary thành công."
        : "Cloudinary từ chối xác thực.",
      httpStatus: response.status
    }, response.ok ? 200 : 502);
  }

  // KIỂM TRA SECRET
  if (pathname === "/test-secret" && request.method === "GET") {
    const secret = await env.SMARTBOOK_TEST_SECRET.get();

    return jsonResponse({
      success: true,
      secretConfigured: Boolean(secret),
      message: secret
        ? "Secrets Store kết nối thành công."
        : "Secret chưa có giá trị."
    });
  }


  // KIỂM TRA WORKER
  if (pathname === "/health" && request.method === "GET") {
    return jsonResponse({
      success: true,
      service: APP_NAME,
      version: APP_VERSION,
      status: "running",
      timestamp: new Date().toISOString()
    });
  }

  // TRANG CHỦ API
  if (pathname === "/" && request.method === "GET") {
    return jsonResponse({
      success: true,
      message: "Smartbook API is running.",
      version: APP_VERSION,
      endpoints: [
        "GET /health",
        "GET /test-secret",
        "POST /map/auth/verify"
      ]
    });
  }

  return jsonResponse({
    success: false,
    error: "ENDPOINT_NOT_FOUND",
    message: "API endpoint không tồn tại."
  }, 404);
}

export default {

  // Cấu hình Cron Trigger hằng ngày trên Cloudflare để dọn các phiên cũ.
  

async scheduled(controller, env, ctx) {
  const tasks = [];

  // 1. Giữ nguyên chức năng dọn các phiên Call Engine cũ.
  tasks.push(
    callCleanupStaleSessions(env).catch(error => {
      console.error(
        "[SMARTBOOK CLEANUP CRON] Failed:",
        error?.stack || error?.message || error
      );
    })
  );

  // 2. AI Today - cập nhật tin lúc 05:00 sáng Việt Nam.
  // Cloudflare Cron sử dụng UTC: 22:00 UTC = 05:00 UTC+7.
  if (controller?.cron === "0 22 * * *") {
    tasks.push((async () => {
      const startedAt = new Date().toISOString();

      console.log("[AI TODAY DAILY] Started:", {
        cron: controller.cron,
        scheduledTime: controller.scheduledTime || null,
        startedAt
      });

      try {
        const result = await aiTodayCollectRss({
        env,
        dryRun: false,
        maxPerSource: 8,
        maxPerCategory: 12
        });

        const summary = {
          status: result.status,
          success: result.success,
          collectedAt: result.collectedAt,
          sourceCount: result.sourceCount,
          successfulSources: result.successfulSources,
          failedSources: result.failedSources,
          totalFound: result.totalFound,
          totalPrepared: result.totalPrepared,
          totalSaved: result.totalSaved,
          totalDuplicates: result.totalDuplicates,
          categoryCounts: result.categoryCounts,
           };

        if (result.failedSources > 0) {
          console.error(
            "[AI TODAY DAILY] Completed with errors:",
            summary
          );
        } else {
          console.log(
            "[AI TODAY DAILY] Completed:",
            summary
          );
        }

      } catch (error) {
        console.error(
          "[AI TODAY DAILY] Fatal error:",
          error?.stack || error?.message || error
        );
      }
    })());
  }

  const work = Promise.allSettled(tasks);

  if (ctx?.waitUntil) {
    ctx.waitUntil(work);
  } else {
    await work;
  }
},



  async fetch(request, env, ctx) {

    const origin = request.headers.get("Origin") || "";

    // Xử lý yêu cầu CORS preflight.
    if (request.method === "OPTIONS") {

      if (!ALLOWED_ORIGINS.has(origin)) {
        return new Response(null, { status: 403 });
      }

      return new Response(null, {
        status: 204,
        headers: getCorsHeaders(request)
      });
    }

    try {

      const response = await handleRequest(request, env);

      return addCorsHeaders(response, request);

    } catch (error) {

      console.error("Smartbook API Error:", error);

      const response = jsonResponse({
        success: false,
        error: "INTERNAL_SERVER_ERROR",
        message: "Đã xảy ra lỗi trong hệ thống."
      }, 500);

      return addCorsHeaders(response, request);
    }
  }
};