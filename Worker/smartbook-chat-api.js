
/* =========================================================
   SMARTBOOK CHAT API
   Worker xử lý nghiệp vụ Chat.

   Giai đoạn 2:
   - Health check.
   - Chuyển tiếp xác minh Firebase ID Token
     qua Service Binding SMARTBOOK_API.
   - Không lưu Firebase Secret tại Worker này.
   ========================================================= */

const APP_NAME = "Smartbook Chat API";
const APP_VERSION = "1.0.1";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Cache-Control": "no-store"
};

// Trả JSON thống nhất.
function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS
    }
  });
}

// Kiểm tra trạng thái Worker.
async function handleHealth() {
  return jsonResponse({
    success: true,
    service: APP_NAME,
    version: APP_VERSION,
    status: "running",
    timestamp: new Date().toISOString()
  });
}

// Chuyển tiếp xác minh Firebase ID Token đến Worker trung tâm.
async function handleVerifyAuth(request, env) {
  if (request.method !== "POST") {
    return jsonResponse({
      success: false,
      error: "METHOD_NOT_ALLOWED"
    }, 405);
  }

  const authorization = request.headers.get("Authorization");

  if (!authorization || !authorization.startsWith("Bearer ")) {
    return jsonResponse({
      success: false,
      authenticated: false,
      error: "MISSING_ID_TOKEN",
      message: "Thiếu Firebase ID Token."
    }, 401);
  }

  // Kiểm tra Service Binding.
  if (!env.SMARTBOOK_API) {
    console.error("[Chat API] Thiếu binding SMARTBOOK_API.");

    return jsonResponse({
      success: false,
      error: "CENTRAL_API_BINDING_MISSING",
      message: "Chưa kết nối Worker trung tâm."
    }, 500);
  }

  // Gọi endpoint xác minh đã có trên smartbook-api.
  const centralRequest = new Request(
    "https://smartbook-api/auth/verify",
    {
      method: "POST",
      headers: {
        "Authorization": authorization
      }
    }
  );

  const centralResponse = await env.SMARTBOOK_API.fetch(
    centralRequest
  );

  // Chuyển tiếp nguyên trạng kết quả xác minh.
  const responseHeaders = new Headers(centralResponse.headers);

  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    responseHeaders.set(key, value);
  }

  return new Response(centralResponse.body, {
    status: centralResponse.status,
    headers: responseHeaders
  });
}


/* =========================================================
   CHAT API - TRUNG CHUYỂN YÊU CẦU ĐẾN SMARTBOOK API
   - Xác thực sự hiện diện của Firebase ID Token.
   - Chuyển tiếp nội dung yêu cầu qua Service Binding.
   - Giữ nguyên mã trạng thái và nội dung phản hồi.
   - Bổ sung CORS cho trình duyệt.
   ========================================================= */

async function proxyChatRequest(request, env, centralPath) {
  // Kiểm tra Service Binding đến Worker trung tâm.
  if (!env.SMARTBOOK_API) {
    return jsonResponse({
      success: false,
      error: "CENTRAL_API_BINDING_MISSING",
      message: "Chưa kết nối Service Binding SMARTBOOK_API."
    }, 500);
  }

  // Lấy Firebase ID Token từ yêu cầu của trình duyệt.
  const authorization = request.headers.get("Authorization");

  if (!authorization || !authorization.startsWith("Bearer ")) {
    return jsonResponse({
      success: false,
      error: "UNAUTHORIZED",
      message: "Thiếu Firebase ID Token."
    }, 401);
  }

  // Đọc nội dung yêu cầu gửi lên.
  const body = await request.text();

  // Gọi route tương ứng trên smartbook-api.
  const centralResponse = await env.SMARTBOOK_API.fetch(
    new Request(`https://smartbook-api${centralPath}`, {
      method: "POST",
      headers: {
        "Authorization": authorization,
        "Content-Type": "application/json"
      },
      body
    })
  );

  // Sao chép phản hồi và bổ sung CORS.
  const responseHeaders = new Headers(centralResponse.headers);

  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    responseHeaders.set(key, value);
  }

  return new Response(centralResponse.body, {
    status: centralResponse.status,
    headers: responseHeaders
  });
}


/* =========================================================
   CALL API - TRUNG CHUYỂN YÊU CẦU JaaS
   - Hỗ trợ GET và POST.
   - Bắt buộc có Firebase ID Token.
   - Giữ nguyên query string.
   - Chuyển tiếp phản hồi từ Worker trung tâm.
========================================================= */

async function proxyCallRequest(request, env, centralPath) {
  if (!env.SMARTBOOK_API) {
    return jsonResponse({
      success: false,
      error: "CENTRAL_API_BINDING_MISSING",
      message: "Chưa kết nối Worker trung tâm."
    }, 500);
  }

  const authorization = request.headers.get("Authorization");

  if (!authorization?.startsWith("Bearer ")) {
    return jsonResponse({
      success: false,
      authenticated: false,
      error: "UNAUTHORIZED",
      message: "Thiếu Firebase ID Token."
    }, 401);
  }

  const sourceUrl = new URL(request.url);

  const targetUrl =
    `https://smartbook-api${centralPath}${sourceUrl.search}`;

  const headers = {
    "Authorization": authorization
  };

  const contentType = request.headers.get("Content-Type");

  if (contentType) {
    headers["Content-Type"] = contentType;
  }

  const options = {
    method: request.method,
    headers
  };

  // GET không có request body.
  if (!["GET", "HEAD"].includes(request.method)) {
    options.body = await request.text();
  }

  const centralResponse = await env.SMARTBOOK_API.fetch(
    new Request(targetUrl, options)
  );

  const responseHeaders = new Headers(centralResponse.headers);

  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    responseHeaders.set(key, value);
  }

  return new Response(centralResponse.body, {
    status: centralResponse.status,
    headers: responseHeaders
  });
}

// Bộ định tuyến API.
async function handleRequest(request, env) {
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: CORS_HEADERS
    });
  }

  // GET /members
// Lấy danh sách thành viên an toàn từ Worker trung tâm.
if (
  request.method === "GET" &&
  url.pathname === "/members"
) {
  return proxyCallRequest(
    request,
    env,
    "/chat/members"
  );
}

// =========================================================
// CHAT READ STATE - ĐỌC VÀ CẬP NHẬT TRẠNG THÁI ĐÃ ĐỌC
// =========================================================

// GET /read-state
if (
  request.method === "GET" &&
  url.pathname === "/read-state"
) {
  return proxyCallRequest(
    request,
    env,
    "/chat/read-state"
  );
}

// POST /read-state/mark
if (
  request.method === "POST" &&
  url.pathname === "/read-state/mark"
) {
  return proxyCallRequest(
    request,
    env,
    "/chat/read-state/mark"
  );
}

  // POST /messages/send
  // Chuyển yêu cầu gửi tin nhắn đến smartbook-api.
  if (request.method === "POST" && url.pathname === "/messages/send") {
    return proxyChatRequest(
      request,
      env,
      "/chat/messages/send"
    );
  }

  // POST /messages/recall
  // Chuyển yêu cầu thu hồi tin nhắn đến smartbook-api.
  if (request.method === "POST" && url.pathname === "/messages/recall") {
    return proxyChatRequest(
      request,
      env,
      "/chat/messages/recall"
    );
  }

  // POST /messages/like
// Chuyển yêu cầu Like/Unlike đến smartbook-api.
if (
  request.method === "POST" &&
  url.pathname === "/messages/like"
) {
  return proxyChatRequest(
    request,
    env,
    "/chat/messages/like"
  );
}
  

  if (request.method === "GET" && url.pathname === "/health") {
    return handleHealth();
  }

  if (url.pathname === "/auth/verify") {
    return handleVerifyAuth(request, env);
  }

  // =========================================================
// ĐỌC QUYỀN CHAT CỦA NGƯỜI ĐANG ĐĂNG NHẬP
// =========================================================

if (
  request.method === "GET" &&
  url.pathname === "/auth/permissions"
) {
  if (!env.SMARTBOOK_API) {
    return jsonResponse({
      success: false,
      error: "CENTRAL_API_BINDING_MISSING"
    }, 500);
  }

  const authorization = request.headers.get("Authorization");

  if (!authorization?.startsWith("Bearer ")) {
    return jsonResponse({
      success: false,
      authenticated: false,
      message: "Thiếu Firebase ID Token."
    }, 401);
  }

  const centralResponse = await env.SMARTBOOK_API.fetch(
    new Request("https://smartbook-api/auth/profile", {
      method: "GET",
      headers: {
        "Authorization": authorization
      }
    })
  );

  const responseHeaders = new Headers(centralResponse.headers);

  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    responseHeaders.set(key, value);
  }

  return new Response(centralResponse.body, {
    status: centralResponse.status,
    headers: responseHeaders
  });
}


/* =========================================================
   SMARTBOOK CALL API - JaaS
   Chỉ trung chuyển yêu cầu; Worker trung tâm xác minh quyền phiên.
========================================================= */

const callRoutes = {
  "POST /calls/create": "/chat/calls/create",
  "POST /calls/invite": "/chat/calls/invite",
  "POST /calls/respond": "/chat/calls/respond",
  "POST /calls/accept": "/chat/calls/accept",
  "POST /calls/reject": "/chat/calls/reject",
  "POST /calls/join": "/chat/calls/join",
  "POST /calls/leave": "/chat/calls/leave",
  "POST /calls/close": "/chat/calls/close",
  "POST /calls/end": "/chat/calls/end",
  "GET /calls/session": "/chat/calls/session",
  "GET /calls/incoming": "/chat/calls/incoming"
};

const callRouteKey = `${request.method} ${url.pathname}`;
const centralCallPath = callRoutes[callRouteKey];

if (centralCallPath) {
  return proxyCallRequest(request, env, centralCallPath);
}

  if (request.method === "GET" && url.pathname === "/") {
    return jsonResponse({
      success: true,
      message: "Smartbook Chat API is running.",
      version: APP_VERSION,
      endpoints: [
  "GET /health",
  "POST /auth/verify",
  "GET /auth/permissions",
  "POST /messages/send",
  "POST /messages/recall",
  "POST /messages/like",
  "POST /calls/create",
  "POST /calls/invite",
  "POST /calls/respond",
  "POST /calls/accept",
  "POST /calls/reject",
  "POST /calls/join",
  "POST /calls/leave",
  "POST /calls/close",
  "POST /calls/end",
  "GET /calls/session",
  "GET /calls/incoming"
]
    });
  }

  return jsonResponse({
    success: false,
    error: "ENDPOINT_NOT_FOUND",
    message: "API endpoint không tồn tại."
  }, 404);
}

// Entry point.
export default {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      console.error("[Smartbook Chat API]", error);

      return jsonResponse({
        success: false,
        error: "INTERNAL_SERVER_ERROR",
        message: "Lỗi máy chủ Chat."
      }, 500);
    }
  }
};
