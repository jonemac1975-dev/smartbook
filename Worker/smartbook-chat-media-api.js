
/* =========================================================
   SMARTBOOK CHAT MEDIA API
   Worker chuyên xử lý request media của Chat.

   - Xác thực và xử lý nghiệp vụ tại smartbook-api.
   - Không lưu Firebase hoặc Cloudinary secrets tại đây.
   - Kết nối central Worker qua Service Binding:
     SMARTBOOK_API
========================================================= */

const APP_NAME = "Smartbook Chat Media API";
const APP_VERSION = "1.0.0";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400"
};

// Trả JSON thống nhất.
function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=UTF-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS
    }
  });
}

// Gọi central Worker qua Service Binding.
async function proxyToCentral(request, env, centralPath) {
  if (!env.SMARTBOOK_API) {
    return jsonResponse({
      success: false,
      error: "SMARTBOOK_API_BINDING_MISSING",
      message: "Chưa cấu hình Service Binding SMARTBOOK_API."
    }, 500);
  }

  const targetUrl =
    `https://smartbook-api.internal${centralPath}`;

  // Giữ nguyên Authorization và body của request gốc.
  const upstreamRequest = new Request(
    targetUrl,
    request
  );

  const upstreamResponse =
    await env.SMARTBOOK_API.fetch(upstreamRequest);

  // Bổ sung CORS cho phản hồi từ central Worker.
  const headers = new Headers(upstreamResponse.headers);

  Object.entries(CORS_HEADERS).forEach(([key, value]) => {
    headers.set(key, value);
  });

  headers.set("Cache-Control", "no-store");

  return new Response(
    upstreamResponse.body,
    {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers
    }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    // Xử lý preflight CORS.
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: CORS_HEADERS
      });
    }

    try {
      // Kiểm tra Worker hoạt động.
      if (
        pathname === "/health" &&
        request.method === "GET"
      ) {
        return jsonResponse({
          success: true,
          service: APP_NAME,
          version: APP_VERSION,
          status: "running"
        });
      }

      // Gửi tin nhắn có media.
      if (
        pathname === "/media/send" &&
        request.method === "POST"
      ) {
        return await proxyToCentral(
          request,
          env,
          "/chat/media/send"
        );
      }

      // Thu hồi tin nhắn và xử lý media liên kết.
      if (
        pathname === "/media/recall" &&
        request.method === "POST"
      ) {
        return await proxyToCentral(
          request,
          env,
          "/chat/media/recall"
        );
      }

      return jsonResponse({
        success: false,
        error: "ENDPOINT_NOT_FOUND",
        message: "Không tìm thấy endpoint."
      }, 404);

    } catch (error) {
      console.error(
        `[${APP_NAME}]`,
        error?.message || error
      );

      return jsonResponse({
        success: false,
        error: "CHAT_MEDIA_API_ERROR",
        message: "Không thể xử lý yêu cầu media."
      }, 500);
    }
  }
};
