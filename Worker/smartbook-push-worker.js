
/* =========================================================
   SMARTBOOK - PUSH NOTIFICATION SERVICE WORKER
   Nhiệm vụ:
   1. Tiếp nhận thông báo Web Push.
   2. Hiển thị thông báo cuộc gọi đến.
   3. Khi người dùng nhấn thông báo, mở hoặc chuyển về Smartbook.
   4. Gửi dữ liệu cuộc gọi về trang Smartbook đang mở.
   ========================================================= */

// Kích hoạt Service Worker mới ngay sau khi cài đặt.
self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

// Cho phép Service Worker kiểm soát các trang Smartbook.
self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

// Tiếp nhận dữ liệu Web Push từ máy chủ.
self.addEventListener("push", (event) => {
  event.waitUntil((async () => {
    let payload = {};

    try {
      payload = event.data ? event.data.json() : {};
    } catch (error) {
      console.error("Smartbook Push: Dữ liệu không hợp lệ", error);
    }

    const callerName = payload.callerName || "Thành viên";
    const callType = payload.type === "video" ? "video" : "audio";

    const title = payload.title || "Cuộc gọi đến Smartbook";

    const options = {
      body: payload.body ||
        `${callerName} đang gọi ${callType === "video" ? "video" : "thoại"} cho bạn.`,
      tag: payload.callId
        ? `smartbook-call-${payload.callId}`
        : "smartbook-incoming-call",
      data: {
        callId: payload.callId || "",
        roomId: payload.roomId || "",
        callerUid: payload.callerUid || "",
        callerName,
        type: callType,
        url: "./index.html"
      },
      requireInteraction: true,
      vibrate: [200, 100, 200, 100, 400]
    };

    await self.registration.showNotification(title, options);
  })());
});

// Xử lý khi người dùng nhấn vào thông báo.
self.addEventListener("notificationclick", (event) => {
  event.notification.close();

  event.waitUntil((async () => {
    const data = event.notification.data || {};

    const targetUrl = new URL(
      data.url || "./index.html",
      self.registration.scope
    ).href;

    // Tìm cửa sổ Smartbook đang mở.
    const windowClients = await self.clients.matchAll({
      type: "window",
      includeUncontrolled: true
    });

    for (const client of windowClients) {
      if (client.url.startsWith(self.registration.scope)) {
        await client.focus();

        // Chuyển dữ liệu cuộc gọi về ứng dụng.
        client.postMessage({
          type: "SMARTBOOK_INCOMING_CALL_NOTIFICATION",
          call: data
        });

        return;
      }
    }

    // Nếu Smartbook chưa mở, mở ứng dụng.
    if (self.clients.openWindow) {
      await self.clients.openWindow(targetUrl);
    }
  })());
});
