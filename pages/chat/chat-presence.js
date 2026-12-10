
/* =========================================================
   SMARTBOOK CHAT - PRESENCE
   Quản lý trạng thái Online / Offline bằng Firebase RTDB.
   Mỗi tab hoặc thiết bị có một connectionId riêng.
========================================================= */

import { ref, push, onValue, onDisconnect, set, remove, serverTimestamp} from "https://www.gstatic.com/firebasejs/13.2.0/firebase-database.js";


/**
 * Đăng ký trạng thái Online cho tài khoản hiện tại.
 * Khi mất kết nối, Firebase tự xóa đúng connection của tab này.
 *
 * @returns {Function} Hàm dừng presence.
 */

export function startChatPresence({ rtdb, uid }) {
  if (!rtdb || !uid) return () => Promise.resolve();

  const connectedRef = ref(rtdb, ".info/connected");

  let stopped = false;
  let generation = 0;
  let connectionRef = null;
  let disconnectRef = null;
  let stopPromise = null;

  const unsubscribe = onValue(connectedRef, async snapshot => {
    if (stopped) return;

    if (snapshot.val() !== true) {
      generation++;
      connectionRef = null;
      disconnectRef = null;
      return;
    }

    // Không tạo kết nối trùng cho cùng một lần kết nối.
    if (connectionRef) return;

    const currentGeneration = ++generation;

    const newConnectionRef = push(
      ref(rtdb, `chatPresence/${uid}`)
    );

    const newDisconnectRef = onDisconnect(newConnectionRef);

    connectionRef = newConnectionRef;
    disconnectRef = newDisconnectRef;

    try {
      // Đăng ký xóa kết nối phía máy chủ trước khi ghi Online.
      await newDisconnectRef.remove();

      if (
        stopped ||
        currentGeneration !== generation
      ) {
        await newDisconnectRef.cancel();
        return;
      }

      await set(newConnectionRef, {
        state: "online",
        lastChanged: serverTimestamp()
      });

    } catch (error) {
      console.error(
        "[Chat Presence] Không thể đăng ký Online:",
        error
      );

      if (currentGeneration === generation) {
        connectionRef = null;
        disconnectRef = null;
      }
    }
  });

  // Dọn dẹp khi đăng xuất hoặc rời trang.
  // Trả Promise để main.js có thể await.
  return () => {
    if (stopPromise) return stopPromise;

    stopped = true;
    generation++;

    unsubscribe();

    const oldConnectionRef = connectionRef;

    connectionRef = null;
    disconnectRef = null;

    stopPromise = (async () => {
      if (!oldConnectionRef) return;

      try {
        await remove(oldConnectionRef);

        console.log(
          "[Chat Presence] Đã xóa kết nối Online:",
          uid
        );

      } catch (error) {
        console.error(
          "[Chat Presence] Không thể xóa kết nối:",
          uid,
          error
        );
      }
    })();

    return stopPromise;
  };
}



/**
 * Theo dõi trạng thái Online / Offline của một thành viên.
 *
 * @returns {Function} Hàm hủy listener.
 */
export function watchChatPresence({
  rtdb,
  uid,
  onChange,
  onError
}) {
  if (!rtdb || !uid || typeof onChange !== "function") {
    return () => {};
  }

  const presenceRef = ref(rtdb, `chatPresence/${uid}`);

  return onValue(
    presenceRef,

    snapshot => {
      const connections = snapshot.val() || {};

      const isOnline = Object.values(connections).some(
        connection => connection?.state === "online"
      );

      onChange(isOnline);
    },

    error => {
      console.error(
        "[Chat Presence] Lỗi theo dõi:",
        uid,
        error
      );

      onError?.(error);
    }
  );
}
