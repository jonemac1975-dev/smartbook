/* =========================================================
   SMARTBOOK CHAT - CALL ENGINE (JaaS)
   - Phòng họp chung: mời một hoặc nhiều thành viên.
   - Gọi thoại / video: gọi 1:1 từ cửa sổ Chat riêng.
   - Nhận lời mời đến, chấp nhận / từ chối.
   - JaaS IFrame API xử lý audio/video; Worker quản lý quyền phiên.
   - Không ghi hình.
========================================================= */

const CHAT_CALL_API = "https://smartbook-chat-api.truongthanh10101971.workers.dev";
const JAAS_DOMAIN = "8x8.vc";
const INCOMING_POLL_MS = 5000;
const SESSION_POLL_MS = 5000;

export function createChatCalls({ getCurrentUser, getMembers, setStatus }) {
  let initialized = false;
  let currentContext = { type: "general", targetUid: null };
  let incomingTimer = null;
  let sessionTimer = null;
  let activeDialog = null;
  let activeMeeting = null;
  let activeCall = null;
  let isFinishing = false;
  const incomingQueue = new Map();
  const jaasScriptPromises = new Map();

  const $ = id => document.getElementById(id);

  function showStatus(message, isError = false) {
    if (typeof setStatus === "function") setStatus(message, isError);
  }

  function currentUid() {
    return getCurrentUser?.()?.uid || null;
  }

  function resolveTargetUid() {
    const target = currentContext.targetUid;
    return typeof target === "string" ? target : target?.uid || null;
  }

  async function apiRequest(path, { method = "GET", body } = {}) {
    const user = getCurrentUser?.();
    if (!user) throw new Error("Vui lòng đăng nhập để sử dụng cuộc gọi.");

    const idToken = await user.getIdToken();
    const options = {
      method,
      headers: { Authorization: `Bearer ${idToken}` }
    };

    if (body !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }

    const response = await fetch(`${CHAT_CALL_API}${path}`, options);
    let result = {};
    try { result = await response.json(); } catch (_) {}

    if (!response.ok || result.success === false) {
      throw new Error(result.message || result.error || `Yêu cầu cuộc gọi thất bại (HTTP ${response.status}).`);
    }
    return result;
  }

  function makeButton(label, className, onClick) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.textContent = label;
    button.addEventListener("click", onClick);
    return button;
  }

  function closeDialog() {
    if (activeDialog) {
      activeDialog.remove();
      activeDialog = null;
    }
  }

  function createDialog(titleText, descriptionText = "") {
    closeDialog();

    const overlay = document.createElement("div");
    overlay.className = "chat-call-dialog-overlay";

    const dialog = document.createElement("section");
    dialog.className = "chat-call-dialog";
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-label", titleText);

    const heading = document.createElement("div");
    heading.className = "chat-call-dialog-heading";

    const title = document.createElement("h3");
    title.textContent = titleText;
    heading.appendChild(title);

    const close = makeButton("×", "chat-call-dialog-x", closeDialog);
    close.setAttribute("aria-label", "Đóng");
    heading.appendChild(close);

    const body = document.createElement("div");
    body.className = "chat-call-dialog-body";
    if (descriptionText) {
      const description = document.createElement("p");
      description.className = "chat-call-dialog-description";
      description.textContent = descriptionText;
      body.appendChild(description);
    }

    const actions = document.createElement("div");
    actions.className = "chat-call-dialog-actions";

    dialog.append(heading, body, actions);
    overlay.appendChild(dialog);
    overlay.addEventListener("click", event => {
      if (event.target === overlay) closeDialog();
    });
    document.body.appendChild(overlay);
    activeDialog = overlay;

    return { overlay, dialog, body, actions };
  }

  function memberLabel(member) {
    return member?.displayName || member?.nickname || member?.name || "Thành viên Smartbook";
  }

  function openMemberPicker({ title, description, onSubmit, submitLabel = "Gửi lời mời" }) {
    const current = currentUid();
    const members = (getMembers?.() || []).filter(member => member?.uid && member.uid !== current);
    if (!members.length) {
      showStatus("Chưa có thành viên Chat nào khác để mời.", true);
      return;
    }

    const { body, actions } = createDialog(title, description);
    const list = document.createElement("div");
    list.className = "chat-call-member-picker";
    const selected = new Set();

    members.forEach(member => {
      const label = document.createElement("label");
      label.className = "chat-call-member-option";

      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = member.uid;
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) selected.add(member.uid);
        else selected.delete(member.uid);
        submit.disabled = selected.size === 0;
      });

      const avatar = document.createElement("span");
      avatar.className = "chat-call-member-avatar";
      if (member.avatarUrl) {
        const image = document.createElement("img");
        image.src = member.avatarUrl;
        image.alt = "";
        avatar.appendChild(image);
      } else {
        avatar.textContent = memberLabel(member).charAt(0).toLocaleUpperCase("vi-VN");
      }

      const name = document.createElement("span");
      name.className = "chat-call-member-name";
      name.textContent = memberLabel(member);
      label.append(checkbox, avatar, name);
      list.appendChild(label);
    });

    body.appendChild(list);
    const cancel = makeButton("Hủy", "chat-call-button chat-call-button-muted", closeDialog);
    const submit = makeButton(submitLabel, "chat-call-button chat-call-button-primary", async () => {
      if (!selected.size) return;
      submit.disabled = true;
      cancel.disabled = true;
      try {
        await onSubmit([...selected]);
        closeDialog();
      } catch (error) {
        showStatus(error.message || "Không thể gửi lời mời.", true);
        submit.disabled = false;
        cancel.disabled = false;
      }
    });
    submit.disabled = true;
    actions.append(cancel, submit);
  }

  async function createGroupCall(invitees) {
    showStatus("Đang tạo phòng họp chung...");
    const created = await apiRequest("/calls/create", {
      method: "POST",
      body: { type: "group", invitees }
    });
    await joinAndOpen(created.sessionId, true, null, created.type);
  }

  async function startDirectCall(type) {
    const inviteeUid = resolveTargetUid();
    if (currentContext.type !== "private" || !inviteeUid) {
      showStatus("Anh/chị hãy chọn một thành viên trong danh sách để gọi thoại hoặc video.", true);
      return;
    }
    if (inviteeUid === currentUid()) {
      showStatus("Không thể gọi cho chính tài khoản đang đăng nhập.", true);
      return;
    }

    try {
      showStatus(type === "voice" ? "Đang gọi thoại..." : "Đang gọi video...");
      const created = await apiRequest("/calls/create", {
        method: "POST",
        body: { type, invitees: [inviteeUid] }
      });
      await joinAndOpen(created.sessionId, true, null, created.type);
    } catch (error) {
      showStatus(error.message || "Không thể bắt đầu cuộc gọi.", true);
    }
  }

  async function loadJaasScript(appId) {
    if (window.JitsiMeetExternalAPI) return;
    if (jaasScriptPromises.has(appId)) return jaasScriptPromises.get(appId);

    const promise = new Promise((resolve, reject) => {
      const existing = [...document.scripts].find(script => script.dataset.jaasApp === appId);
      if (existing) {
        existing.addEventListener("load", resolve, { once: true });
        existing.addEventListener("error", () => reject(new Error("Không tải được thư viện JaaS.")), { once: true });
        if (window.JitsiMeetExternalAPI) resolve();
        return;
      }

      const script = document.createElement("script");
      script.src = `https://8x8.vc/${encodeURIComponent(appId)}/external_api.js`;
      script.async = true;
      script.dataset.jaasApp = appId;
      script.onload = resolve;
      script.onerror = () => reject(new Error("Không tải được thư viện JaaS. Kiểm tra kết nối mạng."));
      document.head.appendChild(script);
    });

    jaasScriptPromises.set(appId, promise);
    return promise;
  }

  async function joinAndOpen(sessionId, isHost, incoming = null, knownType = null) {
    let joined = null;
    try {
      showStatus("Đang xác thực và kết nối phòng họp...");
      joined = await apiRequest("/calls/join", {
        method: "POST",
        body: { sessionId }
      });
      await openMeeting(joined, isHost, incoming);
    } catch (error) {
      showStatus(error.message || "Không thể tham gia phòng họp.", true);
      const type = joined?.type || knownType || incoming?.type;
      const cleanupPath = type === "group"
        ? (isHost ? "/calls/close" : "/calls/leave")
        : "/calls/end";
      try {
        await apiRequest(cleanupPath, { method: "POST", body: { sessionId } });
      } catch (_) {}
    }
  }

  async function openMeeting(joined, isHost, incoming = null) {
    await loadJaasScript(joined.appId);
    if (!window.JitsiMeetExternalAPI) throw new Error("Thư viện JaaS chưa sẵn sàng.");

    closeDialog();
    const overlay = document.createElement("div");
    overlay.className = "chat-call-meeting-overlay";

    const panel = document.createElement("section");
    panel.className = "chat-call-meeting-panel";

    const header = document.createElement("header");
    header.className = "chat-call-meeting-header";

    const heading = document.createElement("div");
    heading.className = "chat-call-meeting-heading";
    const title = document.createElement("strong");
    title.textContent = joined.type === "group" ? "Phòng họp chung" : (joined.type === "voice" ? "Cuộc gọi thoại" : "Cuộc gọi video");
    const state = document.createElement("span");
    state.textContent = "Đang kết nối JaaS...";
    heading.append(title, state);

    const controls = document.createElement("div");
    controls.className = "chat-call-meeting-controls";
    if (joined.type === "group" && isHost) {
      controls.appendChild(makeButton("Mời thêm", "chat-call-button chat-call-button-muted", () => {
        openMemberPicker({
          title: "Mời thêm thành viên",
          description: "Chọn thành viên được mời vào phòng họp đang diễn ra.",
          onSubmit: async invitees => {
            await apiRequest("/calls/invite", {
              method: "POST",
              body: { sessionId: joined.sessionId, invitees }
            });
            showStatus("Đã gửi lời mời bổ sung.");
          }
        });
      }));
    }
    controls.appendChild(makeButton(isHost && joined.type === "group" ? "Đóng phòng" : "Rời phòng", "chat-call-button chat-call-button-danger", () => finishActiveSession()));
    header.append(heading, controls);

    const mount = document.createElement("div");
    mount.className = "chat-call-jaas-mount";
    panel.append(header, mount);
    overlay.appendChild(panel);
    document.body.appendChild(overlay);

    activeCall = {
      sessionId: joined.sessionId,
      type: joined.type,
      isHost: !!isHost,
      hostUid: incoming?.hostUid || null
    };
    activeMeeting = null;
    isFinishing = false;

    const toolbarButtons = joined.type === "voice"
      ? ["microphone", "chat", "participants-panel", "hangup"]
      : ["microphone", "camera", "chat", "participants-panel", "tileview", "fullscreen", "hangup"];

    try {
      activeMeeting = new window.JitsiMeetExternalAPI(JAAS_DOMAIN, {
        roomName: `${joined.appId}/${joined.roomName}`,
        jwt: joined.token,
        parentNode: mount,
        width: "100%",
        height: "100%",
        lang: "vi",
        userInfo: {
          displayName: joined.user?.name || getCurrentUser?.()?.displayName || "Smartbook User"
        },
        configOverwrite: {
          prejoinPageEnabled: false,
          disableDeepLinking: true,
          startWithAudioMuted: false,
          startWithVideoMuted: joined.type === "voice",
          disableInviteFunctions: true,
          toolbarButtons
        }
      });

      activeMeeting.addEventListener("videoConferenceJoined", () => {
        state.textContent = "Đã kết nối";
      });
      activeMeeting.addEventListener("participantJoined", () => {
        state.textContent = "Đang họp";
      });
      activeMeeting.addEventListener("videoConferenceLeft", () => {
        finishActiveSession();
      });
      activeMeeting.addEventListener("readyToClose", () => {
        finishActiveSession();
      });
    } catch (error) {
      overlay.remove();
      activeCall = null;
      activeMeeting = null;
      throw new Error(error?.message || "Không thể mở giao diện JaaS.");
    }

    sessionTimer = window.setInterval(checkActiveSession, SESSION_POLL_MS);
  }

  async function checkActiveSession() {
    if (!activeCall || isFinishing) return;
    try {
      const result = await apiRequest(`/calls/session?sessionId=${encodeURIComponent(activeCall.sessionId)}`);
      const status = result.session?.status;
      if (["closed", "ended"].includes(status)) {
        closeMeeting("Phiên gọi đã kết thúc.");
      }
    } catch (error) {
      console.warn("[Smartbook Call] Không kiểm tra được phiên:", error.message);
    }
  }

  async function finishActiveSession() {
    if (!activeCall || isFinishing) return;
    isFinishing = true;
    const call = activeCall;
    try {
      const path = call.type === "group"
        ? (call.isHost ? "/calls/close" : "/calls/leave")
        : "/calls/end";
      await apiRequest(path, {
        method: "POST",
        body: { sessionId: call.sessionId }
      });
    } catch (error) {
      console.warn("[Smartbook Call] Không cập nhật được trạng thái kết thúc:", error.message);
    }
    closeMeeting("Đã rời phòng gọi.");
  }

  function closeMeeting(message = "") {
    if (sessionTimer) {
      clearInterval(sessionTimer);
      sessionTimer = null;
    }

    // Gỡ trạng thái phiên trước khi dispose JaaS. dispose() có thể phát sinh
    // videoConferenceLeft/readyToClose; các callback này không được gọi API
    // kết thúc phiên lần thứ hai.
    isFinishing = true;
    const meeting = activeMeeting;
    activeMeeting = null;
    activeCall = null;
    try { meeting?.dispose(); } catch (_) {}

    document.querySelector(".chat-call-meeting-overlay")?.remove();
    isFinishing = false;
    if (message) showStatus(message);
    window.setTimeout(showNextIncoming, 250);
  }

  async function acceptIncoming(session) {
    closeDialog();
    try {
      showStatus("Đang chấp nhận lời mời...");
      await apiRequest("/calls/accept", {
        method: "POST",
        body: { sessionId: session.sessionId }
      });
      incomingQueue.delete(session.sessionId);
      await joinAndOpen(session.sessionId, false, session, session.type);
    } catch (error) {
      incomingQueue.delete(session.sessionId);
      showStatus(error.message || "Không thể chấp nhận lời mời.", true);
      showNextIncoming();
    }
  }

  async function rejectIncoming(session) {
    closeDialog();
    try {
      await apiRequest("/calls/reject", {
        method: "POST",
        body: { sessionId: session.sessionId }
      });
      incomingQueue.delete(session.sessionId);
      showStatus("Đã từ chối lời mời.");
    } catch (error) {
      showStatus(error.message || "Không thể từ chối lời mời.", true);
    }
    showNextIncoming();
  }

  function showNextIncoming() {
    if (activeCall || activeDialog || !incomingQueue.size) return;
    const session = incomingQueue.values().next().value;
    if (!session) return;

    const typeName = session.type === "group" ? "phòng họp chung" : session.type === "voice" ? "cuộc gọi thoại" : "cuộc gọi video";
    const { body, actions } = createDialog("Có lời mời tham gia", `${session.hostName || "Một thành viên"} mời anh/chị tham gia ${typeName}.`);
    const decline = makeButton("Từ chối", "chat-call-button chat-call-button-muted", () => rejectIncoming(session));
    const accept = makeButton("Chấp nhận", "chat-call-button chat-call-button-primary", () => acceptIncoming(session));
    actions.append(decline, accept);
    body.classList.add("chat-call-incoming-body");
  }

  async function pollIncoming() {
    if (!currentUid()) return;
    try {
      const result = await apiRequest("/calls/incoming");
      const sessions = Array.isArray(result.sessions) ? result.sessions : [];
      const liveIds = new Set(sessions.map(item => item.sessionId));
      for (const id of incomingQueue.keys()) {
        if (!liveIds.has(id)) incomingQueue.delete(id);
      }
      sessions.forEach(session => incomingQueue.set(session.sessionId, session));
      showNextIncoming();
    } catch (error) {
      console.warn("[Smartbook Call] Không tải được lời mời:", error.message);
    }
  }

  function setContext({ type, targetUid } = {}) {
    currentContext = { type: type || "general", targetUid: targetUid || null };
    const isPrivateTarget = currentContext.type === "private" && !!resolveTargetUid();
    const voice = $("chat-call-voice");
    const video = $("chat-call-video");
    if (voice) voice.hidden = !isPrivateTarget;
    if (video) video.hidden = !isPrivateTarget;
  }

  function init() {
    if (initialized) return;
    initialized = true;
    $("chat-call-group")?.addEventListener("click", () => {
      openMemberPicker({
        title: "Tạo phòng họp chung",
        description: "Chọn một hoặc nhiều thành viên muốn mời tham dự phòng họp.",
        submitLabel: "Tạo phòng và mời",
        onSubmit: createGroupCall
      });
    });
    $("chat-call-voice")?.addEventListener("click", () => startDirectCall("voice"));
    $("chat-call-video")?.addEventListener("click", () => startDirectCall("video"));
    setContext(currentContext);
  }

  function start() {
    if (!currentUid()) return;
    if (incomingTimer) clearInterval(incomingTimer);
    pollIncoming();
    incomingTimer = window.setInterval(pollIncoming, INCOMING_POLL_MS);
  }

  function stop() {
    if (incomingTimer) {
      clearInterval(incomingTimer);
      incomingTimer = null;
    }
    if (sessionTimer) {
      clearInterval(sessionTimer);
      sessionTimer = null;
    }
    incomingQueue.clear();
    closeDialog();
    if (activeCall) {
      finishActiveSession();
    }
  }

  function destroy() {
    stop();
    ["chat-call-group", "chat-call-voice", "chat-call-video"].forEach(id => {
      const button = $(id);
      if (button) button.replaceWith(button.cloneNode(true));
    });
    initialized = false;
  }

  return { init, start, stop, destroy, setContext };
}
