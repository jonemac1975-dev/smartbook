
/* =========================================================
   SMARTBOOK AI - GIAO DIỆN TRỢ LÝ DÙNG CHUNG
   Giai đoạn 1: hội thoại, phân loại ý định và điều hướng.
========================================================= */
// Ngữ cảnh công việc lớn đang được người dùng thao tác.
let smartbookAIActiveWorkContext = null;
let smartbookAIActiveNoteContext = null;
let smartbookAIPendingConfirmation = null;
export function initSmartbookAI({
  auth,
  navigateTo,
  showToast
}) {
  const toggle = document.getElementById("smartbook-ai-toggle");
  const panel = document.getElementById("smartbook-ai-panel");
  const close = document.getElementById("smartbook-ai-close");
  const form = document.getElementById("smartbook-ai-form");
  const input = document.getElementById("smartbook-ai-input");
  const messages = document.getElementById("smartbook-ai-messages");
  const modeButtons = [
    ...document.querySelectorAll("[data-ai-mode]")
  ];
  const micButton = document.getElementById("smartbook-ai-mic");
  const sendButton = document.getElementById("smartbook-ai-send");

  if (!toggle || !panel || !form || !input || !messages) {
    return;
  }

  let mode = "action";
  let busy = false;
  let recognition = null;
  let activeModule = "general";

  const pageLabels = {
    home: "Home",
    toc: "Index",
    chat: "Chat",
    calendar: "Calendar",
    note: "Note",
    work: "Work",
    person: "Person",
    health: "Health",
    map: "Map",
    infor: "Explore",
    admin: "Admin"
  };

// Nhận diện trực tiếp lệnh chuyển trang Note / Work.
function detectExplicitPageNavigation(text) {
  const normalized = String(text || "")
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .trim();

  const match = normalized.match(
    /^(?:mo|den|vao|chuyen sang|ve|quay lai)\s+(?:(?:muc|trang)\s+)?(note|work|explore|infor|kham pha)\b\s*(.*)$/
  );

  if (!match) return null;

  return {
    module: ["explore", "infor", "kham pha"].includes(match[1]) ? "infor" : match[1],
    remainder: String(match[2] || "").trim()
  };
}

function getCurrentSmartbookModule(fallback = "general") {
  // activeModule được cập nhật khi người dùng bấm menu hoặc AI điều hướng.
  // Ưu tiên giá trị này để tránh đọc nhầm class active cũ trên menu.
  if (fallback && fallback !== "general") return fallback;
  const activeNav = document.querySelector(".nav-item[data-page].active, [data-page].nav-item.active");
  return activeNav?.dataset?.page || "general";
}

// Đồng bộ ngữ cảnh khi người dùng tự chuyển trang bằng menu.
document.addEventListener("click", event => {
  const navItem = event.target?.closest?.(".nav-item[data-page], [data-page].nav-item");
  if (navItem?.dataset?.page) activeModule = navItem.dataset.page;
}, true);

  function setPanel(open) {
    panel.classList.toggle("is-hidden", !open);
    toggle.setAttribute("aria-expanded", String(open));

    if (open) input.focus();
  }

  function appendMessage(text, who = "ai", action = null) {
    const item = document.createElement("div");

    item.className = `smartbook-ai-message is-${who}`;

    const bubble = document.createElement("div");
    bubble.className = "smartbook-ai-bubble";
    bubble.textContent = text;

    item.append(bubble);

    if (action?.module && action?.label) {
      const openButton = document.createElement("button");

      openButton.type = "button";
      openButton.className = "smartbook-ai-open-page";
      openButton.textContent = `Mở mục ${action.label}`;

      openButton.addEventListener("click", async () => {
  const module = action.module;

  try {
    await Promise.resolve(navigateTo(module));

    if (module === "note") {
      const adapter = await waitForNoteAdapter();
      await adapter.ready;
    } else if (module === "work") {
      const adapter = await waitForWorkAdapter();
      await adapter.ready;
    }

    activeModule = module;
    setPanel(false);

  } catch (error) {
    appendMessage(
      error.message || "Không thể mở trang được yêu cầu.",
      "error"
    );
  }
});

      item.append(openButton);
    }

    messages.append(item);
    messages.scrollTop = messages.scrollHeight;
  }


function appendNoteChoices(choices, onChoose, buttonLabel = "Chọn ghi chú") {
  if (!Array.isArray(choices) || !choices.length) return;

  const item = document.createElement("div");
  item.className = "smartbook-ai-message is-system";

  choices.forEach(choice => {
    const button = document.createElement("button");

    button.type = "button";
    button.className = "smartbook-ai-open-page";
    button.style.display = "block";
    button.style.width = "100%";
    button.style.textAlign = "left";
    button.style.marginBottom = "7px";

    const title = choice.title || "Ghi chú chưa có tên";
    const date = choice.date ? ` · ${choice.date}` : "";
    const excerpt = choice.excerpt ? `\n${choice.excerpt}` : "";
    const kind = choice.kind === "item" ? "Đầu việc" : "Ghi chú";
    const itemNumber = choice.kind === "item" && Number.isInteger(choice.itemIndex)
      ? ` · mục ${choice.itemIndex + 1}`
      : "";

    button.textContent =
      `${buttonLabel}: ${kind} · ${title}${date}${itemNumber}${excerpt}`;

    button.addEventListener("click", async () => {
      button.disabled = true;

      try {
        await onChoose(choice);
      } catch (error) {
        appendMessage(
          error?.message || "Không thể thực hiện thao tác.",
          "error"
        );
      } finally {
        button.disabled = false;
      }
    });

    item.append(button);
  });

  messages.append(item);
  messages.scrollTop = messages.scrollHeight;
}

function appendWorkChoices(choices, onChoose, buttonLabel = "Chọn công việc") {
  if (!Array.isArray(choices) || !choices.length) return;

  const item = document.createElement("div");
  item.className = "smartbook-ai-message is-system";

  choices.forEach(choice => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "smartbook-ai-open-page";
    button.style.display = "block";
    button.style.width = "100%";
    button.style.textAlign = "left";
    button.style.marginBottom = "7px";

    const title = choice.title || "Công việc chưa có tên";
    const topic = choice.topic ? ` · ${choice.topic}` : "";
    const date = choice.date ? ` · ${choice.date}` : "";
    const status = choice.statusLabel ? ` · ${choice.statusLabel}` : "";
    const excerpt = choice.excerpt ? `\n${choice.excerpt}` : "";

    button.textContent =
      `${buttonLabel}: ${title}${topic}${date}${status}${excerpt}`;

    button.addEventListener("click", async () => {
      button.disabled = true;

      try {
        await onChoose(choice);
      } catch (error) {
        appendMessage(
          error?.message || "Không thể thực hiện thao tác Work.",
          "error"
        );
      } finally {
        button.disabled = false;
      }
    });

    item.append(button);
  });

  messages.append(item);
  messages.scrollTop = messages.scrollHeight;
}


async function waitForWorkAdapter(timeoutMs = 15000) {
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    const adapter = window.smartbookWorkAI;

    if (adapter && typeof adapter.execute === "function") {
      return adapter;
    }

    await new Promise(resolve => setTimeout(resolve, 60));
  }

  throw new Error(
    "Không khởi tạo được Work Adapter. Anh thử mở trang Work rồi gửi lại yêu cầu."
  );
}


async function getWorkAdapter() {
  let adapter = window.smartbookWorkAI;

  if (!adapter || typeof adapter.execute !== "function") {
    await navigateTo("work");
    adapter = await waitForWorkAdapter();
  }

  const ready = await adapter.ready;

  if (!ready) {
    throw new Error(
      "Work chưa sẵn sàng. Anh kiểm tra quyền truy cập và trạng thái mở khóa Vault."
    );
  }

  return adapter;
}



async function waitForHealthAdapter(timeoutMs = 12000) {
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    const adapter = window.smartbookHealthAI;

    if (adapter && typeof adapter.execute === "function") {
      return adapter;
    }

    await new Promise(resolve => setTimeout(resolve, 60));
  }

  throw new Error(
    "Không khởi tạo được Health Adapter. Anh thử mở trang Health rồi gửi lại yêu cầu."
  );
}

async function getHealthAdapter() {
  let adapter = window.smartbookHealthAI;

  if (!adapter || typeof adapter.execute !== "function") {
    await navigateTo("health");
    adapter = await waitForHealthAdapter();
  }

  await adapter.ready();

  return adapter;
}


async function waitForNoteAdapter(timeoutMs = 12000) {
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    const adapter = window.smartbookNoteAI;

    if (adapter && typeof adapter.execute === "function") {
      return adapter;
    }

    await new Promise(resolve => setTimeout(resolve, 60));
  }

  throw new Error(
    "Không khởi tạo được Note Adapter. Anh thử mở trang Note rồi gửi lại yêu cầu."
  );
}

async function getNoteAdapter() {
  let adapter = window.smartbookNoteAI;

  if (!adapter || typeof adapter.execute !== "function") {
    await navigateTo("note");
    adapter = await waitForNoteAdapter();
  }

  const ready = await adapter.ready;

  if (!ready) {
    throw new Error(
      "Note chưa sẵn sàng. Anh kiểm tra trạng thái đăng nhập và mở khóa Vault."
    );
  }

  return adapter;
}

async function showNoteActionResult(adapter, action, args, result) {
  if (result?.noteContext?.id) {
    smartbookAIActiveNoteContext = {
      uid: auth.currentUser?.uid || "",
      noteId: result.noteContext.id,
      title: result.noteContext.title || ""
    };
  }
  if (result?.note?.id) {
    smartbookAIActiveNoteContext = {
      uid: auth.currentUser?.uid || "",
      noteId: result.note.id,
      title: result.note.title || ""
    };
  }

  // Nhiều ghi chú phù hợp: yêu cầu người dùng chọn.
  if (result?.ambiguous) {
    appendMessage(
      result.message ||
      "Có nhiều ghi chú phù hợp. Anh chọn một ghi chú nhé.",
      "ai"
    );

    appendNoteChoices(
      result.choices,
      async choice => {
        const nextArgs = {
          ...args,
          noteId: choice.id
        };

        const nextResult = await adapter.execute(action, nextArgs);

        await showNoteActionResult(
          adapter,
          action,
          nextArgs,
          nextResult
        );
      }
    );

    return;
  }

  if (!result?.ok) {
    appendMessage(
      result?.message || "Thao tác Note chưa hoàn thành.",
      result?.cancelled ? "ai" : "error"
    );
    return;
  }

  // Đọc và tóm tắt ghi chú.
  if (result.note) {
    const note = result.note;

    const lines = [
      `📖 ${note.title || "Ghi chú chưa có tên"}`,
      `Ngày: ${note.date || "Chưa có"}`,
      note.reminderAt
        ? `Nhắc nhở: ${note.reminderAt}`
        : "Chưa đặt nhắc nhở",
      "",
      "Tóm tắt:",
      note.summary || "Chưa có nội dung để tóm tắt.",
      "",
      "Nội dung:",
      note.body || "Ghi chú chưa có nội dung."
    ];

    if (note.attachments?.length) {
      lines.push("", `Tệp đính kèm: ${note.attachments.length}`);
    }

    appendMessage(lines.join("\n"), "ai");
    return;
  }

  appendMessage(
    result.message || "Đã xử lý xong yêu cầu Note.",
    "ai"
  );

  // Tìm kiếm: hiển thị các kết quả để người dùng chọn đọc.
  if (Array.isArray(result.results) && result.results.length) {
    appendNoteChoices(
      result.results,
      async choice => {
        const nextArgs = { noteId: choice.id };

        const readResult = await adapter.execute(
          "note_read",
          nextArgs
        );

        await showNoteActionResult(
          adapter,
          "note_read",
          nextArgs,
          readResult
        );
      },
      "Đọc"
    );
  }
}



async function showWorkActionResult(adapter, action, args, result) {
  if (result?.ambiguous) {
    appendMessage(result.message || "Có nhiều mục phù hợp. Anh chọn đúng mục nhé.", "ai");
    appendWorkChoices(result.choices, async choice => {
      const nextArgs = { ...args, taskId: choice.taskId || choice.id };
      if (choice.subtaskId) { nextArgs.subtaskId = choice.subtaskId; nextArgs.subtaskTitle = choice.subtaskTitle || choice.title; }
      if (Number.isInteger(choice.dayIndex)) nextArgs.dayIndex = choice.dayIndex;
      if (choice.date) nextArgs.date = choice.date;
      const nextResult = await adapter.execute(action, nextArgs);
      await showWorkActionResult(adapter, action, nextArgs, nextResult);
    }, "Chọn");
    return;
  }
  if (!result?.ok) {
    appendMessage(result?.message || "Thao tác Work chưa hoàn thành.", result?.cancelled ? "ai" : "error");
    return;
  }
  if (result.task) {
    const task = result.task;
    const selectedSubtaskRef = result.subtask || (action !== "work_create_subtask" && args?.subtaskId
      ? { id: args.subtaskId, title: args.subtaskTitle || "" }
      : action !== "work_create_subtask" && args?.subtaskTitle ? { title: args.subtaskTitle } : null);
    const selectedSubtask = selectedSubtaskRef
      ? (task.subtasks || []).find(item => (selectedSubtaskRef.id && item.id === selectedSubtaskRef.id) || (selectedSubtaskRef.title && item.title === selectedSubtaskRef.title)) || null
      : null;
    // Không tự chọn ngày theo suy đoán. Ngày hiện hành chỉ đổi khi người dùng
    // click ngày trên giao diện hoặc chủ động yêu cầu AI mở/xem đúng ngày đó.
    const uiContext = window.smartbookWorkAI?.getContext?.() || null;
    const previous = uiContext?.taskId === task.id
      ? uiContext
      : (smartbookAIActiveWorkContext?.taskId === task.id ? smartbookAIActiveWorkContext : null);
    const keepPreviousSubtask = !!previous && action !== "work_read" && action !== "work_delete_subtask" && !args?.clearSubtask;
    const nextSubtaskId = selectedSubtask?.id || (keepPreviousSubtask ? previous.subtaskId : "");
    const sameSelectedSubtask = !!(previous && nextSubtaskId && previous.subtaskId === nextSubtaskId);
    const previousDate = sameSelectedSubtask ? String(previous.date || "") : "";
    // Nói rõ “mở/xem ngày …” cũng là hành động chọn ngày có chủ đích.
    // Chỉ work_read được phép cập nhật ngày hiện hành từ ngày trong câu lệnh;
    // các kết quả thêm/sửa khác không tự đổi lựa chọn của giao diện.
    const requestedReadDate = action === "work_read" ? String(result.date || args?.date || "") : "";
    const nextDate = requestedReadDate || previousDate;
    smartbookAIActiveWorkContext = {
      uid: auth.currentUser?.uid || "", taskId: task.id, title: task.title || "",
      subtaskId: nextSubtaskId,
      subtaskTitle: selectedSubtask?.title || (keepPreviousSubtask && nextSubtaskId ? previous.subtaskTitle : ""),
      date: nextDate
    };
    adapter.setContext?.(smartbookAIActiveWorkContext);
    const lines = [
      `📁 ${task.title || "Mục lớn chưa có tên"}`,
      `Trạng thái: ${task.statusLabel || task.status || "Chưa xác định"}`,
      `Tiến trình: ${Number(task.completedItems || 0)}/${Number(task.totalItems || 0)} đầu việc hoàn thành`
    ];
    if (Array.isArray(task.subtasks) && task.subtasks.length) {
      lines.push("", "Các mục nhỏ:");
      task.subtasks.forEach((subtask, index) => lines.push(`${index + 1}. ${subtask.title} · ${(subtask.days || []).length} ngày · ${subtask.completedItems || 0}/${subtask.totalItems || 0} đầu việc hoàn thành`));
    }
    if (selectedSubtask) {
      lines.push("", `📂 Mục nhỏ: ${selectedSubtask.title}`);
	      const subtaskPending = Math.max(
        0,
        Number(selectedSubtask.totalItems || 0) -
        Number(selectedSubtask.completedItems || 0)
      );

      lines.push(
        `Tổng kết: ${Number(selectedSubtask.completedItems || 0)}/${Number(selectedSubtask.totalItems || 0)} đầu việc hoàn thành · ${subtaskPending} chưa xong`
      );
      (selectedSubtask.days || []).forEach((day, index) => {
        lines.push(`${index + 1}. ${day.date || "Chưa có ngày"}${day.completed ? " ✓" : ""}`);
        (day.items || []).forEach(item => lines.push(`${item.completed ? "☑" : "☐"} ${item.text}`));
        if (!(day.items || []).length && day.content) lines.push(day.content);
      });
      if (result.date) lines.push(`Ngày đang chọn: ${result.date}`);
    } else if (task.days?.length) {
      lines.push("", "Tiến trình cũ chưa phân vào mục nhỏ:");
      task.days.forEach((day, index) => {
        lines.push(`${index + 1}. ${day.date || "Chưa có ngày"}${day.completed ? " ✓" : ""}`);
        (day.items || []).forEach(item => lines.push(`${item.completed ? "☑" : "☐"} ${item.text}`));
        if (!(day.items || []).length && day.content) lines.push(day.content);
      });
    }
    appendMessage(lines.join("\n"), "ai");
    if (!selectedSubtask && Array.isArray(task.subtasks) && task.subtasks.length) {
      appendWorkChoices(task.subtasks.map(subtask => ({ id: subtask.id, taskId: task.id, title: subtask.title, subtaskId: subtask.id, subtaskTitle: subtask.title, statusLabel: subtask.status || "" })), async choice => {
        const nextArgs = { taskId: task.id, subtaskId: choice.subtaskId, subtaskTitle: choice.subtaskTitle };
        const nextResult = await adapter.execute("work_read", nextArgs);
        await showWorkActionResult(adapter, "work_read", nextArgs, nextResult);
      }, "Mở mục nhỏ");
    }
    return;
  }
  appendMessage(result.message || "Đã xử lý xong yêu cầu Work.", "ai");
  if (Array.isArray(result.results) && result.results.length) {
    appendWorkChoices(result.results, async choice => {
      const nextArgs = { taskId: choice.taskId || choice.id };
      const readResult = await adapter.execute("work_read", nextArgs);
      await showWorkActionResult(adapter, "work_read", nextArgs, readResult);
    }, "Mở mục lớn");
  }
}

  function askNoteDeleteConfirmation(action, args, target) {
    const pendingAction = target?.action || action;
    const pendingArgs = target
      ? (target.kind === "item"
          ? { noteId: target.id, itemIndex: target.itemIndex, itemText: target.itemText }
          : { noteId: target.id })
      : args;

    smartbookAIPendingConfirmation = {
      uid: auth.currentUser?.uid || "",
      module: "note",
      action: pendingAction,
      args: pendingArgs,
      message: target?.kind === "item"
        ? `Em sẽ xóa đầu việc "${target.itemText}" trong ghi chú "${target.title}".`
        : `Em sẽ xóa ghi chú "${target?.title || args.query || "đã chọn"}" và các tệp đính kèm.`
    };

    appendMessage(
      `${smartbookAIPendingConfirmation.message}\n\nAnh trả lời “đúng” để xác nhận hoặc “không” để hủy.`,
      "ai"
    );
  }

  async function handleNoteDeletePreview(adapter, action, args, preview) {
    if (!preview?.ok) {
      appendMessage(
        preview?.message || "Không xác định được mục cần xóa. Chưa có dữ liệu nào bị thay đổi.",
        "ai"
      );
      return;
    }

    if (preview.ambiguous) {
      appendMessage(preview.message || "Có nhiều mục phù hợp. Anh chọn đúng mục cần xóa nhé.", "ai");
      appendNoteChoices(preview.choices, async choice => {
        // Nếu người dùng chọn được ghi chú trước, tìm tiếp đúng đầu việc bên trong ghi chú đó.
        if (action === "note_remove_item" && choice.kind === "note") {
          const nextPreview = await adapter.previewDeleteTargets({
            ...args,
            noteId: choice.id,
            noteQuery: "",
            action
          });
          await handleNoteDeletePreview(adapter, action, {
            ...args,
            noteId: choice.id
          }, nextPreview);
          return;
        }
        askNoteDeleteConfirmation(action, args, choice);
      }, "Chọn để xóa");
      return;
    }

    askNoteDeleteConfirmation(action, args, preview.target);
  }

  function getConfirmationReply(text) {
    const normalized = String(text || "")
      .toLocaleLowerCase("vi")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/đ/g, "d")
      .trim();

    if (/^(dung|dong y|xac nhan|ok|okay|duoc|tien hanh|thuc hien|co)(\b|[,.! ]|$)/.test(normalized)) return "yes";
    if (/^(khong|khong xoa|huy|bo qua|thoi|dung lai|cancel)(\b|[,.! ]|$)/.test(normalized)) return "no";
    return null;
  }

  async function executePendingConfirmation(pending) {
    if (!pending || pending.uid !== auth.currentUser?.uid) {
      throw new Error("Phiên xác nhận không còn hợp lệ. Anh vui lòng gửi lại yêu cầu.");
    }

    if (pending.module === "work") {
      const adapter = await getWorkAdapter();
      const actionResult = await adapter.execute(pending.action, pending.args || {});
      await showWorkActionResult(adapter, pending.action, pending.args || {}, actionResult);
      if ((pending.action === "work_delete" || pending.action === "work_delete_subtask") && actionResult?.ok) {
        smartbookAIActiveWorkContext = null;
      }
      return;
    }

    if (pending.module === "note") {
      const adapter = await getNoteAdapter();
      const actionResult = await adapter.execute(pending.action, pending.args || {});
      await showNoteActionResult(adapter, pending.action, pending.args || {}, actionResult);
      if (pending.action === "note_delete" && actionResult?.ok) {
        smartbookAIActiveNoteContext = null;
      }
      return;
    }

	if (pending.module === "health") {
  const adapter = await getHealthAdapter();

  const pendingArgs = { ...(pending.args || {}) };

if (
  pending.action === "health_disease_delete" ||
  pending.action === "health_visit_delete" ||
  pending.action === "health_bp_delete"
) {
  pendingArgs.confirmed = true;
}

const actionResult = await adapter.execute(
  pending.action,
  pendingArgs
);

  appendMessage(
    actionResult.message || "Đã xử lý xong yêu cầu Health.",
    actionResult.ok ? "ai" : "error"
  );

  return;
}

    throw new Error("Không xác định được chức năng cần xác nhận.");
  }

  function setBusy(value) {
    busy = value;
    sendButton.disabled = value;
    input.disabled = value;
    sendButton.textContent = value ? "Đang nghĩ…" : "Gửi";
  }

  // Chọn chế độ hoạt động.
  modeButtons.forEach(button => {
    button.addEventListener("click", () => {
      mode = button.dataset.aiMode === "assistant"
        ? "assistant"
        : "action";

      modeButtons.forEach(item => {
        const selected = item === button;

        item.classList.toggle("is-active", selected);
        item.setAttribute(
          "aria-pressed",
          String(selected)
        );
      });

      appendMessage(
        mode === "action"
          ? "Chế độ thực hiện: em sẽ xác định trang Smartbook phù hợp với yêu cầu."
          : "Chế độ trợ lý: em sẽ trả lời và giải thích, không điều hướng hay thay đổi dữ liệu.",
        "system"
      );
    });
  });

  toggle.addEventListener("click", () => {
    setPanel(panel.classList.contains("is-hidden"));
  });

  close.addEventListener("click", () => {
    setPanel(false);
  });

  // Gửi yêu cầu đến AI Engine.
  form.addEventListener("submit", async event => {
    event.preventDefault();

    if (busy) return;

    const prompt = input.value.trim();

    if (!prompt) return;

    const user = auth.currentUser;

    if (!user) {
      showToast(
        "Vui lòng đăng nhập để sử dụng Smartbook AI.",
        "warning"
      );
      return;
    }

    appendMessage(prompt, "user");

    input.value = "";
    setBusy(true);
    let requestPrompt = prompt;

    try {

  // Xử lý câu trả lời cho thao tác đang chờ xác nhận trước khi gọi AI Engine.
  if (smartbookAIPendingConfirmation) {
    const reply = getConfirmationReply(prompt);

    if (reply === "yes") {
      const pending = smartbookAIPendingConfirmation;
      smartbookAIPendingConfirmation = null;
      appendMessage("Đã xác nhận. Em đang thực hiện thao tác...", "system");
      await executePendingConfirmation(pending);
      return;
    }

    if (reply === "no") {
      smartbookAIPendingConfirmation = null;
      appendMessage("Đã hủy thao tác. Dữ liệu được giữ nguyên.", "ai");
      return;
    }

    appendMessage("Đang có một thao tác chờ xác nhận. Anh trả lời ‘đúng’ để thực hiện hoặc ‘không’ để hủy nhé.", "ai");
    return;
  }

  // Nếu câu lệnh vừa yêu cầu mở trang vừa có yêu cầu tiếp theo,
  // mở trang trước rồi tiếp tục gửi phần yêu cầu còn lại cho AI Engine.
  const directNavigation = detectExplicitPageNavigation(prompt);

  if (directNavigation) {
    await Promise.resolve(navigateTo(directNavigation.module));
    activeModule = directNavigation.module;

    if (!directNavigation.remainder) {
      setPanel(false);
      appendMessage(
        `Đã mở trang ${pageLabels[directNavigation.module]}.`,
        "ai"
      );
      return;
    }

    requestPrompt = directNavigation.remainder;
    appendMessage(
      `Đã mở trang ${pageLabels[directNavigation.module]}. Em tiếp tục xử lý yêu cầu phía sau.`,
      "system"
    );
  }

  const idToken = await user.getIdToken();

      const response = await fetch(
        "https://smartbook-api.truongthanh10101971.workers.dev/ai/command",
        {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${idToken}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
  prompt: requestPrompt,
  mode,

  currentModule: getCurrentSmartbookModule(activeModule),

  workContext: (() => {
    const uiContext = window.smartbookWorkAI?.getContext?.() || null;
    const savedContext = smartbookAIActiveWorkContext?.uid === user.uid ? smartbookAIActiveWorkContext : null;
    // Ưu tiên trạng thái giao diện; ngày chỉ có giá trị sau thao tác click
    // hoặc sau khi người dùng chủ động yêu cầu AI mở/xem một ngày cụ thể.
    const context = uiContext?.taskId ? uiContext : savedContext;
    return context?.taskId ? {
      taskId: context.taskId,
      title: context.title || "",
      subtaskId: context.subtaskId || "",
      subtaskTitle: context.subtaskTitle || "",
      date: context.subtaskId ? (context.date || "") : ""
    } : null;
  })(),
  noteContext: (() => {
    const hasUiContextProvider = typeof window.smartbookNoteAI?.getContext === "function";
    const uiContext = hasUiContextProvider ? window.smartbookNoteAI.getContext() : null;
    const savedContext = smartbookAIActiveNoteContext?.uid === user.uid
      ? smartbookAIActiveNoteContext
      : null;
    const context = hasUiContextProvider ? uiContext : savedContext;
    return context?.noteId
      ? { noteId: context.noteId, title: context.title || "" }
      : null;
  })()
})

        }
      );

      const result = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(
          result.message ||
          "Smartbook AI chưa xử lý được yêu cầu."
        );
      }

      

const action = typeof result.action === "string"
  ? result.action
  : "clarify";

const module = result.module || "general";

// Xóa Note: tìm và khóa chính xác đối tượng trước khi yêu cầu xác nhận.
if (result.requiresConfirmation === true && module === "note" &&
    (action === "note_delete" || action === "note_remove_item")) {
  const adapter = await getNoteAdapter();
  const deleteArgs = (result.args && typeof result.args === "object") ? result.args : {};
  const preview = await adapter.previewDeleteTargets({ ...deleteArgs, action });
  await handleNoteDeletePreview(adapter, action, deleteArgs, preview);
  return;
}


// Worker chỉ lập kế hoạch; thao tác thay đổi/xóa dữ liệu chỉ chạy sau xác nhận.
if (
  result.requiresConfirmation === true &&
  (
    action.startsWith("work_") ||
    action.startsWith("note_") ||
    action.startsWith("health_")
  )
) {
  let pendingArgs = result.args && typeof result.args === "object" ? result.args : {};

  if (["work_delete", "work_delete_subtask", "work_remove_progress_item", "work_delete_progress"].includes(action)) {
    const adapter = await getWorkAdapter();
    const preview = await adapter.preview?.(action, pendingArgs);
    if (preview && !preview.ok) {
      appendMessage(preview.message || "Không xác định được mục cần xóa. Chưa có dữ liệu nào bị thay đổi.", "ai");
      if (preview.choices?.length) appendWorkChoices(preview.choices, async choice => {
        const nextArgs = { ...pendingArgs, taskId: choice.taskId || choice.id };
        if (choice.subtaskId) {
          nextArgs.subtaskId = choice.subtaskId;
          nextArgs.subtaskTitle = choice.subtaskTitle || choice.title;
        }
        if (choice.date) nextArgs.date = choice.date;
        if (choice.itemId) nextArgs.itemId = choice.itemId;
        if (choice.itemText) nextArgs.itemText = choice.itemText;
        const nextPreview = await adapter.preview?.(action, nextArgs);
        if (!nextPreview?.ok) { appendMessage(nextPreview?.message || "Chưa xác định được mục cần xóa.", "ai"); return; }
        smartbookAIPendingConfirmation = { uid: user.uid, module, action, args: nextPreview.args || nextArgs, message: nextPreview.message || result.message || "Anh có xác nhận xóa mục đã chọn không?" };
        appendMessage(`${smartbookAIPendingConfirmation.message}\n\nAnh trả lời “đúng” để xác nhận hoặc “không” để hủy.`, "ai");
      }, "Chọn");
      return;
    }
    if (preview?.args) pendingArgs = preview.args;
    if (preview?.message) result.message = preview.message;
  }

  smartbookAIPendingConfirmation = {
    uid: user.uid,
    module,
    action,
    args: pendingArgs,
    message: result.message || "Anh có xác nhận thực hiện thao tác này không?"
  };
  const detailLines = [];
  const pendingTitle = pendingArgs.query || smartbookAIActiveWorkContext?.title;
  if (pendingTitle) detailLines.push(`Dự án: ${pendingTitle}`);
  if (pendingArgs.subtaskTitle) detailLines.push(`Mục nhỏ: ${pendingArgs.subtaskTitle}`);
  if (pendingArgs.date) detailLines.push(`Ngày: ${pendingArgs.date}`);
  if (pendingArgs.itemText) detailLines.push(`Đầu việc: ${pendingArgs.itemText}`);
  else if (pendingArgs.itemNumber) detailLines.push(`Đầu việc số: ${pendingArgs.itemNumber}`);
  appendMessage(
    `${smartbookAIPendingConfirmation.message}${detailLines.length ? `\n${detailLines.join("\n")}` : ""}\n\nAnh trả lời “đúng” để xác nhận hoặc “không” để hủy.`,
    "ai"
  );
  return;
}

// =====================================================
// 1. MỞ TRANG SMARTBOOK
// =====================================================
if (action === "open_page") {

  if (!pageLabels[module]) {
    appendMessage(
      "Em chưa xác định được trang cần mở.",
      "error"
    );

  } else {
    try {
      await Promise.resolve(navigateTo(module));

      // Chờ Adapter thực sự được khởi tạo.
      if (module === "note") {
        const adapter = await waitForNoteAdapter();
        await adapter.ready;
      }

      if (module === "work") {
        const adapter = await waitForWorkAdapter();
        await adapter.ready;
      }

      activeModule = module;

      appendMessage(
        `Đã mở mục ${pageLabels[module]} và trang đã sẵn sàng.`,
        "ai"
      );

    } catch (error) {
      appendMessage(
        error.message ||
        `Không thể mở mục ${pageLabels[module]}.`,
        "error"
      );
    }
  }

// =====================================================
// 2. THỰC THI WORK
// =====================================================
} else if (
  action.startsWith("work_") &&
  module === "work"
) {

// Tìm dự án mới hoặc xóa toàn bộ dự án thì bỏ ngữ cảnh cũ.
if (action === "work_search" || action === "work_delete") {
  smartbookAIActiveWorkContext = null;
}

  const adapter = await getWorkAdapter();

  const args =
    result.args && typeof result.args === "object"
      ? result.args
      : {};

  const actionResult = await adapter.execute(
    action,
    args
  );

  activeModule = "work";

  await showWorkActionResult(
    adapter,
    action,
    args,
    actionResult
  );

// =====================================================
// 3. THỰC THI NOTE
// =====================================================
} else if (
  action.startsWith("note_") &&
  module === "note"
) {

  if (action === "note_search" || action === "note_delete") {
    smartbookAIActiveNoteContext = null;
  }

  const adapter = await getNoteAdapter();

  const args =
    result.args && typeof result.args === "object"
      ? result.args
      : {};

  const actionResult = await adapter.execute(
    action,
    args
  );

  activeModule = "note";

  await showNoteActionResult(
    adapter,
    action,
    args,
    actionResult
  );

// =====================================================
// 4. THỰC THI HEALTH - HUYẾT ÁP
// =====================================================
} else if (
  action.startsWith("health_") &&
  module === "health"
) {
  const adapter = await getHealthAdapter();

  const args =
    result.args && typeof result.args === "object"
      ? result.args
      : {};

console.log("[HEALTH AI DEBUG]", {
  action,
  module,
  args,
  fullResult: result
});

  const actionResult = await adapter.execute(action, args);

  appendMessage(
    actionResult.message ||
    "Em chưa thể xử lý bản ghi huyết áp này.",
    actionResult.ok ? "ai" : "error"
  );

// =====================================================
// 4. CÁC KẾT QUẢ KHÁC
// =====================================================
} else {

  appendMessage(
    result.message ||
    "Em chưa có đủ thông tin để xử lý yêu cầu này.",
    "ai"
  );

}


    } catch (error) {
      console.error("Smartbook AI error:", error);

      appendMessage(
        error.message || "Không thể kết nối Smartbook AI.",
        "error"
      );

    } finally {
      setBusy(false);
      input.focus();
    }
  });

  // Nhập lệnh bằng giọng nói nếu trình duyệt hỗ trợ.
  const SpeechRecognition =
    window.SpeechRecognition ||
    window.webkitSpeechRecognition;

  if (SpeechRecognition && micButton) {
    recognition = new SpeechRecognition();

    recognition.lang = "vi-VN";
    recognition.interimResults = false;
    recognition.maxAlternatives = 1;

    recognition.onresult = event => {
      const spoken =
        event.results?.[0]?.[0]?.transcript || "";

      if (spoken) {
        input.value = `${input.value} ${spoken}`.trim();
      }

      input.focus();
    };

    recognition.onerror = () => {
      showToast(
        "Không nhận được giọng nói. Anh kiểm tra quyền Microphone của trình duyệt.",
        "warning"
      );
    };

    micButton.addEventListener("click", () => {
      try {
        recognition.start();
      } catch {
        showToast(
          "Microphone đang được sử dụng. Vui lòng thử lại.",
          "warning"
        );
      }
    });

  } else if (micButton) {
    micButton.disabled = true;
    micButton.title =
      "Trình duyệt chưa hỗ trợ nhập giọng nói";
  }

  appendMessage(
    "Xin chào! Em là Smartbook AI. Anh có thể yêu cầu em mở đúng mục chức năng hoặc đặt câu hỏi.",
    "ai"
  );
}
