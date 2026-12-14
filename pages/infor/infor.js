const EXPLORE_API = "https://smartbook-api.truongthanh10101971.workers.dev";
let exInitialized = false;
let exAbort = null;
let exEvents = [];
let exToastTimer = null;
let exLinkFolders = [];
let exLinks = [];
let exLinkFolderId = null;
let exLinkOpenFolderIds = [];
let exLinkView = "all";
let exLinkSearch = "";
let exLinkLoaded = false;
let exLinkSaving = false;
let exAiCategory = "discover";
let exAiRequestId = 0;

const $ = id => document.getElementById(id);
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function bind(el, event, fn) {
  if (!el) return;
  el.addEventListener(event, fn);
  exEvents.push({ el, event, fn });
}
function showToast(message, error = false) {
  const toast = $("ex-toast");
  if (!toast) return;
  toast.textContent = message;
  toast.classList.toggle("error", error);
  toast.classList.add("show");
  clearTimeout(exToastTimer);
  exToastTimer = setTimeout(() => toast.classList.remove("show"), 2800);
}
async function api(path, options = {}) {
  const user = window.smartbookAuth?.currentUser;
  if (!user) throw new Error("Vui lòng đăng nhập lại.");
  const token = await user.getIdToken(true);
  const response = await fetch(`${EXPLORE_API}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {})
    },
    signal: exAbort?.signal
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || data.success === false) throw new Error(data.message || data.error || `Lỗi máy chủ ${response.status}`);
  return data;
}

function setExploreSection(section) {
  const sections = {
    "ai-today": $("ex-ai-today-section"),
    "smart-tv": $("ex-smart-tv-section"),
    "smart-radio": $("ex-smart-radio-section"),
    "my-links": $("ex-my-links-section"),
    "external-links": $("ex-external-links-section")
  };
  Object.entries(sections).forEach(([key, element]) => {
    if (element) element.hidden = key !== section;
  });
  document.querySelectorAll("[data-ex-section]").forEach(button => {
    button.classList.toggle("active", button.dataset.exSection === section);
  });
  if (section === "my-links") loadLinkVault().catch(error => showToast(error.message, true));
}


const AI_CATEGORY_LABELS = {
  trending: "Tin nổi bật hôm nay",
  vietnam: "Việt Nam",
  latest: "Thế giới",
  discover: "Khoa học – Công nghệ",
  video: "Video đáng chú ý"
};

function safeHttpUrl(value) {
  try {
    const url = new URL(String(value || ""));
    return ["http:", "https:"].includes(url.protocol) ? url.href : "";
  } catch {
    return "";
  }
}

function formatAiDate(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleString("vi-VN", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}

function renderAiFeed(items, category) {
  const host = $("ex-ai-feed");
  if (!host) return;

  host.setAttribute("aria-busy", "false");

  if (!items.length) {
    host.innerHTML = `
      <div class="ex-news-empty">
        <div class="ex-news-empty-icon">▤</div>
        <span class="ex-news-overline">${esc(AI_CATEGORY_LABELS[category] || "AI TODAY")}</span>
        <h3>Chưa có bản tin trong chuyên mục này</h3>
        <p>Nội dung mới sẽ xuất hiện khi hệ thống cập nhật dữ liệu.</p>
        <button type="button" class="ex-news-retry" data-ex-ai-retry>↻ Tải lại</button>
      </div>
    `;
    return;
  }

  const validItems = items.filter(item =>
    item && String(item.title || "").trim()
  );

  if (!validItems.length) {
    renderAiFeed([], category);
    return;
  }

  const makeCard = (item, index, featured = false) => {
    const sourceUrl = safeHttpUrl(item.originalUrl);
    const imageUrl = safeHttpUrl(item.imageUrl);
    const date = formatAiDate(item.publishedAt || item.processedAt || item.collectedAt);
    const isVideo = item.contentType === "video" || category === "video";

    return `
      <article class="ex-news-card ${featured ? "ex-news-featured" : ""} ${isVideo ? "ex-news-video-card" : ""}">
        <a class="ex-news-image ${imageUrl ? "" : "no-image"}"
           ${sourceUrl ? `href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer"` : ""}
           aria-label="${esc(item.title)}">
          ${imageUrl
            ? `<img src="${esc(imageUrl)}" alt="${esc(item.title)}" loading="${index < 2 ? "eager" : "lazy"}" referrerpolicy="no-referrer">`
            : `<span class="ex-news-image-placeholder">${isVideo ? "▶" : "✦"}</span>`
          }
          ${isVideo ? `<span class="ex-news-play">▶</span>` : ""}
          ${featured ? `<span class="ex-news-featured-label">TIN NỔI BẬT</span>` : ""}
        </a>

        <div class="ex-news-card-content">
          <div class="ex-news-card-meta">
            <span class="ex-news-source">${esc(item.sourceName || "Smartbook AI Today")}</span>
            ${date ? `<time>${esc(date)}</time>` : ""}
          </div>

          <h3>
            ${sourceUrl
              ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">${esc(item.title)}</a>`
              : esc(item.title)
            }
          </h3>

          ${item.summary ? `<p class="ex-news-summary">${esc(item.summary)}</p>` : ""}

          <div class="ex-news-card-bottom">
            <span class="ex-news-type">${isVideo ? "▶ VIDEO" : "● TIN TỨC"}</span>
            ${sourceUrl
              ? `<a class="ex-news-read" href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer">Đọc bài gốc <span>↗</span></a>`
              : ""
            }
          </div>
        </div>
      </article>
    `;
  };

  const featured = validItems[0];
  const remaining = validItems.slice(1);

  host.innerHTML = `
    <div class="ex-news-feed-topline">
      <div>
        <span class="ex-news-overline">SMARTBOOK NEWSROOM</span>
        <h2>${esc(AI_CATEGORY_LABELS[category] || "AI Today")}</h2>
      </div>
      <span class="ex-news-result-count">${validItems.length} bản tin</span>
    </div>

    <div class="ex-news-featured-layout">
      ${makeCard(featured, 0, true)}
      <aside class="ex-news-side-stories">
        <div class="ex-news-side-heading">
          <span>ĐÁNG CHÚ Ý</span>
          <i></i>
        </div>
        ${remaining.slice(0, 3).map((item, index) => `
          <article class="ex-news-side-item">
            ${item.imageUrl && safeHttpUrl(item.imageUrl)
              ? `<a class="ex-news-side-thumb" href="${esc(safeHttpUrl(item.originalUrl) || safeHttpUrl(item.imageUrl))}" target="_blank" rel="noopener noreferrer"><img src="${esc(safeHttpUrl(item.imageUrl))}" alt="" loading="lazy"></a>`
              : `<span class="ex-news-side-thumb ex-news-side-placeholder">✦</span>`
            }
            <div>
              <span>${esc(item.sourceName || "Smartbook")}</span>
              <h3>
                ${safeHttpUrl(item.originalUrl)
                  ? `<a href="${esc(safeHttpUrl(item.originalUrl))}" target="_blank" rel="noopener noreferrer">${esc(item.title)}</a>`
                  : esc(item.title)
                }
              </h3>
              <time>${esc(formatAiDate(item.publishedAt || item.processedAt || item.collectedAt))}</time>
            </div>
          </article>
        `).join("")}
      </aside>
    </div>

    ${remaining.length > 3 ? `
      <div class="ex-news-latest-heading">
        <div><span class="ex-news-overline">MORE STORIES</span><h2>Các tin khác</h2></div>
        <span>${remaining.length - 3} bài viết</span>
      </div>
      <div class="ex-ai-card-grid">
        ${remaining.slice(3).map((item, index) => makeCard(item, index + 1, false)).join("")}
      </div>
    ` : ""}
  `;
}

async function selectAiCategory(category) {
  exAiCategory = category;
  const requestId = ++exAiRequestId;

  document.querySelectorAll("[data-ai-category]").forEach(button => {
    const active = button.dataset.aiCategory === category;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  });

  const host = $("ex-ai-feed");
  if (!host) return;

  host.setAttribute("aria-busy", "true");
  host.innerHTML = `
    <div class="ex-news-loading">
      <div class="ex-news-loader"></div>
      <strong>Đang cập nhật bản tin</strong>
      <span>${esc(AI_CATEGORY_LABELS[category] || "Smartbook AI Today")}</span>
    </div>
  `;

  try {
    const data = await api(
      `/ai-today/feed?category=${encodeURIComponent(category)}&limit=20`
    );

    if (requestId !== exAiRequestId || exAiCategory !== category) return;

    renderAiFeed(Array.isArray(data.items) ? data.items : [], category);

  } catch (error) {
    if (requestId !== exAiRequestId || exAiCategory !== category) return;

    host.setAttribute("aria-busy", "false");
    host.innerHTML = `
      <div class="ex-news-empty ex-news-error">
        <div class="ex-news-empty-icon">!</div>
        <h3>Chưa thể tải bản tin</h3>
        <p>${esc(error.message || "Vui lòng kiểm tra kết nối và thử lại.")}</p>
        <button type="button" class="ex-news-retry" data-ex-ai-retry>↻ Thử lại</button>
      </div>
    `;
  }
}



async function loadLinkVault(force = false) {
  if (exLinkLoaded && !force) { renderLinkVault(); return; }
  $("ex-link-list").innerHTML = `<div class="ex-feed-loading">Đang tải kho liên kết...</div>`;
  const data = await api("/explore/links");
  exLinkFolders = Array.isArray(data.folders) ? data.folders : [];
  exLinks = Array.isArray(data.links) ? data.links : [];
  exLinkLoaded = true;
  if (exLinkFolderId && !exLinkFolders.some(folder => folder.id === exLinkFolderId)) exLinkFolderId = null;
  renderLinkVault();
}
async function saveLinkVault() {
  if (exLinkSaving) return false;
  exLinkSaving = true;
  try {
    const data = await api("/explore/links", { method: "PUT", body: JSON.stringify({ folders: exLinkFolders, links: exLinks }) });
    exLinkFolders = Array.isArray(data.folders) ? data.folders : exLinkFolders;
    exLinks = Array.isArray(data.links) ? data.links : exLinks;
    exLinkLoaded = true;
    renderLinkVault();
    return true;
  } catch (error) { showToast(error.message || "Không thể lưu kho liên kết.", true); return false; }
  finally { exLinkSaving = false; }
}
function makeLinkId() { return crypto.randomUUID().replace(/-/g, ""); }
function renderLinkFolderSelect() {
  const select = $("ex-link-folder");
  if (!select) return;
  const renderOptions = (parentId, depth = 0) => exLinkFolders
    .filter(folder => (folder.parentId || null) === parentId)
    .map(folder => `<option value="${esc(folder.id)}">${"　".repeat(Math.min(depth, 8))}📁 ${esc(folder.name)}</option>${renderOptions(folder.id, depth + 1)}`).join("");
  const selected = exLinkFolderId || select.value;
  select.innerHTML = `<option value="">Kho liên kết gốc</option>${renderOptions(null)}`;
  if ([...select.options].some(option => option.value === selected)) {
    select.value = selected;
  }
}
function renderLinkCards(list) {
  if (!list.length) {
    return `<div class="ex-links-empty"><h3>Chưa có liên kết</h3><p>Thêm liên kết mới vào thư mục này.</p></div>`;
  }

  return `<div class="ex-inline-link-list">${list.map(link => `
    <article class="ex-inline-link-card">
      <div class="ex-inline-link-main">
        <span class="ex-inline-link-icon">↗</span>
        <div class="ex-inline-link-info">
          <strong>${esc(link.title)}</strong>
          <a href="${esc(link.url)}" target="_blank" rel="noopener noreferrer">${esc(link.url)}</a>
          ${link.description ? `<small>${esc(link.description)}</small>` : ""}
        </div>
      </div>
      <div class="ex-inline-link-actions">
        <button type="button" data-ex-link-open="${esc(link.id)}" title="Mở">↗</button>
        <button type="button" data-ex-link-favorite="${esc(link.id)}" class="${link.favorite ? "active" : ""}" title="Yêu thích">${link.favorite ? "♥" : "♡"}</button>
        <button type="button" data-ex-link-edit="${esc(link.id)}" title="Sửa">✎</button>
        <button type="button" data-ex-link-delete="${esc(link.id)}" title="Xóa">×</button>
      </div>
    </article>
  `).join("")}</div>`;
}

function renderLinkVault() {
  const folderHost = $("ex-link-folder-tree");
  const listHost = $("ex-link-list");
  if (!folderHost || !listHost) return;

  const sortLinks = list => [...list].sort((a, b) =>
    (Number(a.sortOrder) || 0) - (Number(b.sortOrder) || 0)
  );
  const isFilteredView = exLinkView !== "all" || Boolean(exLinkSearch);

  // Render đệ quy: thư mục con nằm BÊN TRONG phần nội dung của thư mục cha.
  // Mỗi cấp chỉ mở một thư mục; các cấp cha vẫn mở để người dùng nhìn thấy đường dẫn.
  const renderFolder = (folder, depth = 0) => {
    const opened = exLinkOpenFolderIds.includes(folder.id) && !isFilteredView;
    const children = exLinkFolders
      .filter(item => (item.parentId || null) === folder.id)
      .sort((a, b) => (Number(a.sortOrder) || 0) - (Number(b.sortOrder) || 0));
    const folderLinks = sortLinks(exLinks.filter(link => link.folderId === folder.id));
    const childMarkup = children.map(child => renderFolder(child, depth + 1)).join("");

    return `
      <div class="ex-link-folder-node" data-folder-depth="${depth}">
        <div class="ex-link-folder-row">
          <button type="button"
            class="ex-link-folder-btn ${opened ? "active" : ""}"
            data-ex-link-folder="${esc(folder.id)}"
            style="padding-left:${9 + Math.min(depth, 8) * 16}px">
            <span>${opened ? "📂" : "📁"}</span>
            <span>${esc(folder.name)}</span>
            <small>${folderLinks.length}</small>
            <span class="ex-folder-chevron">${opened ? "⌄" : "›"}</span>
          </button>
          <div class="ex-link-folder-tools">
            <button type="button" data-ex-folder-edit="${esc(folder.id)}" title="Đổi tên" aria-label="Đổi tên thư mục ${esc(folder.name)}">✎</button>
            <button type="button" data-ex-folder-delete="${esc(folder.id)}" title="Xóa" aria-label="Xóa thư mục ${esc(folder.name)}">×</button>
          </div>
        </div>
        ${opened ? `
          <div class="ex-folder-inline-content" style="margin-left:${Math.min(depth, 8) * 16 + 18}px">
            ${renderLinkCards(folderLinks)}
            ${children.length ? `<div class="ex-folder-children">${childMarkup}</div>` : ""}
            ${!folderLinks.length && !children.length ? `<div class="ex-links-empty"><h3>Thư mục đang trống</h3><p>Anh có thể thêm liên kết hoặc tạo thư mục con.</p></div>` : ""}
          </div>
        ` : ""}
      </div>
    `;
  };

  const filteredLinks = exLinks.filter(link => {
    if (exLinkView === "favorite" && link.favorite !== true) return false;
    if (exLinkView === "recent" && !(Number(link.lastOpenedAt) > 0)) return false;
    if (exLinkSearch) {
      const q = exLinkSearch.toLowerCase();
      if (![link.title, link.url, link.description].join(" ").toLowerCase().includes(q)) return false;
    }
    return true;
  }).sort((a, b) => exLinkView === "recent"
    ? Number(b.lastOpenedAt || 0) - Number(a.lastOpenedAt || 0)
    : (Number(a.sortOrder) || 0) - (Number(b.sortOrder) || 0)
  );

  const rootLinks = sortLinks(exLinks.filter(link => !link.folderId));
  const rootOpened = exLinkOpenFolderIds.includes("__root__") && !isFilteredView;

  folderHost.innerHTML = isFilteredView ? `
    <div class="ex-link-filter-results">
      <div class="ex-links-current">
        <h3>${exLinkSearch ? "Kết quả tìm kiếm" : exLinkView === "favorite" ? "Liên kết yêu thích" : "Mở gần đây"}</h3>
        <span>${filteredLinks.length} liên kết</span>
      </div>
      ${renderLinkCards(filteredLinks)}
    </div>
  ` : `
    <div class="ex-link-folder-node ex-link-root-node">
      <div class="ex-link-folder-row">
        <button type="button" class="ex-link-folder-btn ex-link-root-btn ${rootOpened ? "active" : ""}" data-ex-link-folder="">
          <span>${rootOpened ? "📂" : "📚"}</span><span>Liên kết chưa xếp thư mục</span><small>${rootLinks.length}</small>
          <span class="ex-folder-chevron">${rootOpened ? "⌄" : "›"}</span>
        </button>
      </div>
      ${rootOpened ? `<div class="ex-folder-inline-content">${renderLinkCards(rootLinks)}</div>` : ""}
    </div>
    ${exLinkFolders
      .filter(folder => !folder.parentId)
      .sort((a, b) => (Number(a.sortOrder) || 0) - (Number(b.sortOrder) || 0))
      .map(folder => renderFolder(folder)).join("")}
  `;

  listHost.innerHTML = "";
  listHost.hidden = true;

  renderLinkFolderSelect();
  const folder = exLinkFolders.find(item => item.id === exLinkFolderId);
  $("ex-link-current-title").textContent = exLinkView === "favorite"
    ? "Liên kết yêu thích"
    : exLinkView === "recent"
      ? "Mở gần đây"
      : exLinkSearch
        ? "Kết quả tìm kiếm"
        : folder ? folder.name : "Liên kết của tôi";
  $("ex-link-breadcrumb").textContent = folder ? `MY LINKS / ${folder.name}` : "MY LINKS";
  $("ex-link-count").textContent = `${(isFilteredView ? filteredLinks.length : exLinks.length).toLocaleString("vi-VN")} / ${exLinks.length.toLocaleString("vi-VN")} liên kết`;
  document.querySelectorAll("[data-ex-link-view]").forEach(button =>
    button.classList.toggle("active", button.dataset.exLinkView === exLinkView)
  );
}

async function createLinkFolder() {
  const name = prompt("Nhập tên thư mục mới:");
  if (!name?.trim()) return;
  const folder = { id: makeLinkId(), name: name.trim().slice(0,80), parentId: exLinkFolderId || null, icon: "📁", createdAt: Date.now(), updatedAt: Date.now(), sortOrder: exLinkFolders.length };
  exLinkFolders.push(folder);
  if (await saveLinkVault()) {
    const ancestors = [];
    let parent = folder.parentId;
    while (parent) {
      ancestors.unshift(parent);
      const parentFolder = exLinkFolders.find(item => item.id === parent);
      parent = parentFolder?.parentId || null;
    }
    exLinkOpenFolderIds = [...new Set([...ancestors, folder.id])];
    exLinkFolderId = folder.id;
    renderLinkVault();
    showToast("Đã tạo thư mục mới.");
  }
}
async function renameLinkFolder(id) {
  const folder = exLinkFolders.find(item => item.id === id); if (!folder) return;
  const name = prompt("Tên thư mục mới:", folder.name); if (name === null || !name.trim()) return;
  folder.name = name.trim().slice(0,80); folder.updatedAt = Date.now();
  if (await saveLinkVault()) showToast("Đã đổi tên thư mục.");
}
async function deleteLinkFolder(id) {
  const folder = exLinkFolders.find(item => item.id === id); if (!folder) return;
  if (exLinkFolders.some(item => item.parentId === id) || exLinks.some(item => item.folderId === id)) { showToast("Thư mục còn dữ liệu. Hãy chuyển liên kết và thư mục con trước khi xóa.", true); return; }
  if (!confirm(`Xóa thư mục "${folder.name}"?`)) return;
  exLinkFolders = exLinkFolders.filter(item => item.id !== id);
  if (exLinkFolderId === id) exLinkFolderId = folder.parentId || null;
  if (await saveLinkVault()) showToast("Đã xóa thư mục.");
}
async function addPersonalLink(event) {
  event.preventDefault();
  const title = $("ex-link-title").value.trim();
  const urlText = $("ex-link-url").value.trim();
  const description = $("ex-link-description").value.trim();
  const folderId = $("ex-link-folder").value || null;
  let parsed;
  try { parsed = new URL(urlText); } catch { showToast("Địa chỉ website không hợp lệ.", true); return; }
  if (!title || !["http:","https:"].includes(parsed.protocol)) { showToast("Vui lòng nhập tên và URL HTTP/HTTPS hợp lệ.", true); return; }
  const now = Date.now();
  exLinks.push({ id: makeLinkId(), title, url: parsed.href, description, folderId, favorite: false, lastOpenedAt: 0, createdAt: now, updatedAt: now, sortOrder: exLinks.length });
  if (await saveLinkVault()) { $("ex-link-form").reset(); showToast("Đã lưu liên kết."); }
}
async function editPersonalLink(id) {
  const link = exLinks.find(item => item.id === id); if (!link) return;
  const title = prompt("Tên liên kết:", link.title); if (title === null) return;
  const urlText = prompt("Địa chỉ website:", link.url); if (urlText === null) return;
  const description = prompt("Mô tả:", link.description || ""); if (description === null) return;
  let parsed;
  try { parsed = new URL(urlText.trim()); } catch { showToast("Địa chỉ website không hợp lệ.", true); return; }
  if (!["http:","https:"].includes(parsed.protocol)) { showToast("Chỉ chấp nhận liên kết HTTP hoặc HTTPS.", true); return; }
  link.title = title.trim().slice(0,120); link.url = parsed.href; link.description = description.trim().slice(0,500); link.updatedAt = Date.now();
  if (await saveLinkVault()) showToast("Đã cập nhật liên kết.");
}
async function openPersonalLink(id) {
  const link = exLinks.find(item => item.id === id); if (!link) return;
  const newWindow = window.open(link.url, "_blank");
  if (newWindow) newWindow.opener = null;
  if (!newWindow) { showToast("Trình duyệt đã chặn cửa sổ mới. Hãy cho phép popup.", true); return; }
  link.lastOpenedAt = Date.now(); link.updatedAt = Date.now(); await saveLinkVault();
}
async function handleLinkAction(event) {
  const button = event.target.closest("button"); if (!button) return;
  if (button.dataset.exLinkOpen) return openPersonalLink(button.dataset.exLinkOpen);
  if (button.dataset.exLinkFavorite) {
    const link = exLinks.find(item => item.id === button.dataset.exLinkFavorite); if (!link) return;
    link.favorite = !link.favorite; link.updatedAt = Date.now();
    if (await saveLinkVault()) showToast(link.favorite ? "Đã thêm vào yêu thích." : "Đã bỏ yêu thích.");
    return;
  }
  if (button.dataset.exLinkEdit) return editPersonalLink(button.dataset.exLinkEdit);
  if (button.dataset.exLinkDelete) {
    const link = exLinks.find(item => item.id === button.dataset.exLinkDelete); if (!link) return;
    if (!confirm(`Xóa liên kết "${link.title}"?`)) return;
    exLinks = exLinks.filter(item => item.id !== button.dataset.exLinkDelete);
    if (await saveLinkVault()) showToast("Đã xóa liên kết.");
  }
}


// =========================================================
// SMARTBOOK TV — DANH MỤC NGUỒN PHÁT CHÍNH THỨC
// =========================================================


// =========================================================
// SMARTBOOK TV — FULL CHANNEL MODULE
// =========================================================

const EX_TV_CHANNELS = [
  // ---------------- VIỆT NAM ----------------
  {
    id: "vtv1",
    name: "VTV1",
    group: "vietnam",
    country: "Việt Nam",
    description: "Truyền hình thời sự và tổng hợp Việt Nam.",
    live: "https://www.vtvgo.vn/channel/vtv1",
    replay: "https://vtv.vn/truyen-hinh.htm",
    schedule: "https://www.vtvgo.vn/channel/vtv1",
    embedUrl: "",
    features: ["Trực tiếp", "Lịch phát sóng"],
    note: "Nguồn phát chính thức VTVgo. Mở trang nhà đài để xem."
  },
  {
    id: "vtv24",
    name: "VTV24",
    group: "vietnam",
    country: "Việt Nam",
    description: "Tin tức, thời sự, kinh tế và đời sống.",
    live: "https://www.youtube.com/@vtv24",
    replay: "https://www.youtube.com/@vtv24/videos",
    schedule: "",
    embedUrl: "",
    features: ["Video đã phát"],
    note: "Mở kênh YouTube chính thức. Chưa cấu hình player nhúng."
  },

  // ---------------- QUỐC TẾ ----------------
  {
    id: "bbc",
    name: "BBC News",
    group: "world",
    country: "Vương quốc Anh",
    description: "Tin tức và phân tích quốc tế.",
    live: "https://www.bbc.com/news",
    replay: "https://www.bbc.com/news",
    schedule: "https://www.bbc.com/news",
    embedUrl: "",
    features: ["Tin tức", "Video"],
    note: "Luồng trực tiếp có giới hạn khu vực. Mở trang BBC chính thức."
  },
  {
    id: "aljazeera",
    name: "Al Jazeera English",
    group: "world",
    country: "Qatar",
    description: "Tin tức quốc tế, phân tích và phóng sự.",
    live: "https://www.aljazeera.com/video/live/",
    replay: "https://www.aljazeera.com/videos/",
    schedule: "https://www.aljazeera.com/schedule/",
    embedUrl: "https://www.youtube-nocookie.com/embed/live_stream?channel=UCNye-wNBqNL5ZzHSJj3l8Bg",
    features: ["Trực tiếp", "Xem lại", "Lịch phát sóng"],
    note: "Player YouTube chính thức nếu kênh đang phát Live và cho phép nhúng."
  },
  {
    id: "france24",
    name: "France 24",
    group: "world",
    country: "Pháp",
    description: "Tin tức quốc tế bằng tiếng Anh.",
    live: "https://www.france24.com/en/live",
    replay: "https://www.france24.com/en/videos/",
    schedule: "",
    embedUrl: "https://www.youtube-nocookie.com/embed/live_stream?channel=UCQfwfsi5VrQ8yKZ-UWmAEFg",
    features: ["Trực tiếp", "Video"],
    note: "Player YouTube chính thức nếu có luồng trực tiếp công khai."
  },

  // ---------------- KINH TẾ - TÀI CHÍNH ----------------
  {
    id: "bloomberg",
    name: "Bloomberg Television",
    group: "business",
    country: "Quốc tế",
    description: "Thị trường tài chính, doanh nghiệp và kinh tế toàn cầu.",
    live: "https://www.bloomberg.com/tv/",
    replay: "https://www.bloomberg.com/originals/",
    schedule: "https://www.bloomberg.com/tv/",
    embedUrl: "",
    features: ["Live có điều kiện", "Lịch chương trình"],
    note: "Một số nội dung phụ thuộc khu vực và gói dịch vụ."
  },
  {
    id: "cnbc",
    name: "CNBC",
    group: "business",
    country: "Hoa Kỳ",
    description: "Thị trường chứng khoán, đầu tư và kinh doanh.",
    live: "https://www.cnbc.com/live-tv/",
    replay: "https://www.cnbc.com/live-tv/full-episodes/",
    schedule: "https://www.cnbc.com/live-tv/schedule",
    embedUrl: "",
    features: ["Live có điều kiện", "Xem lại", "Lịch phát sóng"],
    note: "Live và một số tập đầy đủ yêu cầu thuê bao hoặc nhà cung cấp truyền hình."
  },

  // ---------------- KHOA HỌC - CÔNG NGHỆ ----------------
  {
    id: "nasa",
    name: "NASA+",
    group: "science",
    country: "Hoa Kỳ",
    description: "Khám phá vũ trụ, khoa học và các nhiệm vụ không gian.",
    live: "https://plus.nasa.gov/",
    replay: "https://plus.nasa.gov/",
    schedule: "https://www.nasa.gov/live/",
    embedUrl: "https://www.youtube-nocookie.com/embed/live_stream?channel=UCLA_DiR1FfKNvjuUpBHmylQ",
    features: ["Sự kiện trực tiếp", "Xem theo yêu cầu", "Lịch sự kiện"],
    note: "Player YouTube dùng cho luồng trực tiếp công khai; NASA+ có thêm kho nội dung riêng."
  }
];

const EX_TV_GROUPS = {
  vietnam: "Việt Nam",
  world: "Quốc tế",
  business: "Kinh tế – Tài chính",
  science: "Khoa học – Công nghệ"
};

let exTvCategory = "vietnam";
let exTvChannelId = "vtv1";

function renderTvChannelList() {
  const host = $("ex-tv-channel-list");
  if (!host) return;

  const channels = EX_TV_CHANNELS.filter(
    channel => channel.group === exTvCategory
  );

  const count = $("ex-tv-channel-count");
  if (count) count.textContent = `${channels.length} kênh`;

  host.innerHTML = channels.map(channel => `
    <button type="button"
      class="ex-tv-channel-item ${channel.id === exTvChannelId ? "active" : ""}"
      data-tv-channel="${esc(channel.id)}">

      <span class="ex-tv-channel-logo">
        ${esc(channel.name.slice(0, 2).toUpperCase())}
      </span>

      <span class="ex-tv-channel-info">
        <strong>${esc(channel.name)}</strong>
        <small>${esc(channel.country)}</small>
      </span>

      <span class="ex-tv-channel-arrow">›</span>
    </button>
  `).join("");

  renderTvDetail();
}

function renderTvDetail() {
  const host = $("ex-tv-detail");
  if (!host) return;

  const channel = EX_TV_CHANNELS.find(
    item => item.id === exTvChannelId
  );

  if (!channel) {
    host.innerHTML = `<p>Chưa có kênh trong danh mục này.</p>`;
    return;
  }

  const liveUrl = safeHttpUrl(channel.live);
  const replayUrl = safeHttpUrl(channel.replay);
  const scheduleUrl = safeHttpUrl(channel.schedule);
  const embedUrl = safeHttpUrl(channel.embedUrl);

  const actionLink = (url, label, icon, primary = false) => {
    if (!url) {
      return `
        <span class="ex-tv-action-disabled">
          ${icon} ${label} · Chưa có nguồn
        </span>
      `;
    }

    return `
      <a class="ex-tv-action ${primary ? "primary" : ""}"
         href="${esc(url)}"
         target="_blank"
         rel="noopener noreferrer">
        <span>${icon}</span>
        ${label}
        <b>↗</b>
      </a>
    `;
  };

  // Có URL nhúng: phát ngay trong Smartbook.
  // Không có URL nhúng: hiển thị nút mở nguồn chính thức.
  const playerHTML = embedUrl
    ? `
      <div class="ex-tv-player-wrap">
        <iframe
          class="ex-tv-player"
          src="${esc(embedUrl)}"
          title="${esc(channel.name)} - Live"
          loading="lazy"
          allow="autoplay; encrypted-media; picture-in-picture; fullscreen"
          referrerpolicy="strict-origin-when-cross-origin"
          allowfullscreen>
        </iframe>
      </div>

      <div class="ex-tv-player-fallback">
        <span>
          Nếu luồng không phát, có thể kênh chưa Live hoặc không cho phép nhúng.
        </span>
        ${liveUrl ? `
          <a href="${esc(liveUrl)}"
             target="_blank"
             rel="noopener noreferrer">
            Mở kênh chính thức ↗
          </a>
        ` : ""}
      </div>
    `
    : `
      <div class="ex-tv-screen-content">
        <span class="ex-tv-screen-icon">▶</span>
        <strong>${esc(channel.name)}</strong>
        <span>Kênh này xem tại trang phát chính thức.</span>

        ${liveUrl ? `
          <a href="${esc(liveUrl)}"
             target="_blank"
             rel="noopener noreferrer">
            MỞ KÊNH CHÍNH THỨC ↗
          </a>
        ` : ""}
      </div>
    `;

  host.innerHTML = `
    <div class="ex-tv-selected-header">
      <div>
        <span class="ex-news-overline">
          ${esc(EX_TV_GROUPS[channel.group])}
        </span>
        <h2>${esc(channel.name)}</h2>
        <span class="ex-tv-country">${esc(channel.country)}</span>
      </div>

      <span class="ex-tv-official">OFFICIAL SOURCE</span>
    </div>

    <div class="ex-tv-screen ${embedUrl ? "has-player" : ""}">
      ${playerHTML}
    </div>

    <p class="ex-tv-description">
      ${esc(channel.description)}
    </p>

    <div class="ex-tv-feature-list">
      ${channel.features.map(feature => `
        <span>✓ ${esc(feature)}</span>
      `).join("")}
    </div>

    <div class="ex-tv-actions">
      ${actionLink(liveUrl, "Mở kênh gốc", "▶", true)}
      ${actionLink(replayUrl, "Xem lại", "◷")}
      ${actionLink(scheduleUrl, "Lịch phát sóng", "▦")}
    </div>

    <div class="ex-tv-source-note">
      <strong>Thông tin nguồn:</strong>
      <p>${esc(channel.note)}</p>
    </div>
  `;
}

function selectTvCategory(category) {
  if (!EX_TV_GROUPS[category]) return;

  exTvCategory = category;

  const firstChannel = EX_TV_CHANNELS.find(
    channel => channel.group === category
  );

  exTvChannelId = firstChannel?.id || null;

  document.querySelectorAll("[data-tv-category]").forEach(button => {
    const active = button.dataset.tvCategory === category;

    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  });

  renderTvChannelList();
}

function selectTvChannel(channelId) {
  const channel = EX_TV_CHANNELS.find(
    item => item.id === channelId
  );

  if (!channel) return;

  exTvChannelId = channelId;
  renderTvChannelList();
}

// =========================================================
// SMARTBOOK RADIO — OFFICIAL STATION DIRECTORY
// =========================================================

const EX_RADIO_STATIONS = [
  // VIỆT NAM
  {
    id: "vov1",
    name: "VOV1",
    stream: "https://str.vov.gov.vn/vovlive/vov1vov5Vietnamese.sdp_aac/playlist.m3u8",
    group: "vietnam",
    country: "Việt Nam",
    frequency: "100 MHz FM · 675 kHz AM",
    description: "Thời sự, chính trị và thông tin tổng hợp.",
    url: "https://vovmedia.vn/radio/vov1",
    icon: "V1"
  },
  {
    id: "vov2",
    name: "VOV2",
    stream: "https://str.vov.gov.vn/vovlive/vov2.sdp_aac/playlist.m3u8",
    group: "vietnam",
    country: "Việt Nam",
    frequency: "96.5 MHz FM",
    description: "Văn hóa, đời sống, xã hội và giáo dục.",
    url: "https://vovmedia.vn/radio/",
    icon: "V2"
  },
  {
    id: "vov3",
    name: "VOV3",
     stream: "https://audio-lss.vov.vn/live/vov3.m3u8",
    group: "vietnam",
    country: "Việt Nam",
    frequency: "102.7 MHz FM",
    description: "Âm nhạc, văn học, nghệ thuật và giải trí.",
    url: "https://vovmedia.vn/radio/",
    icon: "V3"
  },
  {
  id: "vov5",
  name: "VOV5 – Đối ngoại",
  group: "vietnam",
  country: "Việt Nam",
  frequency: "105.5 MHz FM Hà Nội",
  description: "Phát thanh đối ngoại bằng nhiều ngôn ngữ.",
  url: "https://vovmedia.vn/radio/",
  icon: "V5"
},
  {
  id: "vov-traffic-hanoi",
  name: "VOV Giao thông Hà Nội",
  group: "vietnam",
  country: "Việt Nam",
  frequency: "FM 91 MHz · Hà Nội",
  description: "Thông tin giao thông, tình hình đường sá và cảnh báo ùn tắc tại Hà Nội.",
  url: "https://www.vovmedia.vn/radio/vov-giao-thong-ha-noi",
  icon: "HN",
  stream: "https://str.vov.gov.vn/vovlive/vovGTHN.sdp_aac/chunklist_w1736114884.m3u8"
},
{
  id: "vov-traffic-hcm",
  name: "VOV Giao thông TP.HCM",
  group: "vietnam",
  country: "Việt Nam",
  frequency: "FM 91 MHz · TP.HCM",
  description: "Thông tin giao thông, tình hình đường sá và cảnh báo ùn tắc tại TP.HCM.",
  url: "https://www.vovmedia.vn/radio/vov-giao-thong-tp-hcm",
  icon: "HCM",
  stream: "https://str.vov.gov.vn/vovlive/vovGTHCM.sdp_aac/chunklist_w1213978008.m3u8"
},
  {
  id: "vov-sonata",
  name: "VOV Sonata FM89",
  group: "vietnam",
  country: "Việt Nam",
  frequency: "89 MHz FM",
  description: "Âm nhạc giao hưởng, thính phòng và Jazz.",
  url: "https://sonata.vov.vn/",
  icon: "89"
},
  // QUỐC TẾ
  {
    id: "bbc-world",
    name: "BBC World Service",
    group: "international",
    country: "Vương quốc Anh",
    frequency: "Phát thanh quốc tế",
    description: "Tin tức, thời sự và phân tích quốc tế bằng tiếng Anh.",
    url: "https://www.bbc.com/audio",
    stream: "https://stream.live.vc.bbcmedia.co.uk/bbc_world_service",
    icon: "BBC"
  },
  {
    id: "rfa-vietnamese",
    name: "RFA Tiếng Việt",
    group: "international",
    country: "Hoa Kỳ",
    frequency: "Chương trình âm thanh trực tuyến",
    description: "Các chương trình phát thanh, tin tức và phóng sự của Ban Việt ngữ Đài Á Châu Tự Do. RFA hiện cung cấp chương trình âm thanh theo yêu cầu, không có luồng radio trực tiếp tiếng Việt được xác nhận.",
    url: "https://www.rfa.org/vietnamese/audio/",
    icon: "RFA"
  },
  {
    id: "voa-vietnamese",
    name: "VOA Tiếng Việt",
    group: "international",
    country: "Hoa Kỳ",
    frequency: "Chương trình âm thanh trực tuyến",
    description: "Tin tức, thời sự quốc tế và các chương trình của Đài Tiếng nói Hoa Kỳ. Trang phát thanh chính thức hiện chưa cung cấp live stream khả dụng.",
    url: "https://www.voatiengviet.com/live/audio/59",
    icon: "VOA"
  },
  {
    id: "bbc-radio4",
    name: "BBC Radio 4",
    group: "international",
    country: "Vương quốc Anh",
    frequency: "Phát thanh trực tuyến",
    description: "Tin tức, văn hóa, phim tài liệu và chương trình chuyên đề.",
    url: "https://www.bbc.com/audio",
    icon: "R4"
  }
];

const EX_RADIO_GROUPS = {
  vietnam: "Việt Nam",
  international: "Quốc tế"
};

let exRadioCategory = "vietnam";
let exRadioStationId = "vov1";

function renderRadioStationList() {
  const host = $("ex-radio-station-list");
  if (!host) return;

  const stations = EX_RADIO_STATIONS.filter(
    station => station.group === exRadioCategory
  );

  const count = $("ex-radio-count");
  if (count) count.textContent = `${stations.length} đài`;

  host.innerHTML = stations.map(station => `
    <button type="button"
      class="ex-radio-station-item ${
        station.id === exRadioStationId ? "active" : ""
      }"
      data-radio-station="${esc(station.id)}">

      <span class="ex-radio-station-logo">
        ${esc(station.icon)}
      </span>

      <span class="ex-radio-station-info">
        <strong>${esc(station.name)}</strong>
        <small>${esc(station.country)}</small>
      </span>

      <span class="ex-radio-station-arrow">›</span>
    </button>
  `).join("");

  renderRadioDetail();
}

// =========================================================
// SMARTBOOK RADIO PLAYER — HLS
// =========================================================

let exRadioHlsInstance = null;
let exRadioHlsLoader = null;

function stopRadioPlayer() {
  if (exRadioHlsInstance) {
    exRadioHlsInstance.destroy();
    exRadioHlsInstance = null;
  }

  const audio = $("ex-radio-audio");

  if (audio) {
    audio.pause();
    audio.removeAttribute("src");
    audio.load();
  }
}

function loadRadioHlsLibrary() {
  if (window.Hls) return Promise.resolve(true);
  if (exRadioHlsLoader) return exRadioHlsLoader;

  exRadioHlsLoader = new Promise(resolve => {
    const script = document.createElement("script");

    script.src =
      "https://cdn.jsdelivr.net/npm/hls.js@1.6.15/dist/hls.min.js";

    script.onload = () => resolve(!!window.Hls);
    script.onerror = () => resolve(false);

    document.head.appendChild(script);
  });

  return exRadioHlsLoader;
}

async function initRadioPlayer(station) {
  const audio = $("ex-radio-audio");
  const status = $("ex-radio-player-status");

  if (!audio || !station?.stream) return;

  const streamUrl = safeHttpUrl(station.stream);

  if (!streamUrl) return;

  if (status) status.textContent = "ĐANG KẾT NỐI...";

  // Trình duyệt hỗ trợ HLS tự nhiên (Safari).
  if (audio.canPlayType("application/vnd.apple.mpegurl")) {
    audio.src = streamUrl;
    audio.load();

    if (status) status.textContent = "SẴN SÀNG PHÁT";
    return;
  }

  // Chrome, Edge và các trình duyệt cần HLS.js.
  const loaded = await loadRadioHlsLibrary();

  // Người dùng có thể đã chuyển đài trong lúc tải thư viện.
  if ($("ex-radio-audio") !== audio) return;

  if (!loaded || !window.Hls || !window.Hls.isSupported()) {
    if (status) status.textContent = "KHÔNG HỖ TRỢ HLS";
    return;
  }

  exRadioHlsInstance = new window.Hls({
    enableWorker: true,
    lowLatencyMode: true,
    backBufferLength: 30
  });

  exRadioHlsInstance.attachMedia(audio);

  exRadioHlsInstance.on(window.Hls.Events.MEDIA_ATTACHED, () => {
    if ($("ex-radio-audio") !== audio) return;

    exRadioHlsInstance.loadSource(streamUrl);
  });

  exRadioHlsInstance.on(window.Hls.Events.MANIFEST_PARSED, () => {
    if (status) status.textContent = "SẴN SÀNG PHÁT";
  });

  exRadioHlsInstance.on(window.Hls.Events.ERROR, (event, data) => {
    if (!data.fatal) return;

    if (status) status.textContent = "LỖI LUỒNG PHÁT";

    if (data.type === window.Hls.ErrorTypes.NETWORK_ERROR) {
      exRadioHlsInstance.startLoad();
    } else if (data.type === window.Hls.ErrorTypes.MEDIA_ERROR) {
      exRadioHlsInstance.recoverMediaError();
    } else {
      exRadioHlsInstance.destroy();
      exRadioHlsInstance = null;
    }
  });

  audio.addEventListener("playing", () => {
    if (status) status.textContent = "ĐANG PHÁT";
  });

  audio.addEventListener("pause", () => {
    if (status && !audio.ended) {
      status.textContent = "ĐÃ TẠM DỪNG";
    }
  });

  audio.addEventListener("waiting", () => {
    if (status) status.textContent = "ĐANG TẢI ÂM THANH...";
  });

  audio.addEventListener("error", () => {
    if (status) status.textContent = "KHÔNG THỂ PHÁT";
  });
}

function renderRadioDetail() {
  stopRadioPlayer();

  const host = $("ex-radio-detail");
  if (!host) return;

  const station = EX_RADIO_STATIONS.find(
    item => item.id === exRadioStationId
  );

  if (!station) {
    host.innerHTML = `
      <div class="ex-radio-empty">
        <span>♫</span>
        <h3>Chưa có đài trong danh mục</h3>
      </div>
    `;
    return;
  }

  const officialUrl = safeHttpUrl(station.url);
  const hasStream = !!safeHttpUrl(station.stream);

  host.innerHTML = `
    <div class="ex-radio-selected-header">
      <div>
        <span class="ex-news-overline">
          ${esc(EX_RADIO_GROUPS[station.group])}
        </span>
        <h2>${esc(station.name)}</h2>
        <span class="ex-radio-country">
          ${esc(station.country)}
        </span>
      </div>

      <span class="ex-radio-official">OFFICIAL SOURCE</span>
    </div>

    <div class="ex-radio-player">
      <div class="ex-radio-player-icon">♫</div>

      <div class="ex-radio-player-info">
        <strong>${esc(station.name)}</strong>
        <span>
          ${hasStream
            ? "Phát thanh trực tiếp trong Smartbook"
            : "Chưa có luồng phát trực tiếp tích hợp"}
        </span>
      </div>

      <span class="ex-radio-player-status"
            id="ex-radio-player-status">
        ${hasStream ? "ĐANG KẾT NỐI..." : "CHƯA CÓ STREAM"}
      </span>
    </div>

    ${
      hasStream
        ? `
          <div class="ex-radio-audio-wrap">
            <audio id="ex-radio-audio"
                   controls
                   preload="none"
                   playsinline>
              Trình duyệt không hỗ trợ audio.
            </audio>
          </div>
        `
        : `
          <div class="ex-radio-stream-unavailable">
            <span>ⓘ</span>
            Luồng phát trực tiếp của đài này chưa được xác minh.
            Anh có thể mở trang nghe chính thức bên dưới.
          </div>
        `
    }

    <div class="ex-radio-description">
      <p>${esc(station.description)}</p>
      <span>📻 ${esc(station.frequency)}</span>
    </div>

    ${
      officialUrl
        ? `
          <a class="ex-radio-open-source"
             href="${esc(officialUrl)}"
             target="_blank"
             rel="noopener noreferrer">
            <span>↗</span>
            MỞ TRANG NGHE CHÍNH THỨC
            <b>↗</b>
          </a>
        `
        : ""
    }

    <div class="ex-radio-source-note">
      <strong>Thông tin nguồn phát</strong>
      <p>
        ${hasStream
          ? "Luồng HLS được nạp trực tiếp vào trình phát Smartbook. Khả năng phát còn phụ thuộc vào máy chủ nguồn, kết nối và chính sách CORS."
          : "Smartbook chỉ sử dụng nguồn nghe chính thức, không sử dụng luồng phát không rõ nguồn gốc."}
      </p>
    </div>
  `;

  if (hasStream) {
    initRadioPlayer(station);
  }
}

function selectRadioCategory(category) {
  if (!EX_RADIO_GROUPS[category]) return;

  exRadioCategory = category;

  const firstStation = EX_RADIO_STATIONS.find(
    station => station.group === category
  );

  exRadioStationId = firstStation?.id || null;

  document.querySelectorAll("[data-radio-category]").forEach(button => {
    const active = button.dataset.radioCategory === category;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  });

  renderRadioStationList();
}

function selectRadioStation(stationId) {
  const station = EX_RADIO_STATIONS.find(
    item => item.id === stationId
  );

  if (!station) return;

  exRadioStationId = stationId;
  renderRadioStationList();
}

function bindEvents() {
  bind(document.querySelector(".explore-clean-nav"), "click", event => {
    const button = event.target.closest("[data-ex-section]");
    if (button) setExploreSection(button.dataset.exSection);
  });
  bind(document.querySelector(".ex-ai-category-tabs"), "click", event => {
    const button = event.target.closest("[data-ai-category]");
    if (button) selectAiCategory(button.dataset.aiCategory);
  });


  bind($("ex-smart-tv-section"), "click", event => {
    const categoryButton = event.target.closest("[data-tv-category]");
    const channelButton = event.target.closest("[data-tv-channel]");

    if (categoryButton) {
      selectTvCategory(categoryButton.dataset.tvCategory);
      return;
    }

    if (channelButton) {
      selectTvChannel(channelButton.dataset.tvChannel);
    }
  });

    bind($("ex-smart-radio-section"), "click", event => {
    const categoryButton = event.target.closest("[data-radio-category]");
    const stationButton = event.target.closest("[data-radio-station]");

    if (categoryButton) {
      selectRadioCategory(categoryButton.dataset.radioCategory);
      return;
    }

    if (stationButton) {
      selectRadioStation(stationButton.dataset.radioStation);
    }
  });

  bind($("ex-ai-refresh"), "click", () => {
    selectAiCategory(exAiCategory);
  });

  bind($("ex-ai-feed"), "click", event => {
    if (event.target.closest("[data-ex-ai-retry]")) {
      selectAiCategory(exAiCategory);
    }
  });

  bind($("ex-link-new-folder"), "click", createLinkFolder);
  bind($("ex-link-form"), "submit", addPersonalLink);
  bind($("ex-link-search"), "input", event => { exLinkSearch = event.target.value.trim(); renderLinkVault(); });
  bind($("ex-my-links-section"), "click", async event => {
    const folderEdit = event.target.closest("[data-ex-folder-edit]");
    const folderDelete = event.target.closest("[data-ex-folder-delete]");
    const folderButton = event.target.closest("[data-ex-link-folder]");
    const viewButton = event.target.closest("[data-ex-link-view]");
    try {
      if (folderEdit) return await renameLinkFolder(folderEdit.dataset.exFolderEdit);
      if (folderDelete) return await deleteLinkFolder(folderDelete.dataset.exFolderDelete);
      if (folderButton) {
        const id = folderButton.dataset.exLinkFolder || null;
        exLinkView = "all";
        if (!id) {
          // Mở kho gốc thì đóng toàn bộ thư mục cá nhân.
          exLinkOpenFolderIds = exLinkOpenFolderIds.includes("__root__") ? [] : ["__root__"];
          exLinkFolderId = null;
        } else {
          const folder = exLinkFolders.find(item => item.id === id);
          if (!folder) return;
          const parentId = folder.parentId || null;
          const wasOpen = exLinkOpenFolderIds.includes(id);
          // Đóng thư mục anh em cùng cấp trước khi mở thư mục được chọn.
          const siblings = exLinkFolders
            .filter(item => (item.parentId || null) === parentId)
            .map(item => item.id);
          const closingIds = new Set(siblings);
          let foundDescendant = true;
          while (foundDescendant) {
            foundDescendant = false;
            exLinkFolders.forEach(item => {
              if (closingIds.has(item.parentId) && !closingIds.has(item.id)) {
                closingIds.add(item.id);
                foundDescendant = true;
              }
            });
          }
          exLinkOpenFolderIds = exLinkOpenFolderIds.filter(openId => !closingIds.has(openId) && openId !== "__root__");
          if (!wasOpen) {
            const ancestors = [];
            let parent = parentId;
            while (parent) {
              ancestors.unshift(parent);
              const parentFolder = exLinkFolders.find(item => item.id === parent);
              parent = parentFolder?.parentId || null;
            }
            exLinkOpenFolderIds = [...new Set([...ancestors, ...exLinkOpenFolderIds, id])];
            exLinkFolderId = id;
          } else {
            // Đóng cả các thư mục con thuộc thư mục vừa đóng.
            const descendants = new Set([id]);
            let changed = true;
            while (changed) {
              changed = false;
              exLinkFolders.forEach(item => {
                if (descendants.has(item.parentId) && !descendants.has(item.id)) {
                  descendants.add(item.id); changed = true;
                }
              });
            }
            exLinkOpenFolderIds = exLinkOpenFolderIds.filter(openId => !descendants.has(openId));
            exLinkFolderId = parentId || null;
          }
        }
        renderLinkVault(); return;
      }
      if (viewButton) { exLinkView = viewButton.dataset.exLinkView; exLinkFolderId = null; exLinkOpenFolderIds = []; renderLinkVault(); return; }
      await handleLinkAction(event);
    } catch (error) { showToast(error.message || "Không thể thực hiện thao tác.", true); }
  });
}

export async function initPage() {
  if (exInitialized) return;
  exInitialized = true;
  exAbort = new AbortController();
  bindEvents();
  selectTvCategory("vietnam");
  selectRadioCategory("vietnam");
  setExploreSection("ai-today");
  await selectAiCategory("trending");
}
export function destroyPage() {
  stopRadioPlayer();
  exEvents.forEach(({ el, event, fn }) => el.removeEventListener(event, fn));
  exEvents = [];
  exAbort?.abort(); exAbort = null;
  exAiRequestId++;
  clearTimeout(exToastTimer);
  exInitialized = false;
  exLinkFolders = []; exLinks = []; exLinkFolderId = null; exLinkOpenFolderIds = []; exLinkView = "all"; exLinkSearch = ""; exLinkLoaded = false; exLinkSaving = false;
  exTvCategory = "vietnam";
  exTvChannelId = "vtv1";
  exRadioCategory = "vietnam";
  exRadioStationId = "vov1";
}
