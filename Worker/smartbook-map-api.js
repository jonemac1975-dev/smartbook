
/* =========================================================
   SMARTBOOK MAP API
   Geocoding + tìm địa điểm gần đây
   Endpoints:
   GET /health
   GET /geocode?q=địa_chỉ
   GET /nearby?lat=...&lon=...&radius=...&category=...
   ========================================================= */

const MAP_ALLOWED_ORIGINS = new Set([
  "https://smartbook-dl0.pages.dev",
  "http://127.0.0.1:5500",
  "http://localhost:5500"
]);

function mapCorsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  const headers = new Headers({
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept",
    "Access-Control-Max-Age": "86400"
  });

  if (MAP_ALLOWED_ORIGINS.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
  }

  return headers;
}

function mapWithCors(response, request) {
  const headers = new Headers(response.headers);
  for (const [key, value] of mapCorsHeaders(request)) {
    headers.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}


async function authorizeMapRequest(request, env) {
  const authorization =
    request.headers.get("Authorization") || "";

  if (!/^Bearer\s+.+$/i.test(authorization)) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "AUTH_REQUIRED",
        message: "Vui lòng đăng nhập Smartbook."
      }, 401)
    };
  }

  if (!env.SMARTBOOK_API) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: "CENTRAL_API_BINDING_MISSING",
        message: "Map API chưa được kết nối Worker xác thực trung tâm."
      }, 503)
    };
  }

  const authResponse = await env.SMARTBOOK_API.fetch(
    new Request("https://smartbook-api.internal/map/auth/verify", {
      method: "POST",
      headers: {
        "Authorization": authorization
      }
    })
  );

  let authData = null;

  try {
    authData = await authResponse.json();
  } catch (_) {
    // Xử lý bên dưới như xác thực thất bại.
  }

  if (!authResponse.ok || !authData?.success || !authData.uid) {
    return {
      ok: false,
      response: jsonResponse({
        success: false,
        error: authData?.error || "MAP_PERMISSION_DENIED",
        message: authData?.message ||
          "Tài khoản chưa được cấp quyền Bản đồ."
      }, authResponse.status || 403)
    };
  }

  return {
    ok: true,
    uid: authData.uid
  };
}


async function enforceMapRateLimit(uid, env) {
  if (!env.MAP_RATE_LIMITER || typeof env.MAP_RATE_LIMITER.limit !== "function") {
    return {
      allowed: false,
      response: jsonResponse({
        success: false,
        error: "MAP_RATE_LIMITER_NOT_CONFIGURED",
        message: "Map API chưa được cấu hình giới hạn tần suất trên Cloudflare."
      }, 503)
    };
  }

  const result = await env.MAP_RATE_LIMITER.limit({ key: uid });
  if (!result?.success) {
    return {
      allowed: false,
      response: jsonResponse({
        success: false,
        error: "MAP_RATE_LIMIT_EXCEEDED",
        message: "Bạn thao tác bản đồ quá nhanh. Vui lòng thử lại sau một phút."
      }, 429)
    };
  }

  return { allowed: true };
}

const NOMINATIM_URL = "https://nominatim.openstreetmap.org/search";

const GEOCODE_CACHE_TTL = 86400; // 24 giờ
const NEARBY_CACHE_TTL = 900;    // 15 phút

// Các máy chủ Overpass dự phòng.
const OVERPASS_SERVERS = [
  "https://overpass-api.de/api/interpreter",
  "https://overpass.kumi.systems/api/interpreter",
  "https://overpass.private.coffee/api/interpreter"
];

// Hàng đợi hạn chế tần suất gọi Nominatim.
let geocodeQueue = Promise.resolve();
let lastRequestAt = 0;

/* ---------------------------------------------------------
   1. HÀM JSON VÀ CORS
   --------------------------------------------------------- */

function jsonResponse(data, status = 200, extraHeaders = {}) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store"
  });

  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }

  return new Response(JSON.stringify(data), {
    status,
    headers
  });
}

/* ---------------------------------------------------------
   2. GỌI NOMINATIM CÓ GIỚI HẠN TẦN SUẤT
   --------------------------------------------------------- */

function callNominatim(url) {
  const task = geocodeQueue.then(async () => {
    const elapsed = Date.now() - lastRequestAt;
    const waitTime = Math.max(0, 1100 - elapsed);

    if (waitTime > 0) {
      await new Promise(resolve => setTimeout(resolve, waitTime));
    }

    lastRequestAt = Date.now();

    return fetch(url, {
      headers: {
        "Accept": "application/json",
        "User-Agent": "SmartbookMap/1.0 (Cloudflare Worker)"
      },
      signal: AbortSignal.timeout(15000)
    });
  });

  geocodeQueue = task.catch(() => {});
  return task;
}

/* ---------------------------------------------------------
   3. GEOCODING - TÌM TỌA ĐỘ ĐỊA CHỈ
   --------------------------------------------------------- */

async function handleGeocode(url) {
  const address = (
    url.searchParams.get("q") ||
    url.searchParams.get("address") ||
    ""
  ).trim();

  if (!address) {
    return jsonResponse({
      success: false,
      message: "Vui lòng nhập địa chỉ cần tìm."
    }, 400);
  }

  if (address.length > 250) {
    return jsonResponse({
      success: false,
      message: "Địa chỉ quá dài."
    }, 400);
  }

  const cacheKey = new Request(
    "https://smartbook-map-api-cache/geocode?q=" +
    encodeURIComponent(address.toLowerCase())
  );

  const cache = caches.default;

  const cached = await cache.match(cacheKey);

  if (cached) {
    return new Response(cached.body, {
      status: cached.status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "X-Smartbook-Cache": "HIT"
      }
    });
  }

  const nominatimUrl = new URL(NOMINATIM_URL);

  nominatimUrl.searchParams.set("format", "jsonv2");
  nominatimUrl.searchParams.set("q", address);
  nominatimUrl.searchParams.set("limit", "5");
  nominatimUrl.searchParams.set("accept-language", "vi");

  try {
    const response = await callNominatim(nominatimUrl);

    if (!response.ok) {
      return jsonResponse({
        success: false,
        message: "Nominatim trả về lỗi.",
        upstreamStatus: response.status
      }, 502);
    }

    const results = await response.json();

    const cacheResponse = new Response(
      JSON.stringify(results),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": `public, max-age=${GEOCODE_CACHE_TTL}`
        }
      }
    );

    await cache.put(cacheKey, cacheResponse);

    return jsonResponse(results, 200, {
      "X-Smartbook-Cache": "MISS"
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      message: "Không thể kết nối dịch vụ tìm kiếm địa chỉ.",
      error: error.message
    }, 502);
  }
}


/* ---------------------------------------------------------
   4. DANH MỤC ĐỊA ĐIỂM
   --------------------------------------------------------- */

const NEARBY_CATEGORIES = {
  // =========================
  // TIỆN ÍCH QUANH ĐÂY
  // =========================

  restaurant: {
    label: "Ăn uống",
    categories: [
      "catering.restaurant",
      "catering.fast_food",
      "catering.food_court"
    ]
  },

  hospital: {
    label: "Y tế",
    categories: [
      "healthcare.hospital",
      "healthcare.clinic",
      "healthcare.pharmacy"
    ]
  },

  fuel: {
    label: "Cây xăng",
    categories: ["service.vehicle.fuel"]
  },

  atm: {
    label: "ATM và ngân hàng",
    categories: [
      "service.financial.atm",
      "service.financial.bank"
    ]
  },

  hotel: {
    label: "Khách sạn",
    categories: [
      "accommodation.hotel",
      "accommodation.guest_house",
      "accommodation.hostel",
      "accommodation.motel"
    ]
  },

  supermarket: {
    label: "Siêu thị",
    categories: [
      "commercial.supermarket",
      "commercial.convenience"
    ]
  },

  cafe: {
    label: "Cà phê",
    categories: ["catering.cafe"]
  },

  taxi: {
    label: "Taxi",
    categories: ["service.taxi"]
  },

  parking: {
    label: "Bãi đỗ xe",
    categories: ["parking"]
  },

  // =========================
  // KHÁM PHÁ DU LỊCH
  // =========================

  historic: {
    label: "Di tích lịch sử",
    categories: [
      "tourism.attraction",
      "heritage",
      "building.historic"
    ]
  },

  attraction: {
    label: "Điểm tham quan",
    categories: [
      "tourism.attraction",
      "tourism.sights"
    ]
  },

  museum: {
    label: "Bảo tàng",
    categories: [
      "entertainment.museum"
    ]
  },

  nature: {
    label: "Công viên và thiên nhiên",
    categories: [
      "leisure.park",
      "natural.protected_area",
      "natural.forest"
    ]
  },

  viewpoint: {
    label: "Núi và điểm ngắm cảnh",
    categories: [
      "natural.mountain",
      "natural.peak",
      "tourism.viewpoint"
    ]
  },

  water: {
    label: "Biển và hồ",
    categories: [
      "natural.water",
      "natural.beach",
      "natural.waterfall"
    ]
  },

  religious: {
    label: "Công trình tâm linh",
    categories: [
      "religion.place_of_worship",
      "building.place_of_worship"
    ]
  },

  entertainment: {
    label: "Vui chơi giải trí",
    categories: [
      "entertainment",
      "leisure.amusement_arcade",
      "leisure.water_park"
    ]
  },

  market: {
    label: "Chợ và phố nổi tiếng",
    categories: [
      "commercial.marketplace",
      "tourism"
    ]
  },

  camping: {
    label: "Cắm trại và dã ngoại",
    categories: [
      "camping",
      "accommodation.camping"
    ]
  }
};


/* ---------------------------------------------------------
   5. GỌI OVERPASS CÓ MÁY CHỦ DỰ PHÒNG

   - Thử lần lượt các máy chủ.
   - Nếu máy chủ lỗi hoặc quá thời gian thì chuyển máy chủ.
   - Không dừng ở lỗi 429, 502, 503, 504.
   --------------------------------------------------------- */

async function callOverpass(query) {
  const errors = [];

  for (let i = 0; i < OVERPASS_SERVERS.length; i++) {
    const server = OVERPASS_SERVERS[i];

    try {
      const response = await fetch(server, {
        method: "POST",

        headers: {
          "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
          "Accept": "application/json",
          "User-Agent": "SmartbookMap/1.0"
        },

        body: "data=" + encodeURIComponent(query),

        signal: AbortSignal.timeout(20000)
      });

      if (!response.ok) {
        errors.push({
          server,
          status: response.status
        });

        continue;
      }

      const data = await response.json();

      if (!data || !Array.isArray(data.elements)) {
        errors.push({
          server,
          message: "Dữ liệu Overpass không hợp lệ."
        });

        continue;
      }

      return {
        success: true,
        data,
        server
      };

    } catch (error) {
      errors.push({
        server,
        message: error.message || "Lỗi kết nối."
      });
    }
  }

  return {
    success: false,
    errors
  };
}

/* ---------------------------------------------------------
   6. CHUYỂN DỮ LIỆU OSM THÀNH DANH SÁCH ĐỊA ĐIỂM
   --------------------------------------------------------- */

function normalizeNearbyPlaces(elements, selected) {
  return elements
    .map(element => {
      const tags = element.tags || {};

      const latitude = element.lat ?? element.center?.lat;
      const longitude = element.lon ?? element.center?.lon;

      const placeLat = Number(latitude);
      const placeLon = Number(longitude);

      if (
        !Number.isFinite(placeLat) ||
        !Number.isFinite(placeLon)
      ) {
        return null;
      }

      const addressParts = [
        tags["addr:housenumber"],
        tags["addr:street"],
        tags["addr:suburb"],
        tags["addr:city"]
      ].filter(Boolean);

      return {
        id: `${element.type}-${element.id}`,
        type: element.type,
        lat: placeLat,
        lon: placeLon,

        name:
          tags.name ||
          tags.brand ||
          tags.operator ||
          selected.label,

        address: addressParts.join(", "),
        category: selected.label
      };
    })
    .filter(Boolean)
    .slice(0, 50);
}



/* =========================================================
   NEARBY - GEOAPIFY PLACES API
   Tìm địa điểm xung quanh bằng Geoapify
   Bổ sung dữ liệu phục vụ hồ sơ chi tiết địa điểm
   ========================================================= */

async function handleNearby(url, env) {
  const lat = Number(url.searchParams.get("lat"));
  const lon = Number(url.searchParams.get("lon"));
  const radius = Number(url.searchParams.get("radius") || 3000);
  const category = (url.searchParams.get("category") || "").trim();

  // Kiểm tra tọa độ.
  if (
    !Number.isFinite(lat) ||
    !Number.isFinite(lon) ||
    lat < -90 || lat > 90 ||
    lon < -180 || lon > 180
  ) {
    return jsonResponse({
      success: false,
      message: "Tọa độ tìm kiếm không hợp lệ."
    }, 400);
  }

  // Kiểm tra bán kính.
  if (
    !Number.isFinite(radius) ||
    radius < 100 ||
    radius > 10000
  ) {
    return jsonResponse({
      success: false,
      message: "Phạm vi tìm kiếm phải từ 100 m đến 10 km."
    }, 400);
  }

  // Kiểm tra danh mục.
  const selected = NEARBY_CATEGORIES[category];

  if (!selected) {
    return jsonResponse({
      success: false,
      message: "Nhóm địa điểm không hợp lệ."
    }, 400);
  }

  // Kiểm tra Secret.
  const apiKey = env?.GEOAPIFY_API_KEY;

  if (!apiKey) {
    return jsonResponse({
      success: false,
      message: "Worker chưa được cấu hình GEOAPIFY_API_KEY."
    }, 500);
  }

  // Cache theo tọa độ, bán kính và danh mục.
  const cacheKey = new Request(
    "https://smartbook-map-api-cache/geoapify-nearby?" +
    new URLSearchParams({
      lat: lat.toFixed(4),
      lon: lon.toFixed(4),
      radius: String(radius),
      category
    })
  );

  const cache = caches.default;

  try {
    const cached = await cache.match(cacheKey);

    if (cached) {
      const headers = new Headers(cached.headers);
      headers.set("X-Smartbook-Cache", "HIT");

      return new Response(cached.body, {
        status: cached.status,
        headers
      });
    }
  } catch (error) {
    // Cache lỗi vẫn tiếp tục tìm kiếm.
  }

  // Tạo truy vấn Geoapify.
  const apiUrl = new URL(
    "https://api.geoapify.com/v2/places"
  );

  apiUrl.searchParams.set(
    "categories",
    selected.categories.join(",")
  );

  apiUrl.searchParams.set(
    "filter",
    `circle:${lon},${lat},${radius}`
  );

  apiUrl.searchParams.set(
    "bias",
    `proximity:${lon},${lat}`
  );

  apiUrl.searchParams.set("limit", "50");
  apiUrl.searchParams.set("lang", "vi");

  try {
    const response = await fetch(apiUrl.toString(), {
      method: "GET",
      headers: {
        "Accept": "application/json",
        "x-api-key": apiKey
      },
      signal: AbortSignal.timeout(20000)
    });

    const responseText = await response.text();

    let data;

    try {
      data = JSON.parse(responseText);
    } catch {
      data = null;
    }

    // Xử lý lỗi Geoapify.
    if (!response.ok) {
      let message = "Geoapify không thể tìm địa điểm.";

      if (response.status === 401 || response.status === 403) {
        message = "API Key Geoapify không hợp lệ hoặc chưa được cấp quyền.";
      } else if (response.status === 429) {
        message = "Đã vượt giới hạn sử dụng Geoapify. Vui lòng thử lại sau.";
      } else if (response.status >= 500) {
        message = "Dịch vụ Geoapify đang tạm thời gặp sự cố.";
      }

      return jsonResponse({
        success: false,
        message,
        upstreamStatus: response.status,
        upstreamError: data?.message || data?.error || null
      }, 502);
    }

    if (!data || !Array.isArray(data.features)) {
      return jsonResponse({
        success: false,
        message: "Dữ liệu địa điểm Geoapify không hợp lệ."
      }, 502);
    }

    // Chuẩn hóa dữ liệu địa điểm.
    const places = data.features
      .map((feature) => {
        const properties = feature.properties || {};
        const coordinates = feature.geometry?.coordinates || [];

        const placeLat = Number(
          properties.lat ?? coordinates[1]
        );

        const placeLon = Number(
          properties.lon ?? coordinates[0]
        );

        if (
          !Number.isFinite(placeLat) ||
          !Number.isFinite(placeLon)
        ) {
          return null;
        }

        const placeId = properties.place_id || null;

        return {
          id:
            placeId ||
            feature.id ||
            `${placeLat}-${placeLon}`,

          // ID dùng để gọi Place Details API.
          placeId,

          type: "geoapify",

          lat: placeLat,
          lon: placeLon,

          name:
            properties.name ||
            properties.address_line1 ||
            selected.label,

          address:
            properties.formatted ||
            properties.address_line2 ||
            "",

          category: selected.label,

          distance: Number(properties.distance || 0),

          // Dữ liệu bổ sung nếu Places API có trả về.
          categories: Array.isArray(properties.categories)
            ? properties.categories
            : [],

          website: properties.website || null,

          openingHours:
            properties.opening_hours || null,

          phone:
            properties.contact?.phone ||
            properties.phone ||
            null,

          description:
            properties.description || null,

          image:
            properties.wiki_and_media?.image ||
            properties.image ||
            null,

          wikipedia:
            properties.wiki_and_media?.wikipedia ||
            properties.wikipedia || null
        };
      })
      .filter(Boolean);

    const result = {
      success: true,
      provider: "Geoapify",
      category,
      categoryLabel: selected.label,
      count: places.length,
      places
    };

    // Cache kết quả thành công trong 15 phút.
    const cacheResponse = new Response(
      JSON.stringify(result),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=900"
        }
      }
    );

    try {
      await cache.put(cacheKey, cacheResponse);
    } catch (error) {
      // Không để lỗi cache ảnh hưởng kết quả.
    }

    return jsonResponse(result, 200, {
      "X-Smartbook-Cache": "MISS",
      "X-Smartbook-Provider": "Geoapify"
    });

  } catch (error) {
    return jsonResponse({
      success: false,
      message: "Không thể kết nối Geoapify.",
      error: error.message
    }, 502);
  }
}


/* =========================================================
   WIKIPEDIA - TÌM BÀI VIẾT VÀ LẤY GIỚI THIỆU
   ========================================================= */

// Lấy mã ngôn ngữ và tên bài viết từ liên kết Wikipedia.
function parseWikipediaReference(value) {
  if (!value) return null;

  try {
    if (value.startsWith("http")) {
      const url = new URL(value);
      const lang = url.hostname.split(".")[0];
      const title = decodeURIComponent(
        url.pathname.replace(/^\/wiki\//, "")
      );

      if (/^[a-z-]+$/i.test(lang) && title) {
        return { lang, title };
      }
    }

    const match = value.match(/^([a-z-]+):(.+)$/i);

    if (match) {
      return {
        lang: match[1],
        title: match[2]
      };
    }
  } catch (error) {}

  return null;
}

// Lấy phần giới thiệu và ảnh đại diện từ Wikipedia.
async function getWikipediaSummary(lang, title) {
  if (!lang || !title) return null;

  try {
    const safeTitle = title.replace(/ /g, "_");

    const apiUrl =
      `https://${lang}.wikipedia.org/api/rest_v1/page/summary/` +
      encodeURIComponent(safeTitle);

    const response = await fetch(apiUrl, {
      headers: {
        "Accept": "application/json",
        "User-Agent": "SmartbookMap/1.0 (place information)"
      },
      signal: AbortSignal.timeout(12000)
    });

    if (!response.ok) return null;

    const data = await response.json();

    if (
      !data ||
      data.type === "disambiguation" ||
      !data.extract
    ) {
      return null;
    }

    return {
      title: data.title || title,
      description: data.extract || null,
      image:
        data.originalimage?.source ||
        data.thumbnail?.source ||
        null,
      wikipedia:
        data.content_urls?.desktop?.page ||
        `https://${lang}.wikipedia.org/wiki/${encodeURIComponent(safeTitle)}`
    };
  } catch (error) {
    return null;
  }
}

// Tìm bài viết khi Geoapify không cung cấp liên kết Wikipedia.
async function searchWikipediaSummary(name, city) {
  if (!name) return null;

  try {
    const searchUrl = new URL(
      "https://vi.wikipedia.org/w/api.php"
    );

    searchUrl.searchParams.set("action", "query");
    searchUrl.searchParams.set("list", "search");
    searchUrl.searchParams.set("srsearch", `${name} ${city || ""}`);
    searchUrl.searchParams.set("srlimit", "3");
    searchUrl.searchParams.set("format", "json");
    searchUrl.searchParams.set("utf8", "1");

    const response = await fetch(searchUrl.toString(), {
      headers: {
        "Accept": "application/json",
        "User-Agent": "SmartbookMap/1.0 (place information)"
      },
      signal: AbortSignal.timeout(12000)
    });

    if (!response.ok) return null;

    const data = await response.json();
    const article = data.query?.search?.[0];

    if (!article?.title) return null;

    return await getWikipediaSummary(
      "vi",
      article.title
    );
  } catch (error) {
    return null;
  }
}

/* =========================================================
   WIKIMEDIA COMMONS - TÌM ẢNH ĐỊA ĐIỂM
   ========================================================= */

async function searchCommonsImage(name, city) {
  if (!name) return null;

  try {
    const apiUrl = new URL(
      "https://commons.wikimedia.org/w/api.php"
    );

    apiUrl.searchParams.set("action", "query");
    apiUrl.searchParams.set("generator", "search");
    apiUrl.searchParams.set(
      "gsrsearch",
      `${name} ${city || ""}`
    );
    apiUrl.searchParams.set("gsrnamespace", "6");
    apiUrl.searchParams.set("gsrlimit", "8");
    apiUrl.searchParams.set("prop", "imageinfo");
    apiUrl.searchParams.set(
      "iiprop",
      "url|extmetadata"
    );
    apiUrl.searchParams.set("iiurlwidth", "1200");
    apiUrl.searchParams.set("format", "json");

    const response = await fetch(apiUrl.toString(), {
      headers: {
        "Accept": "application/json",
        "User-Agent": "SmartbookMap/1.0 (place information)"
      },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) return null;

    const data = await response.json();
    const pages = Object.values(
      data.query?.pages || {}
    );

    // Chỉ nhận tệp ảnh có URL xem được.
    const imagePage = pages.find(page => {
      const info = page.imageinfo?.[0];

      return (
        info?.thumburl &&
        /^image\//i.test(info.mime || "")
      );
    });

    if (!imagePage) return null;

    const info = imagePage.imageinfo[0];
    const metadata = info.extmetadata || {};

    return {
      url: info.thumburl,
      original: info.url || info.thumburl,
      title: imagePage.title,
      source:
        `https://commons.wikimedia.org/wiki/` +
        encodeURIComponent(
          imagePage.title.replace(/ /g, "_")
        ),
      license:
        metadata.LicenseShortName?.value || null,
      artist:
        metadata.Artist?.value || null
    };
  } catch (error) {
    return null;
  }
}


/* =========================================================
   SMARTBOOK - WIKIDATA PLACE LOOKUP
   Tìm dữ liệu theo tên và tọa độ địa điểm
   ========================================================= */

// Chuẩn hóa tên để so khớp địa điểm.
function smartbookNormalizeName(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .replace(/\s+/g, " ");
}

// Tính khoảng cách giữa hai tọa độ theo km.
function smartbookDistanceKm(lat1, lon1, lat2, lon2) {
  const R = 6371;
  const rad = value => value * Math.PI / 180;

  const dLat = rad(lat2 - lat1);
  const dLon = rad(lon2 - lon1);

  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(rad(lat1)) *
    Math.cos(rad(lat2)) *
    Math.sin(dLon / 2) ** 2;

  return 2 * R * Math.atan2(
    Math.sqrt(a),
    Math.sqrt(1 - a)
  );
}

// Tìm Wikidata item đúng với địa điểm Geoapify.
async function searchWikidataPlace(name, lat, lon) {
  if (!name || !Number.isFinite(lat) || !Number.isFinite(lon)) {
    return null;
  }

  const headers = {
  Accept: "application/json",
  "User-Agent": "SmartbookMap/1.0 (https://smartbook-map-api.truongthanh10101971.workers.dev/)"
};

  // Tìm kiếm theo tên địa điểm.
  const searchUrl = new URL(
    "https://www.wikidata.org/w/api.php"
  );

  searchUrl.searchParams.set("action", "wbsearchentities");
  searchUrl.searchParams.set("search", name);
  searchUrl.searchParams.set("language", "vi");
  searchUrl.searchParams.set("uselang", "vi");
  searchUrl.searchParams.set("type", "item");
  searchUrl.searchParams.set("limit", "10");
  searchUrl.searchParams.set("format", "json");

  const searchResponse = await fetch(searchUrl, {
    headers,
    signal: AbortSignal.timeout(12000)
  });

  if (!searchResponse.ok) return null;

  const searchData = await searchResponse.json();

  const ids = (searchData.search || [])
    .map(item => item.id)
    .filter(Boolean);

    console.warn("SMARTBOOK WIKIDATA SEARCH RESULT:", {
  name,
  resultCount: ids.length,
  ids: ids.slice(0, 10)
});

  if (!ids.length) return null;

  // Lấy thông tin chi tiết các Wikidata item.
  const detailUrl = new URL(
    "https://www.wikidata.org/w/api.php"
  );

  detailUrl.searchParams.set("action", "wbgetentities");
  detailUrl.searchParams.set("ids", ids.join("|"));
  detailUrl.searchParams.set(
    "props",
    "labels|descriptions|aliases|claims|sitelinks"
  );
  detailUrl.searchParams.set("languages", "vi|en");
  detailUrl.searchParams.set("format", "json");

  const detailResponse = await fetch(detailUrl, {
  headers,
  signal: AbortSignal.timeout(12000)
});

if (!detailResponse.ok) {
  const errorBody = await detailResponse.text();

  console.warn("SMARTBOOK WIKIDATA ENTITY ERROR:", {
    status: detailResponse.status,
    statusText: detailResponse.statusText,
    body: errorBody.slice(0, 1500),
    retryAfter: detailResponse.headers.get("Retry-After"),
    contentType: detailResponse.headers.get("Content-Type")
  });

  return null;
}

const detailData = await detailResponse.json();

  const normalizedName = smartbookNormalizeName(name);

  const candidates = [];

  for (const entity of Object.values(detailData.entities || {})) {
    const labels = [
      entity.labels?.vi?.value,
      entity.labels?.en?.value,
      ...(entity.aliases?.vi || []).map(x => x.value),
      ...(entity.aliases?.en || []).map(x => x.value)
    ].filter(Boolean);

    // Phải có tên khớp chính xác hoặc alias khớp chính xác.
    const matchedName = labels.some(
      label => smartbookNormalizeName(label) === normalizedName
    );

    if (!matchedName) continue;

    // Lấy tọa độ Wikidata từ thuộc tính P625.
    const coordinate =
      entity.claims?.P625?.[0]?.mainsnak?.datavalue?.value;

    if (
      !coordinate ||
      !Number.isFinite(coordinate.latitude) ||
      !Number.isFinite(coordinate.longitude)
    ) {
      continue;
    }

    const distance = smartbookDistanceKm(
      lat,
      lon,
      coordinate.latitude,
      coordinate.longitude
    );

    // Chỉ chấp nhận đối tượng nằm trong bán kính 3 km.
    if (distance > 3) continue;

    candidates.push({
      entity,
      distance
    });
  }

  // Nếu có nhiều kết quả, chọn kết quả gần tọa độ nhất.
  candidates.sort((a, b) => a.distance - b.distance);

  if (!candidates.length) return null;

  const entity = candidates[0].entity;

  // Ảnh đại diện chính thức của Wikidata: P18.
  const imageFile =
    entity.claims?.P18?.[0]?.mainsnak?.datavalue?.value || null;

  // Website chính thức: P856.
  const website =
    entity.claims?.P856?.[0]?.mainsnak?.datavalue?.value || null;

  // Wikipedia tiếng Việt nếu item có liên kết.
  const wikipediaTitle =
    entity.sitelinks?.viwiki?.title || null;

  const wikipedia = wikipediaTitle
    ? "https://vi.wikipedia.org/wiki/" +
      encodeURIComponent(wikipediaTitle.replace(/ /g, "_"))
    : null;

  // Mô tả tiếng Việt, nếu có.
  const description =
    entity.descriptions?.vi?.value ||
    entity.descriptions?.en?.value ||
    null;

  let image = null;

  if (imageFile) {
    image =
      "https://commons.wikimedia.org/wiki/Special:FilePath/" +
      encodeURIComponent(imageFile) +
      "?width=1200";
  }

  return {
    id: entity.id,
    description,
    image,
    imageFile,
    website,
    wikipedia,
    distanceKm: candidates[0].distance
  };
}



/* =========================================================
   SMARTBOOK PLACE DETAILS - V5
   Geoapify + Wikidata + Wikipedia + Wikimedia Commons
   Tìm ảnh theo tọa độ, mô tả và website theo địa điểm
   ========================================================= */


/* ---------------------------------------------------------
   1. Chuẩn hóa tên để đối chiếu địa điểm
   --------------------------------------------------------- */
function smartbookV5NormalizeName(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .replace(/\s+/g, " ");
}


/* ---------------------------------------------------------
   2. Tính khoảng cách giữa hai tọa độ (km)
   --------------------------------------------------------- */
function smartbookV5DistanceKm(lat1, lon1, lat2, lon2) {
  const toRad = value => value * Math.PI / 180;

  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);

  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) *
    Math.cos(toRad(lat2)) *
    Math.sin(dLon / 2) ** 2;

  return 6371 * 2 * Math.atan2(
    Math.sqrt(a),
    Math.sqrt(1 - a)
  );
}


/* ---------------------------------------------------------
   3. Đối chiếu tên địa điểm với tên Wikidata
   --------------------------------------------------------- */
function smartbookV5NameScore(placeName, candidateName) {
  const a = smartbookV5NormalizeName(placeName);
  const b = smartbookV5NormalizeName(candidateName);

  if (!a || !b) return 0;
  if (a === b) return 1;

  const wordsA = [...new Set(a.split(" ").filter(x => x.length > 1))];
  const wordsB = [...new Set(b.split(" ").filter(x => x.length > 1))];

  if (!wordsA.length || !wordsB.length) return 0;

  const common = wordsA.filter(word => wordsB.includes(word));

  return common.length / Math.max(wordsA.length, wordsB.length);
}



/* =========================================================
   4. TÌM ĐỊA ĐIỂM PHÙ HỢP TRÊN WIKIDATA V7

   - Tìm bằng tiếng Việt và tiếng Anh.
   - Tìm thêm tên kèm địa danh.
   - Đối chiếu nhãn và bí danh.
   - Ưu tiên tọa độ gần địa điểm.
   - Không bắt buộc thực thể phải có tọa độ P625
     nếu tên khớp gần như tuyệt đối.
   - Không nhận kết quả chỉ vì ở gần.
   ========================================================= */

async function smartbookV5SearchWikidata(name, lat, lon) {
  if (
    !name ||
    typeof name !== "string" ||
    !Number.isFinite(lat) ||
    !Number.isFinite(lon)
  ) {
    return null;
  }

  
  // 1. Chuẩn bị các cụm từ tìm kiếm mở rộng.
  const cleanName = name
    .replace(/\s+/g, " ")
    .trim();

  const queries = [
    cleanName,
    cleanName.replace(/\s+Đà Nẵng/gi, "").trim(),
    cleanName.replace(/\s+Việt Nam/gi, "").trim(),
    "Bảo tàng Mỹ thuật Đà Nẵng",
    "Da Nang Fine Arts Museum",
    "Fine Arts Museum Da Nang",
    "Da Nang Museum of Fine Arts",
    "Da Nang"
  ].filter(Boolean);

  const uniqueQueries = [...new Set(queries)];

  const candidates = new Map();
  const searchDiagnostics = [];

  console.log("WIKIDATA SEARCH START:", {
    name,
    lat,
    lon,
    queries: uniqueQueries
  });

  // 2. Tìm Wikidata song song bằng tiếng Việt và tiếng Anh.
  const searchTasks = [];

  for (const language of ["vi", "en"]) {
    for (const query of uniqueQueries) {
      searchTasks.push(
        (async () => {
          try {
            const searchUrl = new URL(
              "https://www.wikidata.org/w/api.php"
            );

            searchUrl.search = new URLSearchParams({
              action: "wbsearchentities",
              search: query,
              language,
              uselang: language,
              type: "item",
              format: "json",
              limit: "20"
            });

            const response = await fetch(searchUrl.toString(), {
              headers: {
                Accept: "application/json",
                "User-Agent": "Smartbook/1.0 (place information lookup)"
              },
              signal: AbortSignal.timeout(15000)
            });

            if (!response.ok) {
              searchDiagnostics.push({
                language,
                query,
                status: response.status,
                count: 0
              });

              console.warn("WIKIDATA SEARCH HTTP ERROR:", {
                language,
                query,
                status: response.status
              });

              return;
            }

            const data = await response.json();
            const results = data.search || [];

            searchDiagnostics.push({
              language,
              query,
              status: response.status,
              count: results.length,
              names: results.slice(0, 5).map(item => ({
                id: item.id,
                label: item.label,
                description: item.description
              }))
            });

            for (const item of results) {
              if (item.id) {
                candidates.set(item.id, item);
              }
            }

          } catch (error) {
            searchDiagnostics.push({
              language,
              query,
              error: String(error)
            });

            console.warn("WIKIDATA SEARCH ERROR:", {
              language,
              query,
              error: String(error)
            });
          }
        })()
      );
    }
  }

  await Promise.allSettled(searchTasks);

  // Ghi lại kết quả của từng truy vấn để xác định nguyên nhân.
  console.log("WIKIDATA SEARCH DIAGNOSTICS:", {
    searchedName: name,
    totalQueries: searchDiagnostics.length,
    candidateCount: candidates.size,
    diagnostics: searchDiagnostics
  });

  if (!candidates.size) {
    console.warn(
      "WIKIDATA: Không tìm thấy ứng viên từ tất cả truy vấn."
    );
    return null;
  }


  // 3. Lấy thông tin chi tiết các thực thể tìm được.
  const ids = [...candidates.keys()].slice(0, 50);

  const entityUrl = new URL(
    "https://www.wikidata.org/w/api.php"
  );

  entityUrl.search = new URLSearchParams({
    action: "wbgetentities",
    ids: ids.join("|"),
    props: "labels|descriptions|aliases|claims|sitelinks",
    languages: "vi|en",
    format: "json"
  });

  try {
    const response = await fetch(entityUrl.toString(), {
      headers: {
        Accept: "application/json"
      },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
      console.warn("Wikidata V7 entity HTTP:", response.status);
      return null;
    }

    const data = await response.json();

    let best = null;

    // 4. Đối chiếu từng thực thể.
    for (const [id, entity] of Object.entries(data.entities || {})) {
      const labels = [
        entity.labels?.vi?.value,
        entity.labels?.en?.value,
        ...(entity.aliases?.vi || []).map(x => x.value),
        ...(entity.aliases?.en || []).map(x => x.value)
      ].filter(Boolean);

      if (!labels.length) continue;

      // Tính độ tương đồng tên cao nhất.
      let nameScore = 0;
      let matchedName = null;

      for (const label of labels) {
        const score = smartbookV5NameScore(name, label);

        if (score > nameScore) {
          nameScore = score;
          matchedName = label;
        }
      }

      // 5. Đọc tọa độ nếu thực thể có khai báo P625.
      const coordinateClaims = entity.claims?.P625 || [];

      let nearestDistance = null;

      for (const claim of coordinateClaims) {
        const coordinate =
          claim?.mainsnak?.datavalue?.value;

        if (
          !Number.isFinite(coordinate?.latitude) ||
          !Number.isFinite(coordinate?.longitude)
        ) {
          continue;
        }

        const distanceKm = smartbookV5DistanceKm(
          lat,
          lon,
          coordinate.latitude,
          coordinate.longitude
        );

        if (
          Number.isFinite(distanceKm) &&
          (nearestDistance === null ||
            distanceKm < nearestDistance)
        ) {
          nearestDistance = distanceKm;
        }
      }

      // 6. Điều kiện chấp nhận.
      let accepted = false;
      let score = 0;

      if (nearestDistance !== null) {
        // Có tọa độ: yêu cầu tên đủ khớp và vị trí gần.
        if (
          nearestDistance <= 5 &&
          nameScore >= 0.70
        ) {
          accepted = true;
        } else if (
          nearestDistance <= 15 &&
          nameScore >= 0.90
        ) {
          accepted = true;
        }

        if (accepted) {
          score =
            nameScore -
            nearestDistance / 100;
        }
      } else {
        // Không có tọa độ: chỉ nhận khi tên gần như chính xác.
        if (nameScore >= 0.95) {
          accepted = true;
          score = nameScore - 0.05;
        }
      }

      if (!accepted) continue;

      // 7. Lấy ảnh Wikidata P18.
      const imageFile =
        entity.claims?.P18?.[0]?.mainsnak?.datavalue?.value ||
        null;

      const image = imageFile
        ? "https://commons.wikimedia.org/wiki/Special:FilePath/" +
          encodeURIComponent(imageFile) +
          "?width=1200"
        : null;

      // 8. Lấy website Wikidata P856.
      const website =
        entity.claims?.P856?.[0]?.mainsnak?.datavalue?.value ||
        null;

      // 9. Tìm bài Wikipedia tiếng Việt hoặc tiếng Anh.
      const wiki =
        entity.sitelinks?.viwiki?.title
          ? {
              lang: "vi",
              title: entity.sitelinks.viwiki.title
            }
          : entity.sitelinks?.enwiki?.title
            ? {
                lang: "en",
                title: entity.sitelinks.enwiki.title
              }
            : null;

      // 10. Tạo đường dẫn Wikipedia.
      const wikipedia = wiki
        ? `https://${wiki.lang}.wikipedia.org/wiki/` +
          encodeURIComponent(wiki.title.replace(/ /g, "_"))
        : null;

      // 11. Lấy mô tả.
      const description =
        entity.descriptions?.vi?.value ||
        entity.descriptions?.en?.value ||
        null;

      // 12. Chọn ứng viên tốt nhất.
      if (!best || score > best.score) {
        best = {
          id,
          name: matchedName || name,
          matchedName,
          description,
          imageFile,
          image,
          website,
          wikipedia,
          wikiLanguage: wiki?.lang || null,
          wikiTitle: wiki?.title || null,
          distanceKm: nearestDistance,
          nameScore,
          score
        };
      }
    }

    console.log("Wikidata V7:", {
      searchedName: name,
      candidateCount: candidates.size,
      matched: Boolean(best),
      result: best
    });

    return best;

  } catch (error) {
    console.warn("Wikidata V7 entity lookup:", error);
    return null;
  }
}



/* ---------------------------------------------------------
   5. Lấy bài giới thiệu Wikipedia
   --------------------------------------------------------- */
async function smartbookV5GetWikipedia(lang, title) {
  if (!lang || !title) return null;

  const safeLang = ["vi", "en"].includes(lang) ? lang : "en";

  const url =
    `https://${safeLang}.wikipedia.org/api/rest_v1/page/summary/` +
    encodeURIComponent(title.replace(/ /g, "_"));

  try {
    const response = await fetch(url, {
      headers: {
        Accept: "application/json"
      },
      signal: AbortSignal.timeout(10000)
    });

    if (!response.ok) return null;

    const data = await response.json();

    if (data.type === "disambiguation") return null;

    return {
      title: data.title || title,
      description: data.extract || null,
      image:
        data.originalimage?.source ||
        data.thumbnail?.source ||
        null,
      wikipedia:
        data.content_urls?.desktop?.page ||
        `https://${safeLang}.wikipedia.org/wiki/${encodeURIComponent(
          title.replace(/ /g, "_")
        )}`
    };
  } catch (error) {
    console.warn("Wikipedia summary:", error);
    return null;
  }
}



/* =========================================================
   SMARTBOOK V6 - STRICT WIKIMEDIA COMMONS IMAGE MATCHING
   Chỉ nhận ảnh có bằng chứng liên quan rõ ràng đến địa điểm.
   Không chọn ảnh chỉ vì nằm gần tọa độ.
   ========================================================= */

async function smartbookV5SearchCommonsImage(lat, lon, placeName) {
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
    return null;
  }

  const normalize = value =>
    String(value || "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/đ/g, "d")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, " ")
      .trim();

  const targetName = normalize(placeName);

  if (!targetName || targetName.length < 5) {
    return null;
  }

  const url = new URL("https://commons.wikimedia.org/w/api.php");

  url.search = new URLSearchParams({
    action: "query",
    generator: "geosearch",
    ggscoord: `${lat}|${lon}`,
    ggsradius: "1000",
    ggsnamespace: "6",
    ggslimit: "30",
    prop: "imageinfo",
    iiprop: "url|extmetadata",
    iiurlwidth: "1200",
    format: "json"
  });

  try {
    const response = await fetch(url.toString(), {
      headers: {
        Accept: "application/json",
        "User-Agent": "Smartbook/1.0 (place information service)"
      },
      signal: AbortSignal.timeout(12000)
    });

    if (!response.ok) {
      console.warn("Commons V6 HTTP:", response.status);
      return null;
    }

    const data = await response.json();
    const pages = Object.values(data.query?.pages || {});

    if (!pages.length) return null;

    // Chỉ sử dụng tên địa điểm đầy đủ hoặc cụm tên đủ dài.
    const targetWords = targetName
      .split(" ")
      .filter(word => word.length >= 3);

    const candidates = [];

    for (const page of pages) {
      const info = page.imageinfo?.[0];
      if (!info) continue;

      const title = page.title || "";
      const metadata = info.extmetadata || {};

      const description =
        metadata.ImageDescription?.value || "";

      const artist =
        metadata.Artist?.value || "";

      const credit =
        metadata.Credit?.value || "";

      const combinedText = normalize(
        `${title} ${description}`
      );

      const image = info.thumburl || info.url || null;
      const originalUrl = info.url || "";

      if (!image || !originalUrl) continue;

      // Chỉ nhận các định dạng ảnh thông dụng.
      if (!/\.(jpg|jpeg|png|webp)$/i.test(
        originalUrl.split("?")[0]
      )) {
        continue;
      }

      // Bỏ các thẻ HTML trong metadata.
      const cleanDescription = String(description)
        .replace(/<[^>]*>/g, " ")
        .replace(/&nbsp;/gi, " ")
        .replace(/&amp;/gi, "&")
        .replace(/\s+/g, " ")
        .trim();

      // Tìm bằng chứng tên địa điểm xuất hiện trong ảnh.
      const exactMatch = combinedText.includes(targetName);

      // Không cộng điểm đơn thuần theo từng từ rời rạc.
      const matchedWords = targetWords.filter(word =>
        combinedText.includes(word)
      );

      const matchRatio = targetWords.length
        ? matchedWords.length / targetWords.length
        : 0;

      // Ngưỡng nghiêm ngặt:
      // - Phải khớp toàn bộ tên; hoặc
      // - Địa điểm có ít nhất 3 từ và khớp ít nhất 80%.
      const strongMatch =
        exactMatch ||
        (
          targetWords.length >= 3 &&
          matchRatio >= 0.8
        );

      if (!strongMatch) continue;

      // Không dùng ảnh không có mô tả hoặc tiêu đề đủ thông tin.
      if (!title && !cleanDescription) continue;

      const license =
        metadata.LicenseShortName?.value || null;

      const licenseUrl =
        metadata.LicenseUrl?.value || null;

      const sourcePage =
        info.descriptionurl || null;

      const score =
        (exactMatch ? 100 : 0) +
        Math.round(matchRatio * 50) +
        (cleanDescription ? 5 : 0);

      candidates.push({
        image,
        title,
        description: cleanDescription,
        license,
        licenseUrl,
        artist,
        credit,
        sourcePage,
        score,
        exactMatch,
        matchRatio,
        source: "Wikimedia Commons"
      });
    }

    if (!candidates.length) {
      console.log("Commons V6: Không tìm thấy ảnh đủ độ tin cậy.", {
        placeName,
        pageCount: pages.length
      });

      return null;
    }

    candidates.sort((a, b) => b.score - a.score);

    const best = candidates[0];

    return {
      image: best.image,
      title: best.title,
      description: best.description,
      license: best.license,
      licenseUrl: best.licenseUrl,
      artist: best.artist,
      credit: best.credit,
      sourcePage: best.sourcePage,
      source: best.source,
      score: best.score,
      exactMatch: best.exactMatch
    };

  } catch (error) {
    console.warn("Commons V6 lookup:", error);
    return null;
  }
}



/* ---------------------------------------------------------
   7. Chuẩn hóa URL an toàn
   --------------------------------------------------------- */
function smartbookV5ValidUrl(value) {
  if (!value) return null;

  try {
    let text = String(value).trim();

    if (!/^https?:\/\//i.test(text)) {
      text = "https://" + text;
    }

    const parsed = new URL(text);

    if (
      parsed.protocol === "https:" ||
      parsed.protocol === "http:"
    ) {
      return parsed.href;
    }
  } catch (error) {}

  return null;
}

// =========================================================
// LẤY TÁC GIẢ VÀ GIẤY PHÉP ẢNH TỪ WIKIMEDIA COMMONS
// =========================================================
async function smartbookV5GetCommonsAttribution(imageFile) {
  if (!imageFile || typeof imageFile !== "string") {
    return null;
  }

  try {
    const fileName = imageFile.startsWith("File:")
      ? imageFile
      : `File:${imageFile}`;

    const url = new URL(
      "https://commons.wikimedia.org/w/api.php"
    );

    url.search = new URLSearchParams({
      action: "query",
      format: "json",
      prop: "imageinfo",
      titles: fileName,
      iiprop: "url|extmetadata"
    });

    const response = await fetch(url.toString(), {
      headers: {
        Accept: "application/json"
      },
      signal: AbortSignal.timeout(10000)
    });

    if (!response.ok) {
      console.warn(
        "Commons attribution HTTP:",
        response.status
      );
      return null;
    }

    const data = await response.json();
    const pages = data.query?.pages || {};

    const page = Object.values(pages)[0];
    const imageInfo = page?.imageinfo?.[0];

    if (!imageInfo) return null;

    const metadata = imageInfo.extmetadata || {};

    // Loại bỏ HTML khỏi metadata do Commons trả về.
    const cleanText = value => {
      if (!value) return null;

      return String(value)
        .replace(/<[^>]*>/g, " ")
        .replace(/&nbsp;/gi, " ")
        .replace(/&amp;/gi, "&")
        .replace(/&quot;/gi, '"')
        .replace(/&#39;/gi, "'")
        .replace(/\s+/g, " ")
        .trim() || null;
    };

    const author = cleanText(metadata.Artist?.value);
    const credit = cleanText(metadata.Credit?.value);

    const license = cleanText(
      metadata.LicenseShortName?.value
    );

    const licenseUrl = smartbookV5ValidUrl(
      metadata.LicenseUrl?.value
    );

    const sourceUrl = smartbookV5ValidUrl(
      imageInfo.descriptionurl
    );

    // Không có thông tin ghi công hoặc giấy phép thì không xác nhận attribution.
    if (!author && !credit && !license) {
      return null;
    }

    return {
      author,
      credit,
      license,
      licenseUrl,
      sourceUrl
    };

  } catch (error) {
    console.warn(
      "Commons attribution error:",
      error
    );

    return null;
  }
}

/* =========================================================
   PLACE DETAILS V6
   - Ưu tiên dữ liệu chi tiết Geoapify.
   - Dự phòng bằng tọa độ và thông tin từ Nearby.
   - Bổ sung Wikidata / Wikipedia.
   - Không sử dụng Wikimedia Commons tìm ảnh gần vị trí.
   ========================================================= */

async function handlePlaceDetails(url, env) {
    console.warn("SMARTBOOK PLACE DETAILS V9: ĐÃ VÀO HÀM", {
    name: url.searchParams.get("name"),
    lat: url.searchParams.get("lat"),
    lon: url.searchParams.get("lon")
  });
  // 1. Nhận thông tin địa điểm từ trình duyệt.
  const placeId = (url.searchParams.get("id") || "").trim();
  const inputName = (url.searchParams.get("name") || "").trim();
  const inputAddress = (url.searchParams.get("address") || "").trim();

  const latParam = url.searchParams.get("lat");
  const lonParam = url.searchParams.get("lon");

  const inputLat =
    latParam !== null && latParam !== ""
      ? Number(latParam)
      : NaN;

  const inputLon =
    lonParam !== null && lonParam !== ""
      ? Number(lonParam)
      : NaN;

  const hasCoordinates =
    Number.isFinite(inputLat) &&
    Number.isFinite(inputLon) &&
    inputLat >= -90 &&
    inputLat <= 90 &&
    inputLon >= -180 &&
    inputLon <= 180;

  // Phải có Place ID hoặc tọa độ hợp lệ.
  if ((!placeId || placeId.length > 512) && !hasCoordinates) {
    return jsonResponse({
      success: false,
      message: "Thiếu mã hoặc tọa độ địa điểm hợp lệ."
    }, 400);
  }

  // 2. Kiểm tra API Key.
  const apiKey = env?.GEOAPIFY_API_KEY;

  if (!apiKey) {
    return jsonResponse({
      success: false,
      message: "Thiếu GEOAPIFY_API_KEY."
    }, 500);
  }

  // 3. Tạo cache key V6.
  const cacheUrl = new URL(
    "https://smartbook-map-api-cache/place-details-v12"
  );

  cacheUrl.searchParams.set("id", placeId || "no-id");

  if (hasCoordinates) {
    cacheUrl.searchParams.set("lat", inputLat.toFixed(6));
    cacheUrl.searchParams.set("lon", inputLon.toFixed(6));
  }

  cacheUrl.searchParams.set("name", inputName);

  const cacheKey = new Request(cacheUrl.toString());
  const cache = caches.default;

  try {
    const cached = await cache.match(cacheKey);

    if (cached) {
      console.warn("SMARTBOOK PLACE DETAILS: CACHE HIT", {
    name: inputName,
    cacheKey: cacheUrl.toString()
  });
      const headers = new Headers(cached.headers);

      headers.set("X-Smartbook-Cache", "HIT");
      headers.set("X-Smartbook-Version", "7");

      return new Response(cached.body, {
        status: cached.status,
        headers
      });
    }
  } catch (error) {
    console.warn("Smartbook V7 cache read:", error);
  }
console.warn("SMARTBOOK PLACE DETAILS: CACHE MISS", {
  name: inputName,
  cacheKey: cacheUrl.toString()
});
  try {
    // 4. Thử lấy hồ sơ chi tiết bằng Place ID.
    let p = {};
    let geoapifyDetails = false;
    let geoapifyError = null;

    if (placeId) {
      try {
        const apiUrl = new URL(
          "https://api.geoapify.com/v2/place-details"
        );

        apiUrl.searchParams.set("id", placeId);
        apiUrl.searchParams.set("features", "details");
        apiUrl.searchParams.set("lang", "vi");
        apiUrl.searchParams.set("apiKey", apiKey);

        const response = await fetch(apiUrl.toString(), {
          headers: {
            Accept: "application/json"
          },
          signal: AbortSignal.timeout(15000)
        });

        const geoData = await response.json().catch(() => null);

        if (response.ok) {
          const feature = geoData?.features?.find(
            item => item.properties?.feature_type === "details"
          );

          if (feature) {
            p = feature.properties || {};
            geoapifyDetails = true;
          } else {
            geoapifyError = "Không tìm thấy dữ liệu details.";
          }
        } else {
          geoapifyError =
            geoData?.message ||
            `Geoapify HTTP ${response.status}`;
        }
      } catch (error) {
        geoapifyError = error.message;
      }
    }

    // 5. Lấy tên, địa chỉ và tọa độ.
    // Nếu Geoapify không nhận Place ID thì dùng dữ liệu Nearby.
    const name =
      p.name ||
      p.address_line1 ||
      inputName ||
      "Địa điểm";

    const address =
      p.formatted ||
      [p.address_line1, p.address_line2]
        .filter(Boolean)
        .join(", ") ||
      inputAddress ||
      "";

    const rawLat = p.lat ?? latParam;
    const rawLon = p.lon ?? lonParam;

    const lat =
      rawLat !== null && rawLat !== ""
        ? Number(rawLat)
        : NaN;

    const lon =
      rawLon !== null && rawLon !== ""
        ? Number(rawLon)
        : NaN;

    const validCoordinates =
      Number.isFinite(lat) &&
      Number.isFinite(lon) &&
      lat >= -90 &&
      lat <= 90 &&
      lon >= -180 &&
      lon <= 180;

    // 6. Tìm Wikidata khi có tọa độ.
    let wikidataInfo = null;


    if (validCoordinates) {
      try {
        wikidataInfo = await searchWikidataPlace(name, lat, lon);

        // DEBUG: Kiểm tra kết quả tìm kiếm Wikidata.
        console.log("SMARTBOOK WIKIDATA DEBUG:", {
          name,
          lat,
          lon,
          validCoordinates,
          wikidataMatched: Boolean(wikidataInfo),
          wikidataInfo
        });

      } catch (error) {
        console.warn("Smartbook V7 Wikidata:", error);
      }
    } else {
      console.log("SMARTBOOK WIKIDATA: Không có tọa độ hợp lệ.", {
        name,
        lat,
        lon
      });
    }


    // 7. Lấy nội dung Wikipedia từ Wikidata.
    let wikiData = null;
    let wikipedia = wikidataInfo?.wikipedia || null;

  
    if (wikidataInfo?.wikiTitle && wikidataInfo?.wikiLanguage) {
      try {
        wikiData = await smartbookV5GetWikipedia(
          wikidataInfo.wikiLanguage,
          wikidataInfo.wikiTitle
        );
      } catch (error) {
        console.warn("Smartbook V7 Wikipedia:", error);
      }
    }

    // DEBUG: Kiểm tra kết quả lấy bài Wikipedia.
    console.log("SMARTBOOK WIKIPEDIA DEBUG:", {
      wikidataId: wikidataInfo?.id || null,
      wikiLanguage: wikidataInfo?.wikiLanguage || null,
      wikiTitle: wikidataInfo?.wikiTitle || null,
      wikiData
    });


    // Nếu chưa có Wikipedia, thử liên kết trực tiếp Geoapify.
    if (!wikiData) {
      const wikiMedia = p.wiki_and_media || {};
      const directWiki =
        wikiMedia.wikipedia ||
        p.wikipedia ||
        null;

      if (directWiki) {
        try {
          const parsed = new URL(directWiki);

          const match = parsed.hostname.match(
            /^([a-z-]+)\.wikipedia\.org$/i
          );

          const title = decodeURIComponent(
            parsed.pathname.replace(/^\/wiki\//, "")
          ).replace(/_/g, " ");

          if (match && title) {
            wikiData = await smartbookV5GetWikipedia(
              match[1],
              title
            );

            if (wikiData) {
              wikipedia = wikiData.wikipedia;
            }
          }
        } catch (error) {
          console.warn("Smartbook V6 direct Wikipedia:", error);
        }
      }
    }

        // 8. Tổng hợp ảnh.
    // Chỉ sử dụng ảnh gắn trực tiếp với địa điểm hoặc thực thể Wikidata đã xác minh.
    const wikiMedia = p.wiki_and_media || {};

    const geoImage =
      typeof wikiMedia.image === "string"
        ? wikiMedia.image
        : typeof p.image === "string"
          ? p.image
          : null;

    const wikidataImage = wikidataInfo?.image || null;
    const wikipediaImage = wikiData?.image || null;

        const image =
      geoImage ||
      wikidataImage ||
      wikipediaImage ||
      null;

    let imageSource = null;

    if (geoImage) {
      imageSource = "Geoapify";
    } else if (wikidataImage) {
      imageSource = "Wikidata / Wikimedia Commons";
    } else if (wikipediaImage) {
      imageSource = "Wikipedia";
    }

    // Lấy thông tin tác giả và giấy phép nếu ảnh đến từ Wikidata P18.
    let imageAttribution = null;

    if (
      image &&
      image === wikidataImage &&
      wikidataInfo?.imageFile
    ) {
      imageAttribution = await smartbookV5GetCommonsAttribution(
        wikidataInfo.imageFile
      );
    }

    // 9. Tổng hợp mô tả.
    const description =
      p.description ||
      p.datasource?.raw?.description ||
      wikidataInfo?.description ||
      wikiData?.description ||
      wikiData?.extract ||
      null;

    // 10. Tổng hợp website.
    const website = smartbookV5ValidUrl(
      p.website ||
      p.heritage?.website ||
      p.datasource?.raw?.website ||
      wikidataInfo?.website ||
      null
    );

    // 11. Tạo hồ sơ địa điểm.
    const result = {
      success: true,
      provider: "Smartbook",
      version: "7",

      place: {
        id: placeId || null,
        name,
        address,

        lat: validCoordinates ? lat : null,
        lon: validCoordinates ? lon : null,

        categories: Array.isArray(p.categories)
          ? p.categories
          : [],

        website,

        phone:
          p.contact?.phone ||
          p.phone ||
          p.datasource?.raw?.phone ||
          null,

        openingHours:
          p.opening_hours ||
          p.datasource?.raw?.opening_hours ||
          null,

        description,
        image,
        imageSource,
        imageAttribution,

        wikipedia,
        wikidata: wikidataInfo?.id || null,

        dataSources: {
          geoapify: geoapifyDetails,
          wikidata: Boolean(wikidataInfo),
          wikipedia: Boolean(wikiData),
          commons: Boolean(imageAttribution)
        },

        fallback: !geoapifyDetails,
        geoapifyError
      }
    };

    // 12. Cache kết quả 6 giờ.
    const cacheResponse = new Response(
      JSON.stringify(result),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=21600"
        }
      }
    );

    try {
      await cache.put(cacheKey, cacheResponse);
    } catch (error) {
      console.warn("Smartbook V7 cache write:", error);
    }

    return jsonResponse(result, 200, {
      "X-Smartbook-Cache": "MISS",
      "X-Smartbook-Provider": "Smartbook",
      "X-Smartbook-Version": "7"
    });

  } catch (error) {
    console.error("Smartbook Place Details V7:", error);

    return jsonResponse({
      success: false,
      message: "Lỗi xử lý hồ sơ địa điểm.",
      error: error.message
    }, 502);
  }
}



// =========================================================
// ROUTING API - ĐI BỘ VÀ XE MÁY - NHIỀU ĐIỂM
// =========================================================

async function handleRoute(request, env) {
  try {
    // Kiểm tra API key.
    const apiKey = env.GEOAPIFY_API_KEY;

    if (!apiKey) {
      return jsonResponse({
        success: false,
        message: "Worker chưa cấu hình GEOAPIFY_API_KEY."
      }, 500);
    }

    // Đọc dữ liệu từ trình duyệt.
    let body;

    try {
      body = await request.json();
    } catch (_) {
      return jsonResponse({
        success: false,
        message: "Dữ liệu gửi lên không phải JSON hợp lệ."
      }, 400);
    }

    const mode = String(body.mode || "")
      .trim()
      .toLowerCase();

    // Chỉ cho phép đi bộ và xe máy.
    if (!["walk", "motorcycle"].includes(mode)) {
      return jsonResponse({
        success: false,
        message: "Phương tiện không được hỗ trợ."
      }, 400);
    }

    // Nhận danh sách điểm mới.
    // Đồng thời hỗ trợ định dạng cũ để không phá các client cũ.
    let points = Array.isArray(body.points)
      ? body.points
      : [
          body.origin || {},
          body.destination || {}
        ];

    if (points.length < 2 || points.length > 10) {
      return jsonResponse({
        success: false,
        message: "Hành trình cần từ 2 đến 10 địa điểm."
      }, 400);
    }

    // Kiểm tra và chuẩn hóa tọa độ.
    points = points.map((point) => ({
      lat: Number(point.lat),
      lon: Number(point.lon)
    }));

    const validCoordinates = points.every((point) =>
      Number.isFinite(point.lat) &&
      Number.isFinite(point.lon) &&
      Math.abs(point.lat) <= 90 &&
      Math.abs(point.lon) <= 180
    );

    if (!validCoordinates) {
      return jsonResponse({
        success: false,
        message: "Một hoặc nhiều tọa độ không hợp lệ."
      }, 400);
    }

    // Geoapify nhận danh sách waypoint theo thứ tự:
    // latitude,longitude|latitude,longitude|...
    const waypoints = points
      .map((point) => `${point.lat},${point.lon}`)
      .join("|");

    // Yêu cầu Geoapify trả về dữ liệu chỉ dẫn từng bước.
const params = new URLSearchParams({
  waypoints,
  mode,
  format: "geojson",
  details: "instruction_details",
  lang: "en",
  apiKey
});

    const routeUrl =
      `https://api.geoapify.com/v1/routing?${params.toString()}`;

    // Gọi Geoapify từ Worker.
    const response = await fetch(routeUrl, {
      method: "GET",
      headers: {
        Accept: "application/json"
      },
      signal: AbortSignal.timeout(20000)
    });

    let data;

    try {
      data = await response.json();
    } catch (_) {
      return jsonResponse({
        success: false,
        message: "Không đọc được phản hồi từ Geoapify."
      }, 502);
    }

    if (!response.ok) {
      console.error("Geoapify Routing API:", data);

      return jsonResponse({
        success: false,
        message:
          data.message ||
          data.error ||
          `Geoapify phản hồi lỗi (${response.status}).`
      }, 502);
    }

    // Kiểm tra tuyến đường.
    const feature = data.features?.[0];

    if (!feature || !feature.geometry) {
      return jsonResponse({
        success: false,
        message: "Không tìm được tuyến đường phù hợp."
      }, 404);
    }

    const properties = feature.properties || {};
    const geometry = feature.geometry;

    // Chuẩn hóa hình học tuyến đường.
    let coordinates = [];

    if (geometry.type === "LineString") {
      coordinates = geometry.coordinates || [];
    } else if (geometry.type === "MultiLineString") {
      coordinates = (geometry.coordinates || []).flat();
    }

    if (coordinates.length < 2) {
      return jsonResponse({
        success: false,
        message: "Tuyến đường không có dữ liệu hình học hợp lệ."
      }, 502);
    }

    // Khoảng cách tính bằng mét, thời gian tính bằng giây.
    const distance = Number(properties.distance);
    const duration = Number(properties.time);

    if (
      !Number.isFinite(distance) ||
      !Number.isFinite(duration) ||
      distance <= 0 ||
      duration <= 0
    ) {
      return jsonResponse({
        success: false,
        message: "Dữ liệu khoảng cách hoặc thời gian không hợp lệ."
      }, 502);
    }

    // =========================================================
// CHUẨN HÓA DỮ LIỆU HƯỚNG DẪN TỪ GEOAPIFY
// =========================================================

const legs = (properties.legs || []).map((leg) => {
  const steps = (leg.steps || []).map((step) => {
    const instruction = step.instruction || {};

    return {
      distance: Number(step.distance) || 0,
      duration: Number(step.time) || 0,

      fromIndex: step.from_index ?? null,
      toIndex: step.to_index ?? null,

      instruction: {
        text: instruction.text || "",
        type: instruction.type || "None",

        transition:
          instruction.transition_instruction || "",

        before:
          instruction.pre_transition_instruction || "",

        after:
          instruction.post_transition_instruction || "",

        streets: instruction.streets || [],
        exitRoadName: instruction.exitRoadName || [],
        exitTowards: instruction.exitTowards || [],
        exitNumber: instruction.exitNumber || [],
        roundaboutExit: instruction.roundabout_exit ?? null
      }
    };
  });

  return {
    distance: Number(leg.distance) || 0,
    duration: Number(leg.time) || 0,
    steps
  };
});

// Tạo danh sách bước chỉ đường xuyên suốt các chặng.
const allSteps = legs.flatMap((leg, legIndex) =>
  leg.steps.map((step, stepIndex) => ({
    ...step,
    legIndex,
    stepIndex
  }))
);

// Trả kết quả tương thích với Smartbook Map.
return jsonResponse({
  success: true,
  provider: "Geoapify",
  mode,
  pointCount: points.length,

  distance,
  duration,

  geometry: {
    type: "LineString",
    coordinates
  },

  legs,
  steps: allSteps
});

  } catch (error) {
    console.error("Lỗi handleRoute:", error);

    return jsonResponse({
      success: false,
      message:
        error.name === "TimeoutError"
          ? "Dịch vụ định tuyến quá thời gian chờ."
          : error.message || "Không thể tính tuyến đường."
    }, 500);
  }
}


/* ---------------------------------------------------------
   8. ROUTER CHÍNH
   --------------------------------------------------------- */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";

    if (origin && !MAP_ALLOWED_ORIGINS.has(origin)) {
      return new Response("Origin not allowed", { status: 403 });
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: mapCorsHeaders(request)
      });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return mapWithCors(jsonResponse({
        success: true,
        service: "Smartbook Map API",
        status: "running",
        version: "1.3.0",
        endpoints: ["/health", "/geocode", "/nearby", "/place-details", "/route"],
        nearbyServers: OVERPASS_SERVERS.length
      }), request);
    }

    const supportedRoute =
      (url.pathname === "/geocode" && request.method === "GET") ||
      (url.pathname === "/nearby" && request.method === "GET") ||
      (url.pathname === "/place-details" && request.method === "GET") ||
      (url.pathname === "/route" && request.method === "POST");

    if (!supportedRoute) {
      return mapWithCors(jsonResponse({
        success: false,
        message: "Không tìm thấy API endpoint hoặc method không được hỗ trợ."
      }, 404), request);
    }

    try {
      const auth = await authorizeMapRequest(request, env);
      if (!auth.ok) {
        return mapWithCors(auth.response, request);
      }

      const rateLimit = await enforceMapRateLimit(auth.uid, env);
      if (!rateLimit.allowed) {
        return mapWithCors(rateLimit.response, request);
      }

      let response;
      if (url.pathname === "/geocode") {
        response = await handleGeocode(url);
      } else if (url.pathname === "/nearby") {
        response = await handleNearby(url, env);
      } else if (url.pathname === "/place-details") {
        response = await handlePlaceDetails(url, env);
      } else {
        response = await handleRoute(request, env);
      }

      return mapWithCors(response, request);
    } catch (error) {
      console.error("Smartbook Map API Error:", error?.stack || error?.message || error);
      return mapWithCors(jsonResponse({
        success: false,
        message: "Đã xảy ra lỗi trong dịch vụ bản đồ."
      }, 500), request);
    }
  }
};
