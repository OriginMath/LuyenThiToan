/* =========================================================================
   ORIGIN MATH — NỀN TẢNG LUYỆN ĐỀ & KHẢO THÍ TOÁN THPT (BẢN CHUẨN ĐỒNG BỘ)
========================================================================= */

const FIREBASE_CONFIG = {
  apiKey: "AIzaSyBOGnv9CmBIb0pPiuqcVrkGTBfLgQoTe7A",
  authDomain: "originmath-f21ee.firebaseapp.com",
  projectId: "originmath-f21ee",
  storageBucket: "originmath-f21ee.firebasestorage.app",
  messagingSenderId: "296268361170",
  appId: "1:296268361170:web:9ef3384348b7655472ec0b"
};

const _OM_VAULT = Object.freeze({
  s1: "9f4c2a8e7b1d6053c8a1f3e2d4b79016",
  s2: "3e7b91d4a0c582f6e1b37d9a4c2058ef",
  it: 5000,
  u: "09dc63e6c6349838336609a3ea8c629c336b90ab5bf0da18d6bd5fc611767bf3",
  p: "7fff9412eb83e0118f96e7ad2045b5eaf8dcb9719fe73f80262c1c241da0a725"
});

const ACCENT_HEX = {
  indigo: ["#4f46e5", "#0ea5e9"],
  emerald: ["#059669", "#14b8a6"],
  sky: ["#0284c7", "#38bdf8"],
  pink: ["#ec4899", "#f472b6"],
  rose: ["#e11d48", "#fb7185"],
  amber: ["#d97706", "#fbbf24"],
  violet: ["#7c3aed", "#c084fc"]
};

const USERNAME_REGEX = /^[a-z0-9_]{4,24}$/;
const syncChannel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("origin_math_v8_realtime") : null;

// ---------------- MÃ HÓA PBKDF2-HMAC-SHA256 ----------------
const CryptoEngine = (() => {
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  function toBytes(str) { return new TextEncoder().encode(str); }
  function sha256Bytes(msg) {
    const l = msg.length, bitLen = l * 8;
    const padLen = ((l + 9 + 63) >> 6) << 6;
    const b = new Uint8Array(padLen);
    b.set(msg); b[l] = 0x80;
    const dv = new DataView(b.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    const w = new Uint32Array(64);
    for (let i = 0; i < padLen; i += 64) {
      for (let j = 0; j < 16; j++) w[j] = dv.getUint32(i + j * 4, false);
      for (let j = 16; j < 64; j++) {
        const s0 = ((w[j-15]>>>7)|(w[j-15]<<25)) ^ ((w[j-15]>>>18)|(w[j-15]<<14)) ^ (w[j-15]>>>3);
        const s1 = ((w[j-2]>>>17)|(w[j-2]<<15)) ^ ((w[j-2]>>>19)|(w[j-2]<<13)) ^ (w[j-2]>>>10);
        w[j] = (w[j-16] + s0 + w[j-7] + s1) >>> 0;
      }
      let a=h0,bb=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let j = 0; j < 64; j++) {
        const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[j] + w[j]) >>> 0;
        const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
        const maj = (a & bb) ^ (a & c) ^ (bb & c);
        const t2 = (S0 + maj) >>> 0;
        h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=bb; bb=a; a=(t1+t2)>>>0;
      }
      h0=(h0+a)>>>0; h1=(h1+bb)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
      h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
    }
    const out = new Uint8Array(32), odv = new DataView(out.buffer);
    [h0,h1,h2,h3,h4,h5,h6,h7].forEach((v, idx) => odv.setUint32(idx * 4, v, false));
    return out;
  }
  function hmacSha256(keyBytes, dataBytes) {
    const k = new Uint8Array(64);
    k.set(keyBytes.length > 64 ? sha256Bytes(keyBytes) : keyBytes);
    const oPad = new Uint8Array(64), iPad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) { oPad[i] = k[i] ^ 0x5c; iPad[i] = k[i] ^ 0x36; }
    const inner = new Uint8Array(64 + dataBytes.length);
    inner.set(iPad); inner.set(dataBytes, 64);
    const ih = sha256Bytes(inner);
    const outer = new Uint8Array(96);
    outer.set(oPad); outer.set(ih, 64);
    return sha256Bytes(outer);
  }
  function toHex(bytes) { return Array.from(bytes).map(x => x.toString(16).padStart(2, "0")).join(""); }
  function pbkdf2HexSync(secret, salt, iterations = 5000) {
    const pwd = toBytes(secret), s = toBytes(salt);
    const block = new Uint8Array(s.length + 4);
    block.set(s); block[s.length + 3] = 1;
    let u = hmacSha256(pwd, block);
    const acc = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256(pwd, u);
      for (let j = 0; j < 32; j++) acc[j] ^= u[j];
    }
    return toHex(acc);
  }
  async function pbkdf2Hex(secret, salt, iterations = 5000) {
    if (typeof crypto !== "undefined" && crypto.subtle) {
      try {
        const key = await crypto.subtle.importKey("raw", toBytes(secret), "PBKDF2", false, ["deriveBits"]);
        const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: toBytes(salt), iterations, hash: "SHA-256" }, key, 256);
        return toHex(new Uint8Array(bits));
      } catch (_) {}
    }
    return pbkdf2HexSync(secret, salt, iterations);
  }
  function constantTimeEq(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }
  return { pbkdf2Hex, constantTimeEq };
})();

// ---------------- BẢO VỆ CHỐNG XEM MÃ NGUỒN (F12, CTRL+U, CTRL+SHIFT+I/J/C, CHUỘT PHẢI, VIEW-SOURCE) TOÀN TRANG ----------------
(function initAntiSourceProtection() {
  document.addEventListener("contextmenu", (e) => {
    const isEditable = ["INPUT", "TEXTAREA"].includes(e.target.tagName) || e.target.isContentEditable;
    if (!isEditable) e.preventDefault();
  }, true);

  document.addEventListener("keydown", (e) => {
    const k = (e.key || "").toUpperCase();
    const code = (e.code || "").toUpperCase();
    const ctrl = e.ctrlKey || e.metaKey;

    const isDevToolsShortcut =
      k === "F12" || code === "F12" || e.keyCode === 123 ||
      (ctrl && e.shiftKey && ["I", "J", "C", "K", "M", "E"].includes(k)) ||
      (ctrl && ["U", "S", "P"].includes(k)) ||
      (e.metaKey && e.altKey && ["I", "J", "C", "U"].includes(k));

    if (isDevToolsShortcut) {
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      if (state.examSession.active) {
        recordExamViolation("Phát hiện phím tắt bị cấm trong phòng thi (" + k + ").");
      } else {
        showToast("Tính năng xem mã nguồn & công cụ kiểm tra phần tử đã bị khóa.", "warn");
      }
      return false;
    }

    if (state.examSession.active) {
      if ((ctrl && ["C", "V", "X", "A", "F", "H", "R"].includes(k)) || k === "F11" || k === "F5" || k === "ESCAPE") {
        e.preventDefault();
        e.stopPropagation();
        recordExamViolation("Phát hiện thao tác phím cấm trong phòng thi (" + k + ").");
      }
    }
  }, true);

  // Chống bôi đen, sao chép, kéo thả câu hỏi trong Luyện đề, Khảo thí và Xem lại
  const isProtectedQuestionZone = (target) => {
    if (!target || !target.closest) return false;
    const isEditable = ["INPUT", "TEXTAREA"].includes(target.tagName) || target.isContentEditable;
    if (isEditable) return false;
    return !!(
      target.closest("#practice-overlay") ||
      target.closest("#exam-modal") ||
      target.closest("#exam-review-overlay") ||
      target.closest(".q-content") ||
      target.closest(".options-grid") ||
      target.closest(".tf-row")
    );
  };

  ["copy", "cut", "selectstart", "dragstart"].forEach((evtName) => {
    document.addEventListener(evtName, (e) => {
      if (isProtectedQuestionZone(e.target)) {
        e.preventDefault();
        if (evtName === "copy" || evtName === "cut") {
          showToast("Không được phép sao chép nội dung câu hỏi!", "warn");
        }
      }
    }, true);
  });

  document.addEventListener("keydown", (e) => {
    const k = (e.key || "").toUpperCase();
    const ctrl = e.ctrlKey || e.metaKey;
    if (ctrl && ["C", "X", "A"].includes(k)) {
      const isEditable = ["INPUT", "TEXTAREA"].includes(e.target.tagName) || e.target.isContentEditable;
      if (!isEditable && (state.pracSession.active || state.examSession.active || state.reviewSession.active)) {
        e.preventDefault();
        e.stopPropagation();
        if (k === "C" || k === "X") showToast("Tính năng sao chép câu hỏi đã bị khóa!", "warn");
      }
    }
  }, true);

  // Phát hiện mở DevTools thông qua kích thước cửa sổ (chỉ áp dụng trên máy tính, tránh lỗi bàn phím ảo trên điện thoại)
  setInterval(() => {
    const ses = state.examSession;
    if (!ses.active || ses.submitting || ses.disqualified || ses.lockedWarning || ses.isMobile) return;
    if (ses.startedAt && Date.now() - ses.startedAt < 2500) return;
    const widthDiff = window.outerWidth - window.innerWidth > 200;
    const heightDiff = window.outerHeight - window.innerHeight > 200;
    if (widthDiff || heightDiff) {
      recordExamViolation("Phát hiện mở công cụ trình duyệt / thu hẹp cửa sổ khi đang thi.");
    }
  }, 1500);
})();

function getDefaultAvatar(gender = "Nam") {
  const isFemale = gender === "Nữ";
  const bg = isFemale ? "%23ec4899" : "%234f46e5";
  const hair = isFemale ? "%23312e81" : "%231e293b";
  const svg = isFemale
    ? `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='50' fill='${bg}'/><circle cx='50' cy='42' r='22' fill='${hair}'/><circle cx='50' cy='40' r='16' fill='%23fde68a'/><path d='M24 88 C24 64 76 64 76 88' fill='%23ffffff'/></svg>`
    : `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='50' fill='${bg}'/><path d='M32 34 C34 18 66 18 68 34' fill='${hair}'/><circle cx='50' cy='40' r='16' fill='%23fde68a'/><path d='M24 88 C24 64 76 64 76 88' fill='%23ffffff'/></svg>`;
  return `data:image/svg+xml;utf8,${svg}`;
}

const DEFAULT_SETS = [];
let fbAuth = null, fbDb = null, isFirebaseLive = false;

const DEFAULT_PREFS = {
  dark: false, accent: "indigo", bg: "grid", customBg: "", blur: 14,
  sound: true, marqueeOn: false, marqueeText: "ORIGIN MATH",
  marqueeOpacity: 7, collapsed: false, holidayAuto: true, holidayPreview: "auto"
};

const state = {
  user: JSON.parse(localStorage.getItem("om_v8_user") || "null"),
  usersMap: JSON.parse(localStorage.getItem("om_v8_users_map") || "{}"),
  sets: JSON.parse(localStorage.getItem("om_v8_sets") || "null") || DEFAULT_SETS,
  submissions: JSON.parse(localStorage.getItem("om_v8_subs") || "[]"),
  participants: JSON.parse(localStorage.getItem("om_v8_parts") || "[]"),
  notifications: JSON.parse(localStorage.getItem("om_v8_notifs") || "[]"),
  classesMap: JSON.parse(localStorage.getItem("om_v8_classes_map") || "{\"10\":[],\"11\":[],\"12\":[],\"THPTQG\":[],\"HSG\":[]}"),
  prefs: { ...DEFAULT_PREFS, ...JSON.parse(localStorage.getItem("om_v8_prefs") || "{}") },
  parsedWordQuestions: [],
  parsedEssayHTML: "",
  lastFocusedEditor: null,
  authMode: "login",
  activeHoliday: null,
  pracSession: {
    active: false, set: null, questions: [], idx: 0, answers: {},
    scores: {}, qTimes: {}, timeLeft: 0, timerId: null,
    submitted: false, isRetryWrong: false,
    solutionUnlocked: false, unlockReason: ""
  },
  examSession: {
    active: false, set: null, questions: [], answers: {}, flags: {},
    activeIdx: 0, qTimes: {}, timeLeft: 0, timerId: null,
    violations: [], submitting: false, disqualified: false
  },
  reviewSession: {
    active: false, sub: null, idx: 0
  }
};

function reloadStateFromStorage() {
  state.usersMap = JSON.parse(localStorage.getItem("om_v8_users_map") || "{}");
  state.sets = JSON.parse(localStorage.getItem("om_v8_sets") || "[]");
  state.submissions = JSON.parse(localStorage.getItem("om_v8_subs") || "[]");
  state.participants = JSON.parse(localStorage.getItem("om_v8_parts") || "[]");
  state.notifications = JSON.parse(localStorage.getItem("om_v8_notifs") || "[]");
  state.classesMap = JSON.parse(localStorage.getItem("om_v8_classes_map") || "{\"10\":[],\"11\":[],\"12\":[],\"THPTQG\":[],\"HSG\":[]}");

  if (state.user) {
    if (!state.usersMap[state.user.uid] && state.user.uid !== "admin-root") {
      state.user = null;
      localStorage.removeItem("om_v8_user");
    } else if (state.usersMap[state.user.uid]) {
      state.user = { ...state.user, ...state.usersMap[state.user.uid] };
      localStorage.setItem("om_v8_user", JSON.stringify(state.user));
    }
    renderUserUI();
  }
  refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
  updateNotificationBadge();
}

// ---------------- HỖ TRỢ LƯU ĐỀ LỚN (45–200+ CÂU, NHIỀU ẢNH): NÉN DEFLATE + CẮT LÁT 280KB + FALLBACK ----------------
const examQuestionsCache = {};

function getJsonByteSize(obj) {
  try {
    return new Blob([JSON.stringify(obj)]).size;
  } catch (_) {
    return JSON.stringify(obj || "").length * 2;
  }
}

function stripUndefinedDeep(val) {
  return JSON.parse(JSON.stringify(val === undefined ? null : val));
}

function compressDataUrlImage(dataUrl, maxDim = 760, quality = 0.72) {
  return new Promise((resolve) => {
    if (!dataUrl || typeof dataUrl !== "string" || !dataUrl.startsWith("data:image/")) return resolve(dataUrl);
    if (dataUrl.length < 22000) return resolve(dataUrl);
    const img = new Image();
    img.onload = () => {
      try {
        const scale = Math.min(1, maxDim / Math.max(img.width || 1, img.height || 1));
        const c = document.createElement("canvas");
        c.width = Math.max(1, Math.round(img.width * scale));
        c.height = Math.max(1, Math.round(img.height * scale));
        const ctx = c.getContext("2d");
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0, 0, c.width, c.height);
        ctx.drawImage(img, 0, 0, c.width, c.height);
        const compressed = c.toDataURL("image/jpeg", quality);
        resolve(compressed.length < dataUrl.length ? compressed : dataUrl);
      } catch (_) {
        resolve(dataUrl);
      }
    };
    img.onerror = () => resolve(dataUrl);
    img.src = dataUrl;
  });
}

async function optimizeHtmlImages(html) {
  if (!html || typeof html !== "string" || !html.includes("data:image/")) return html || "";
  const regex = /src="(data:image\/[^"]+)"/gi;
  const matches = [...html.matchAll(regex)];
  if (!matches.length) return html;
  let out = html;
  const doneMap = new Map();
  for (const m of matches) {
    const raw = m[1];
    if (raw.length < 30000 || doneMap.has(raw)) continue;
    const comp = await compressDataUrlImage(raw, 760, 0.72);
    doneMap.set(raw, comp);
  }
  doneMap.forEach((comp, raw) => {
    if (comp !== raw) out = out.split(raw).join(comp);
  });
  return out;
}

async function optimizeExamContentImages(questions, essayHTML) {
  const optQs = [];
  for (const q of (questions || [])) {
    const nq = { ...q };
    if (nq.text) nq.text = await optimizeHtmlImages(nq.text);
    if (nq.solution) nq.solution = await optimizeHtmlImages(nq.solution);
    if (Array.isArray(nq.options)) {
      nq.options = await Promise.all(nq.options.map(o => optimizeHtmlImages(o)));
    }
    if (Array.isArray(nq.statements)) {
      nq.statements = await Promise.all(nq.statements.map(async st => ({ ...st, text: await optimizeHtmlImages(st.text) })));
    }
    optQs.push(nq);
  }
  const optEssay = await optimizeHtmlImages(essayHTML || "");
  return { questions: optQs, essayHTML: optEssay };
}

async function compressPayloadToString(dataObj) {
  const jsonStr = JSON.stringify(dataObj);
  if (typeof JSZip !== "undefined") {
    try {
      const zip = new JSZip();
      zip.file("d.json", jsonStr);
      const b64 = await zip.generateAsync({
        type: "base64",
        compression: "DEFLATE",
        compressionOptions: { level: 6 }
      });
      return "ZIP:" + b64;
    } catch (_) {}
  }
  return "RAW:" + jsonStr;
}

async function decompressStringToPayload(str) {
  if (!str || typeof str !== "string") return null;
  if (str.startsWith("ZIP:")) {
    const zip = await JSZip.loadAsync(str.slice(4), { base64: true });
    const txt = await zip.file("d.json").async("string");
    return JSON.parse(txt);
  }
  if (str.startsWith("RAW:")) {
    return JSON.parse(str.slice(4));
  }
  return JSON.parse(str);
}

function hydrateSetFromCache(s) {
  if (!s || !s.id) return s;
  const cached = examQuestionsCache[s.id];
  if ((s.isChunked || s.isCompressed) && (!s.questions || !s.questions.length) && cached) {
    return {
      ...s,
      questions: cached.questions || [],
      essayHTML: cached.essayHTML !== undefined ? cached.essayHTML : (s.essayHTML || "")
    };
  }
  return s;
}

function toStorableLocalSets(setsArr) {
  return (setsArr || []).map(s => {
    if (s.isChunked || s.isCompressed) {
      return { ...s, questions: [], essayHTML: "", compressedPayload: "" };
    }
    return s;
  });
}

async function writeDocWithRetry(docRef, data, retries = 2) {
  const clean = stripUndefinedDeep(data);
  let lastErr = null;
  for (let i = 0; i <= retries; i++) {
    try {
      await docRef.set(clean);
      return;
    } catch (err) {
      lastErr = err;
      const code = String(err?.code || "").toLowerCase();
      if (code.includes("permission-denied") || code.includes("invalid-argument")) throw err;
      await new Promise(r => setTimeout(r, 600 * (i + 1)));
    }
  }
  throw lastErr;
}

async function saveExamToCloud(obj) {
  const rawQs = Array.isArray(obj.questions) ? obj.questions : [];
  const rawEssay = obj.essayHTML || "";

  // 1. Nén toàn bộ ảnh nặng bên trong đề trước khi đóng gói
  const opt = await optimizeExamContentImages(rawQs, rawEssay);
  obj.questions = opt.questions;
  obj.essayHTML = opt.essayHTML;
  obj.questionCount = opt.questions.length;
  obj.hasEssay = !!(opt.essayHTML && opt.essayHTML.trim()) || opt.questions.some(q => q.part === 4);
  obj.hasSolution = opt.questions.some(q => q.solution && q.solution.trim());

  examQuestionsCache[obj.id] = { questions: opt.questions, essayHTML: opt.essayHTML };

  if (!isFirebaseLive || !fbDb) return;

  const docRef = fbDb.collection("exams").doc(obj.id);
  const fullSize = getJsonByteSize(obj);

  // 2. Nếu đề nhỏ (< 500KB), lưu trực tiếp trong 1 document duy nhất
  if (fullSize <= 500000) {
    obj.isChunked = false;
    obj.isCompressed = false;
    obj.sliceCount = 0;
    obj.sliceStorage = "none";
    await writeDocWithRetry(docRef, obj);
    return;
  }

  // 3. Nén DEFLATE toàn bộ câu hỏi + tự luận thành 1 chuỗi gọn nhẹ
  const payloadStr = await compressPayloadToString({
    questions: opt.questions,
    essayHTML: opt.essayHTML
  });

  // Nếu sau khi nén gọn <= 520KB -> Lưu gọn trong chính document exams/{id} (chỉ 1 lần ghi, không cần subcollection!)
  if (payloadStr.length <= 520000) {
    obj.isChunked = false;
    obj.isCompressed = true;
    obj.sliceCount = 0;
    obj.sliceStorage = "inline";
    const inlineDoc = {
      ...obj,
      questions: [],
      essayHTML: "",
      compressedPayload: payloadStr
    };
    await writeDocWithRetry(docRef, inlineDoc);
    return;
  }

  // 4. Nếu sau khi nén vẫn > 520KB -> Cắt lát đúng 280KB/lát (an toàn tuyệt đối dưới mức 1MB của Firestore)
  const SLICE_SIZE = 280000;
  const slices = [];
  for (let pos = 0; pos < payloadStr.length; pos += SLICE_SIZE) {
    slices.push(payloadStr.slice(pos, pos + SLICE_SIZE));
  }

  // Thử lưu vào subcollection exams/{id}/chunks trước; nếu Firestore Rules chặn subcollection -> tự chuyển sang lưu ngay trong collection exams (isSliceDoc: true)
  let sliceStorage = "sub";
  try {
    for (let i = 0; i < slices.length; i++) {
      await writeDocWithRetry(docRef.collection("chunks").doc("slice_" + i), {
        sliceIndex: i,
        data: slices[i]
      });
    }
  } catch (subErr) {
    console.warn("Subcollection chunks blocked/failed, switching to top-level exams slices:", subErr);
    sliceStorage = "top";
    for (let i = 0; i < slices.length; i++) {
      await writeDocWithRetry(fbDb.collection("exams").doc(`${obj.id}__slice_${i}`), {
        isSliceDoc: true,
        parentExamId: obj.id,
        sliceIndex: i,
        data: slices[i]
      });
    }
  }

  obj.isChunked = true;
  obj.isCompressed = true;
  obj.sliceCount = slices.length;
  obj.sliceStorage = sliceStorage;

  const metaDoc = {
    ...obj,
    questions: [],
    essayHTML: "",
    compressedPayload: ""
  };
  await writeDocWithRetry(docRef, metaDoc);
}

async function ensureExamQuestionsLoaded(set) {
  if (!set) return false;
  if (set.questions && set.questions.length > 0 && !set.essayChunked) {
    return true;
  }

  const cached = examQuestionsCache[set.id];
  if (cached && cached.questions && cached.questions.length > 0) {
    set.questions = cached.questions;
    set.essayHTML = cached.essayHTML || "";
    return true;
  }

  // Trường hợp nén inline ngay trong doc chính (không cần gọi thêm mạng)
  if (set.isCompressed && set.compressedPayload) {
    try {
      const parsed = await decompressStringToPayload(set.compressedPayload);
      if (parsed) {
        set.questions = parsed.questions || [];
        set.essayHTML = parsed.essayHTML || "";
        examQuestionsCache[set.id] = { questions: set.questions, essayHTML: set.essayHTML };
        return set.questions.length > 0 || !!(set.essayHTML && set.essayHTML.trim());
      }
    } catch (err) {
      console.error("Inline decompress error:", err);
    }
  }

  if (!set.isChunked && !set.isCompressed) return true;

  if (!isFirebaseLive || !fbDb) {
    showToast("Không thể tải nội dung đề lớn khi chưa kết nối mạng/Cloud.", "error");
    return false;
  }

  try {
    showToast("Đang tải đầy đủ câu hỏi của đề...", "info");

    // 1. Trường hợp v28 cắt lát nén DEFLATE (lưu ở subcollection hoặc top-level fallback)
    if (set.isCompressed && set.sliceCount > 0) {
      const parts = [];
      if (set.sliceStorage === "top") {
        for (let i = 0; i < set.sliceCount; i++) {
          const d = await fbDb.collection("exams").doc(`${set.id}__slice_${i}`).get();
          if (d.exists && d.data()?.data) parts.push(d.data().data);
        }
      } else {
        const snap = await fbDb.collection("exams").doc(set.id).collection("chunks").get();
        const rows = snap.docs
          .map(d => d.data() || {})
          .filter(x => typeof x.data === "string")
          .sort((a, b) => Number(a.sliceIndex || 0) - Number(b.sliceIndex || 0));
        rows.forEach(r => parts.push(r.data));
      }
      const joined = parts.join("");
      const parsed = await decompressStringToPayload(joined);
      if (parsed) {
        set.questions = parsed.questions || [];
        set.essayHTML = parsed.essayHTML || "";
        examQuestionsCache[set.id] = { questions: set.questions, essayHTML: set.essayHTML };
        return set.questions.length > 0 || !!(set.essayHTML && set.essayHTML.trim());
      }
    }

    // 2. Tương thích ngược với định dạng chunk cũ (v27)
    const snap = await fbDb.collection("exams").doc(set.id).collection("chunks").get();
    const qChunks = [];
    let loadedEssay = set.essayHTML || "";
    snap.docs.forEach(d => {
      const data = d.data() || {};
      if (data.isEssay) {
        loadedEssay = data.essayHTML || "";
      } else if (Array.isArray(data.questions)) {
        qChunks.push({ idx: Number(data.chunkIndex || 0), questions: data.questions });
      }
    });
    qChunks.sort((a, b) => a.idx - b.idx);
    const mergedQs = qChunks.flatMap(c => c.questions);
    set.questions = mergedQs;
    set.essayHTML = loadedEssay;
    examQuestionsCache[set.id] = { questions: mergedQs, essayHTML: loadedEssay };
    return mergedQs.length > 0 || !!(loadedEssay && loadedEssay.trim());
  } catch (err) {
    console.error("ensureExamQuestionsLoaded error:", err);
    showToast("Lỗi tải dữ liệu đề từ Cloud: " + (err.message || err), "error");
    return false;
  }
}

async function deleteExamChunksFromCloud(setId) {
  if (!isFirebaseLive || !fbDb) return;
  try {
    const snap = await fbDb.collection("exams").doc(setId).collection("chunks").get();
    if (!snap.empty) {
      const batch = fbDb.batch();
      snap.docs.forEach(d => batch.delete(d.ref));
      await batch.commit();
    }
  } catch (_) {}
  try {
    const topSnap = await fbDb.collection("exams").where("parentExamId", "==", setId).get();
    if (!topSnap.empty) {
      const batch = fbDb.batch();
      topSnap.docs.forEach(d => batch.delete(d.ref));
      await batch.commit();
    }
  } catch (_) {}
  delete examQuestionsCache[setId];
}

function buildSafeCloudSubmission(sub) {
  if (getJsonByteSize(sub) <= 720000) return stripUndefinedDeep(sub);
  const slimDetails = (sub.details || []).map(d => {
    const q = d.q || {};
    const stripImgs = (h) => String(h || "").replace(/<img[^>]*src="data:image\/[^"]*"[^>]*>/gi, "[Hình ảnh đề bài]");
    return {
      ...d,
      q: {
        ...q,
        text: stripImgs(q.text),
        solution: stripImgs(q.solution),
        options: Array.isArray(q.options) ? q.options.map(stripImgs) : q.options,
        statements: Array.isArray(q.statements) ? q.statements.map(st => ({ ...st, text: stripImgs(st.text) })) : q.statements
      }
    };
  });
  return stripUndefinedDeep({ ...sub, strippedImages: true, details: slimDetails });
}

function saveAndBroadcast(type = "sync") {
  try {
    if (state.user) localStorage.setItem("om_v8_user", JSON.stringify(state.user));
    else localStorage.removeItem("om_v8_user");
    localStorage.setItem("om_v8_users_map", JSON.stringify(state.usersMap));
    const storableSets = toStorableLocalSets(state.sets);
    localStorage.setItem("om_v8_sets", JSON.stringify(storableSets));
    localStorage.setItem("om_v8_subs", JSON.stringify(state.submissions));
    localStorage.setItem("om_v8_parts", JSON.stringify(state.participants));
    localStorage.setItem("om_v8_notifs", JSON.stringify(state.notifications));
    localStorage.setItem("om_v8_classes_map", JSON.stringify(state.classesMap));
    localStorage.setItem("om_v8_prefs", JSON.stringify(state.prefs));
  } catch (err) {
    console.warn("Storage warning:", err);
  }
  if (isFirebaseLive && fbDb && ["class_create", "class_student_add", "class_student_rm", "class_delete", "teacher_class"].includes(type)) {
    fbDb.collection("systemState").doc("classes").set({ classesMap: state.classesMap, updatedAt: Date.now() }, { merge: true }).catch(() => {});
  }
  if (syncChannel) syncChannel.postMessage({ type, ts: Date.now() });
}

// Đồng bộ tức thì qua cả BroadcastChannel lẫn sự kiện storage (đa tab / đa cửa sổ)
if (syncChannel) {
  syncChannel.onmessage = () => reloadStateFromStorage();
}
window.addEventListener("storage", (e) => {
  if (e.key && e.key.startsWith("om_v8_") && e.key !== "om_v8_active_view") reloadStateFromStorage();
});

function initFirebase() {
  const configured = FIREBASE_CONFIG.apiKey && FIREBASE_CONFIG.apiKey !== "YOUR_API_KEY";
  const statusEl = document.getElementById("sync-status-text");
  const statusPill = document.getElementById("sync-status-pill");
  if (!configured || typeof firebase === "undefined") {
    if (statusEl) statusEl.textContent = "Chưa kết nối Cloud";
    if (statusPill) statusPill.classList.remove("live");
    return;
  }
  try {
    if (!firebase.apps.length) firebase.initializeApp(FIREBASE_CONFIG);
    fbAuth = firebase.auth();
    fbDb = firebase.firestore();
    try {
      fbDb.settings({ experimentalForceLongPolling: true, merge: true });
    } catch (_) {}
    isFirebaseLive = true;
    if (statusEl) statusEl.textContent = "Cloud Realtime";
    if (statusPill) statusPill.classList.add("live");
    fbAuth.setPersistence(firebase.auth.Auth.Persistence.LOCAL).catch(() => {});

    fbDb.collection("users").onSnapshot((snap) => {
      const nextMap = {};
      snap.docs.forEach(d => { nextMap[d.id] = { uid: d.id, ...d.data() }; });
      if (state.usersMap["admin-root"] && !nextMap["admin-root"]) {
        nextMap["admin-root"] = state.usersMap["admin-root"];
      }
      state.usersMap = nextMap;
      try { localStorage.setItem("om_v8_users_map", JSON.stringify(state.usersMap)); } catch (_) {}
      if (state.user && state.user.uid !== "admin-root" && !state.usersMap[state.user.uid]) {
        state.user = null;
        localStorage.removeItem("om_v8_user");
        renderUserUI();
      } else if (state.user && state.usersMap[state.user.uid]) {
        state.user = { ...state.user, ...state.usersMap[state.user.uid] };
        localStorage.setItem("om_v8_user", JSON.stringify(state.user));
        renderUserUI();
      }
      refreshAllViews();
    }, (err) => console.warn("Users sync error:", err));

    fbDb.collection("exams").onSnapshot((snap) => {
      state.sets = snap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .filter(d => !d.isSliceDoc)
        .map(hydrateSetFromCache)
        .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      try {
        localStorage.setItem("om_v8_sets", JSON.stringify(toStorableLocalSets(state.sets)));
      } catch (_) {}
      refreshAllViews();
    }, (err) => console.warn("Exams sync error:", err));

    fbDb.collection("submissions").onSnapshot((snap) => {
      state.submissions = snap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .sort((a, b) => (b.submittedAt || 0) - (a.submittedAt || 0));
      try { localStorage.setItem("om_v8_subs", JSON.stringify(state.submissions)); } catch (_) {}
      refreshAllViews();
    }, (err) => console.warn("Submissions sync error:", err));

    fbDb.collection("participants").onSnapshot((snap) => {
      state.participants = snap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
      try { localStorage.setItem("om_v8_parts", JSON.stringify(state.participants)); } catch (_) {}
      renderMonitorTable();
    }, (err) => console.warn("Participants sync error:", err));

    fbDb.collection("systemState").doc("classes").onSnapshot((doc) => {
      if (doc.exists && doc.data()?.classesMap) {
        state.classesMap = doc.data().classesMap;
        try { localStorage.setItem("om_v8_classes_map", JSON.stringify(state.classesMap)); } catch (_) {}
        renderClassManagerUI();
        renderAccountsTable();
        populateTargetClassDropdown();
      }
    }, (err) => console.warn("Classes sync error:", err));

    fbDb.collection("notifications").onSnapshot((snap) => {
      state.notifications = snap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0))
        .slice(0, 120);
      try { localStorage.setItem("om_v8_notifs", JSON.stringify(state.notifications)); } catch (_) {}
      updateNotificationBadge();
      renderStudioNotifyTab();
    }, (err) => console.warn("Notifications sync error:", err));

    fbAuth.onAuthStateChanged(async (fbUser) => {
      if (!fbUser) {
        if (state.user && state.user.uid !== "admin-root" && !state.usersMap[state.user.uid]) {
          state.user = null;
          localStorage.removeItem("om_v8_user");
          renderUserUI();
        }
        return;
      }
      const doc = await fbDb.collection("users").doc(fbUser.uid).get().catch(() => null);
      if (!doc || !doc.exists) return;
      const data = doc.data();
      state.user = {
        uid: fbUser.uid,
        name: data.name || fbUser.email.split("@")[0],
        username: data.username || fbUser.email.split("@")[0],
        grade: data.grade || "12",
        gender: data.gender || "Nam",
        dob: data.dob || "",
        role: data.role || "student",
        grantedTracks: data.grantedTracks || [],
        avatar: data.avatar || getDefaultAvatar(data.gender || "Nam")
      };
      if (data.prefs) { state.prefs = { ...state.prefs, ...data.prefs }; applyPreferences(); }
      localStorage.setItem("om_v8_user", JSON.stringify(state.user));
      renderUserUI();
      refreshAllViews();
    });
  } catch (e) {
    console.error("Firebase init error:", e);
    if (statusEl) statusEl.textContent = "Lỗi kết nối Cloud";
    if (statusPill) statusPill.classList.remove("live");
  }
}


async function forceCloudSyncNow(showFeedback = false) {
  if (!isFirebaseLive || !fbDb) {
    if (showFeedback) showToast("Chưa kết nối Firebase Cloud (kiểm tra lại FIREBASE_CONFIG trong app.js).", "warn");
    return;
  }
  const getOpts = { source: "server" };
  try {
    const [uSnap, eSnap, sSnap, pSnap, nSnap, cDoc] = await Promise.all([
      fbDb.collection("users").get(getOpts).catch(() => fbDb.collection("users").get()),
      fbDb.collection("exams").get(getOpts).catch(() => fbDb.collection("exams").get()),
      fbDb.collection("submissions").get(getOpts).catch(() => fbDb.collection("submissions").get()),
      fbDb.collection("participants").get(getOpts).catch(() => fbDb.collection("participants").get()),
      fbDb.collection("notifications").get(getOpts).catch(() => fbDb.collection("notifications").get()),
      fbDb.collection("systemState").doc("classes").get(getOpts).catch(() => fbDb.collection("systemState").doc("classes").get())
    ]);

    if (uSnap) {
      const nextMap = {};
      uSnap.docs.forEach(d => { nextMap[d.id] = { uid: d.id, ...d.data() }; });
      if (state.usersMap["admin-root"] && !nextMap["admin-root"]) nextMap["admin-root"] = state.usersMap["admin-root"];
      state.usersMap = nextMap;
      try { localStorage.setItem("om_v8_users_map", JSON.stringify(state.usersMap)); } catch (_) {}
    }
    if (eSnap) {
      state.sets = eSnap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .filter(d => !d.isSliceDoc)
        .map(hydrateSetFromCache)
        .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      try {
        localStorage.setItem("om_v8_sets", JSON.stringify(toStorableLocalSets(state.sets)));
      } catch (_) {}
    }
    if (sSnap) {
      state.submissions = sSnap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => (b.submittedAt || 0) - (a.submittedAt || 0));
      try { localStorage.setItem("om_v8_subs", JSON.stringify(state.submissions)); } catch (_) {}
    }
    if (pSnap) {
      state.participants = pSnap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
      try { localStorage.setItem("om_v8_parts", JSON.stringify(state.participants)); } catch (_) {}
    }
    if (nSnap) {
      state.notifications = nSnap.docs.map(d => ({ id: d.id, ...d.data() })).sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0)).slice(0, 120);
      try { localStorage.setItem("om_v8_notifs", JSON.stringify(state.notifications)); } catch (_) {}
      updateNotificationBadge();
    }
    if (cDoc && cDoc.exists && cDoc.data()?.classesMap) {
      state.classesMap = cDoc.data().classesMap;
      try { localStorage.setItem("om_v8_classes_map", JSON.stringify(state.classesMap)); } catch (_) {}
    }
    refreshAllViews();
    if (showFeedback) showToast("Đã đồng bộ dữ liệu mới nhất từ Cloud!", "success");
  } catch (err) {
    console.error("forceCloudSyncNow error:", err);
    if (showFeedback) showToast("Lỗi đồng bộ Cloud: " + (err.message || err), "error");
  }
}

// ---------------- LỄ HỘI VIỆT NAM & THẾ GIỚI ----------------
const LunarVN = (() => {
  const PI = Math.PI;
  function jdFromDate(dd, mm, yy) {
    const a = Math.floor((14 - mm) / 12);
    const y = yy + 4800 - a;
    const m = mm + 12 * a - 3;
    let jd = dd + Math.floor((153 * m + 2) / 5) + 365 * y + Math.floor(y / 4) - Math.floor(y / 100) + Math.floor(y / 400) - 32045;
    if (jd < 2299161) jd = dd + Math.floor((153 * m + 2) / 5) + 365 * y + Math.floor(y / 4) - 32083;
    return jd;
  }
  function getNewMoonDay(k, tz) {
    const T = k / 1236.85, T2 = T * T, T3 = T2 * T, dr = PI / 180;
    let Jd1 = 2415020.75933 + 29.53058868 * k + 0.0001178 * T2 - 0.000000155 * T3;
    Jd1 += 0.00033 * Math.sin((166.56 + 132.87 * T - 0.009173 * T2) * dr);
    const M = 359.2242 + 29.10535608 * k - 0.0000333 * T2 - 0.00000347 * T3;
    const Mpr = 306.0253 + 385.81691806 * k + 0.0107306 * T2 + 0.00001236 * T3;
    const F = 21.2964 + 390.67050646 * k - 0.0016528 * T2 - 0.00000239 * T3;
    let C1 = (0.1734 - 0.000393 * T) * Math.sin(M * dr) + 0.0021 * Math.sin(2 * dr * M);
    C1 = C1 - 0.4068 * Math.sin(Mpr * dr) + 0.0161 * Math.sin(dr * 2 * Mpr) - 0.0004 * Math.sin(dr * 3 * Mpr);
    C1 = C1 + 0.0104 * Math.sin(dr * 2 * F) - 0.0051 * Math.sin(dr * (M + Mpr)) - 0.0074 * Math.sin(dr * (M - Mpr));
    C1 = C1 + 0.0004 * Math.sin(dr * (2 * F + M)) - 0.0004 * Math.sin(dr * (2 * F - M)) - 0.0006 * Math.sin(dr * (2 * F + Mpr));
    C1 = C1 + 0.0010 * Math.sin(dr * (2 * F - Mpr)) + 0.0005 * Math.sin(dr * (2 * Mpr + M));
    const deltat = T < -11 ? 0.001 + 0.000839 * T + 0.0002261 * T2 - 0.00000845 * T3 - 0.000000081 * T * T3 : -0.000278 + 0.000265 * T + 0.000262 * T2;
    return Math.floor(Jd1 + C1 - deltat + 0.5 + tz / 24);
  }
  function getSunLongitude(jdn, tz) {
    const T = (jdn - 2451545.5 - tz / 24) / 36525, T2 = T * T, dr = PI / 180;
    const M = 357.52910 + 35999.05030 * T - 0.0001559 * T2 - 0.00000048 * T * T2;
    const L0 = 280.46645 + 36000.76983 * T + 0.0003032 * T2;
    let DL = (1.914600 - 0.004817 * T - 0.000014 * T2) * Math.sin(dr * M) + (0.019993 - 0.000101 * T) * Math.sin(dr * 2 * M) + 0.000290 * Math.sin(dr * 3 * M);
    let L = (L0 + DL) * dr;
    L = L - PI * 2 * Math.floor(L / (PI * 2));
    return Math.floor(L / PI * 6);
  }
  function getLunarMonth11(yy, tz) {
    const off = jdFromDate(31, 12, yy) - 2415021;
    const k = Math.floor(off / 29.530588853);
    let nm = getNewMoonDay(k, tz);
    if (getSunLongitude(nm, tz) >= 9) nm = getNewMoonDay(k - 1, tz);
    return nm;
  }
  function getLeapMonthOffset(a11, tz) {
    const k = Math.floor((a11 - 2415021.076998695) / 29.530588853 + 0.5);
    let last = 0, i = 1, arc = getSunLongitude(getNewMoonDay(k + i, tz), tz);
    do { last = arc; i++; arc = getSunLongitude(getNewMoonDay(k + i, tz), tz); } while (arc !== last && i < 14);
    return i - 1;
  }
  function solarToLunar(dd, mm, yy, tz = 7) {
    const dayNumber = jdFromDate(dd, mm, yy);
    const k = Math.floor((dayNumber - 2415021.076998695) / 29.530588853);
    let monthStart = getNewMoonDay(k + 1, tz);
    if (monthStart > dayNumber) monthStart = getNewMoonDay(k, tz);
    let a11 = getLunarMonth11(yy, tz), b11 = a11, lunarYear;
    if (a11 >= monthStart) { lunarYear = yy; a11 = getLunarMonth11(yy - 1, tz); }
    else { lunarYear = yy + 1; b11 = getLunarMonth11(yy + 1, tz); }
    const lunarDay = dayNumber - monthStart + 1;
    const diff = Math.floor((monthStart - a11) / 29);
    let lunarMonth = diff + 11;
    if (b11 - a11 > 365) {
      const leapOff = getLeapMonthOffset(a11, tz);
      if (diff >= leapOff) lunarMonth = diff + 10;
    }
    if (lunarMonth > 12) lunarMonth -= 12;
    if (lunarMonth >= 11 && diff < 4) lunarYear -= 1;
    return { day: lunarDay, month: lunarMonth, year: lunarYear };
  }
  return { solarToLunar };
})();

const HOLIDAY_CATALOG = {
  tet: { id: "tet", icon: "🧧", title: "Chúc Mừng Năm Mới — Tết Nguyên Đán!", sub: "An khang thịnh vượng • Vạn sự như ý!", colors: ["#dc2626", "#f59e0b"], fx: "blossom" },
  newyear: { id: "newyear", icon: "🎆", title: "Happy New Year!", sub: "Khởi đầu rực rỡ cùng Origin Math!", colors: ["#d97706", "#f59e0b"], fx: "sparkle" },
  valentine: { id: "valentine", icon: "💝", title: "Happy Valentine's Day 14/02", sub: "Chúc các bạn học tập thật hăng say!", colors: ["#e11d48", "#fb7185"], fx: "hearts" },
  women83: { id: "women83", icon: "🌷", title: "Chúc Mừng Ngày Quốc Tế Phụ Nữ 08/03", sub: "Chúc các cô giáo và nữ sinh luôn rạng rỡ!", colors: ["#db2777", "#f472b6"], fx: "blossom" },
  hungkings: { id: "hungkings", icon: "🏮", title: "Giỗ Tổ Hùng Vương (10/03 Âm lịch)", sub: "Nhớ ngày Giỗ Tổ mùng mười tháng ba.", colors: ["#b45309", "#f59e0b"], fx: "sparkle" },
  liberation: { id: "liberation", icon: "🇻🇳", title: "Chào Mừng 30/04 & Quốc Tế Lao Động 01/05", sub: "Chúc kỳ nghỉ lễ vui vẻ và ý nghĩa!", colors: ["#dc2626", "#eab308"], fx: "stars" },
  nationalday: { id: "nationalday", icon: "🇻🇳", title: "Chào Mừng Quốc Khánh Việt Nam 02/09", sub: "Tự hào Việt Nam — Không ngừng vươn xa!", colors: ["#dc2626", "#facc15"], fx: "stars" },
  midautumn: { id: "midautumn", icon: "🥮", title: "Vui Tết Trung Thu (15/08 Âm lịch)", sub: "Đêm hội trăng rằm ấm áp bên gia đình!", colors: ["#ca8a04", "#6366f1"], fx: "lantern" },
  women2010: { id: "women2010", icon: "💐", title: "Chúc Mừng Ngày Phụ Nữ Việt Nam 20/10", sub: "Chúc các cô giáo và các bạn nữ sinh luôn tỏa sáng!", colors: ["#db2777", "#fb7185"], fx: "blossom" },
  halloween: { id: "halloween", icon: "🎃", title: "Happy Halloween 31/10!", sub: "Rèn luyện vững vàng, chinh phục mọi bài toán!", colors: ["#ea580c", "#7c3aed"], fx: "sparkle" },
  teachers: { id: "teachers", icon: "🎓", title: "Chào Mừng Ngày Nhà Giáo Việt Nam 20/11", sub: "Tri ân quý thầy cô — Những người lái đò tri thức!", colors: ["#0284c7", "#f59e0b"], fx: "blossom" },
  christmas: { id: "christmas", icon: "🎄", title: "Merry Christmas — Giáng Sinh An Lành!", sub: "Mùa đông ấm áp cùng Origin Math!", colors: ["#15803d", "#dc2626"], fx: "snow" }
};

function matchExactHoliday(d, m, lunar) {
  if ((lunar.month === 12 && lunar.day >= 29) || (lunar.month === 1 && lunar.day <= 5)) return HOLIDAY_CATALOG.tet;
  if (lunar.month === 3 && lunar.day === 10) return HOLIDAY_CATALOG.hungkings;
  if (lunar.month === 8 && lunar.day === 15) return HOLIDAY_CATALOG.midautumn;

  if (m === 1 && d <= 2) return HOLIDAY_CATALOG.newyear;
  if (m === 2 && d === 14) return HOLIDAY_CATALOG.valentine;
  if (m === 3 && d === 8) return HOLIDAY_CATALOG.women83;
  if ((m === 4 && d === 30) || (m === 5 && d === 1)) return HOLIDAY_CATALOG.liberation;
  if (m === 9 && d === 2) return HOLIDAY_CATALOG.nationalday;
  if (m === 10 && d === 20) return HOLIDAY_CATALOG.women2010;
  if (m === 10 && d === 31) return HOLIDAY_CATALOG.halloween;
  if (m === 11 && d === 20) return HOLIDAY_CATALOG.teachers;
  if (m === 12 && d === 25) return HOLIDAY_CATALOG.christmas;
  return null;
}

function detectRealtimeHoliday() {
  const now = new Date();
  const baseVn = new Date(now.getTime() + (now.getTimezoneOffset() + 420) * 60000);
  // Tự động kích hoạt trước ngày lễ trọng đại 5 ngày (cả Dương lịch và Âm lịch)
  for (let offset = 0; offset <= 5; offset++) {
    const dt = new Date(baseVn.getTime() + offset * 86400000);
    const d = dt.getDate(), m = dt.getMonth() + 1, y = dt.getFullYear();
    const lunar = LunarVN.solarToLunar(d, m, y, 7);
    const found = matchExactHoliday(d, m, lunar);
    if (found) return { ...found, daysUntil: offset };
  }
  return null;
}

let holidayParticles = [], holidayAnimId = null;
function applyRealtimeHoliday() {
  const preview = state.prefs.holidayPreview || "auto";
  let hol = null;
  if (preview === "none" || !state.prefs.holidayAuto) {
    hol = preview !== "auto" && preview !== "none" ? HOLIDAY_CATALOG[preview] : null;
  } else if (preview !== "auto") {
    hol = HOLIDAY_CATALOG[preview] || null;
  } else {
    hol = detectRealtimeHoliday();
  }
  state.activeHoliday = hol;
  const root = document.documentElement;
  const banner = document.getElementById("holiday-banner");
  const note = document.getElementById("holiday-active-note");

  if (hol) {
    root.setAttribute("data-holiday", hol.id);
    banner.style.display = "block";
    document.getElementById("holiday-banner-icon").textContent = hol.icon;
    document.getElementById("holiday-banner-title").textContent = hol.title;
    document.getElementById("holiday-banner-sub").textContent = hol.daysUntil > 0 ? `Sắp diễn ra (còn ${hol.daysUntil} ngày) • ${hol.sub}` : hol.sub;
    if (note) note.innerHTML = `Đang áp dụng: <strong>${hol.icon} ${hol.title}</strong>`;
    startHolidayFx(hol.fx);
  } else {
    root.removeAttribute("data-holiday");
    banner.style.display = "none";
    const now = new Date();
    const vn = new Date(now.getTime() + (now.getTimezoneOffset() + 420) * 60000);
    const l = LunarVN.solarToLunar(vn.getDate(), vn.getMonth() + 1, vn.getFullYear(), 7);
    if (note) note.textContent = `${vn.getDate()}/${vn.getMonth() + 1}/${vn.getFullYear()} (${l.day}/${l.month} ÂL)`;
    stopHolidayFx();
  }
  updateHolidayClock();
  updateDynamicFavicon();
}

function updateHolidayClock() {
  const el = document.getElementById("holiday-realtime-clock");
  if (!el) return;
  const now = new Date();
  const vn = new Date(now.getTime() + (now.getTimezoneOffset() + 420) * 60000);
  const pad = n => String(n).padStart(2, "0");
  el.textContent = `${pad(vn.getDate())}/${pad(vn.getMonth() + 1)}/${vn.getFullYear()} • ${pad(vn.getHours())}:${pad(vn.getMinutes())}`;
}

function startHolidayFx(kind) {
  const canvas = document.getElementById("holiday-fx-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const resize = () => { canvas.width = window.innerWidth; canvas.height = window.innerHeight; };
  resize();
  window.onresize = resize;
  holidayParticles = Array.from({ length: 24 }, () => ({
    x: Math.random() * canvas.width, y: Math.random() * canvas.height,
    r: 3 + Math.random() * 5, vx: (Math.random() - 0.5) * 0.7,
    vy: 0.5 + Math.random() * 1.0, rot: Math.random() * Math.PI * 2,
    vrot: (Math.random() - 0.5) * 0.04, alpha: 0.35 + Math.random() * 0.45
  }));
  cancelAnimationFrame(holidayAnimId);
  const draw = () => {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    if (!state.examSession.active && state.activeHoliday) {
      for (const p of holidayParticles) {
        p.x += p.vx + Math.sin(p.y * 0.01) * 0.3;
        p.y += p.vy; p.rot += p.vrot;
        if (p.y > canvas.height + 15) { p.y = -12; p.x = Math.random() * canvas.width; }
        if (p.x < -15) p.x = canvas.width + 10;
        if (p.x > canvas.width + 15) p.x = -10;
        ctx.save(); ctx.globalAlpha = p.alpha; ctx.translate(p.x, p.y); ctx.rotate(p.rot);
        if (kind === "snow") { ctx.fillStyle = "#e0f2fe"; ctx.beginPath(); ctx.arc(0, 0, p.r * 0.75, 0, Math.PI * 2); ctx.fill(); }
        else if (kind === "blossom") { ctx.fillStyle = state.activeHoliday.id === "tet" ? (Math.random() > 0.5 ? "#fb7185" : "#facc15") : "#f472b6"; ctx.beginPath(); ctx.ellipse(0, 0, p.r, p.r * 0.55, 0, 0, Math.PI * 2); ctx.fill(); }
        else if (kind === "stars") { ctx.fillStyle = "#facc15"; ctx.font = `${Math.round(p.r * 2.1)}px sans-serif`; ctx.fillText("★", -p.r, p.r); }
        else if (kind === "hearts") { ctx.fillStyle = "#fb7185"; ctx.font = `${Math.round(p.r * 2)}px sans-serif`; ctx.fillText("♥", -p.r, p.r); }
        else { ctx.fillStyle = "#fbbf24"; ctx.beginPath(); ctx.arc(0, 0, p.r * 0.6, 0, Math.PI * 2); ctx.fill(); }
        ctx.restore();
      }
    }
    holidayAnimId = requestAnimationFrame(draw);
  };
  draw();
}

function stopHolidayFx() {
  cancelAnimationFrame(holidayAnimId);
  const c = document.getElementById("holiday-fx-canvas");
  if (c) c.getContext("2d").clearRect(0, 0, c.width, c.height);
}

function toggleHolidayAuto() {
  state.prefs.holidayAuto = document.getElementById("pref-holiday-auto").checked;
  if (state.prefs.holidayAuto && state.prefs.holidayPreview === "none") state.prefs.holidayPreview = "auto";
  applyPreferences(); savePrefs();
}
function setHolidayPreview(val) {
  state.prefs.holidayPreview = val;
  if (val !== "none") state.prefs.holidayAuto = true;
  applyPreferences(); savePrefs();
}

let _cachedLogoImg = null;
function loadBaseLogoImage() {
  if (_cachedLogoImg && _cachedLogoImg.complete && _cachedLogoImg.naturalWidth > 0) {
    return Promise.resolve(_cachedLogoImg);
  }
  return new Promise((resolve) => {
    const img = new Image();
    img.crossOrigin = "anonymous";
    img.onload = () => { _cachedLogoImg = img; resolve(img); };
    img.onerror = () => resolve(null);
    img.src = "logo.png?v=31";
  });
}

async function updateDynamicFavicon() {
  const [c1, c2] = state.activeHoliday
    ? state.activeHoliday.colors
    : (ACCENT_HEX[state.prefs.accent] || ACCENT_HEX.indigo);

  // Tự động cập nhật màu thanh tiêu đề App / trình duyệt theo Ngày lễ hoặc Màu cá nhân
  const themeMeta = document.getElementById("dynamic-theme-color") || document.querySelector('meta[name="theme-color"]');
  if (themeMeta) themeMeta.setAttribute("content", c1);

  const fav = document.getElementById("dynamic-favicon");
  const appleIcon = document.getElementById("dynamic-apple-icon");
  const img = await loadBaseLogoImage();
  if (!img) {
    if (fav) fav.href = "logo.png?v=31";
    return;
  }

  // Bo tròn 4 góc chuẩn tỷ lệ 17/64 (~26.5%) đồng bộ tuyệt đối với icon gốc Origin Math
  const sz = 128;
  const r = Math.round(sz * (17 / 64));
  const c = document.createElement("canvas");
  c.width = sz;
  c.height = sz;
  const ctx = c.getContext("2d");

  ctx.beginPath();
  ctx.moveTo(r, 0);
  ctx.lineTo(sz - r, 0);
  ctx.quadraticCurveTo(sz, 0, sz, r);
  ctx.lineTo(sz, sz - r);
  ctx.quadraticCurveTo(sz, sz, sz - r, sz);
  ctx.lineTo(r, sz);
  ctx.quadraticCurveTo(0, sz, 0, sz - r);
  ctx.lineTo(0, r);
  ctx.quadraticCurveTo(0, 0, r, 0);
  ctx.closePath();
  ctx.clip();

  // Vẽ logo bo tròn chuẩn
  ctx.drawImage(img, 0, 0, sz, sz);

  // Hòa trộn sắc thái màu Lễ hội / Cá nhân nhẹ nhàng để tab trình duyệt luôn đồng bộ chủ đề mà không làm tối logo
  const grad = ctx.createLinearGradient(0, 0, sz, sz);
  grad.addColorStop(0, c1);
  grad.addColorStop(1, c2);
  ctx.globalCompositeOperation = "soft-light";
  ctx.globalAlpha = state.activeHoliday ? 0.52 : 0.28;
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, sz, sz);
  ctx.globalCompositeOperation = "source-over";
  ctx.globalAlpha = 1;

  const dataUrl = c.toDataURL("image/png");
  if (fav) fav.href = dataUrl;
  if (appleIcon) appleIcon.href = dataUrl;
}

function renderMarqueeLayer() {
  const layer = document.getElementById("bg-marquee-layer");
  if (!state.prefs.marqueeOn || !state.prefs.marqueeText.trim()) { layer.innerHTML = ""; return; }
  const chunk = `${state.prefs.marqueeText.trim()}   •   `.repeat(8);
  layer.style.opacity = (state.prefs.marqueeOpacity || 7) / 100;
  layer.innerHTML = `<div class="marquee-row">${chunk}</div><div class="marquee-row rev">${chunk}</div><div class="marquee-row">${chunk}</div>`;
}

function applyPreferences() {
  const root = document.documentElement;
  root.setAttribute("data-theme", state.prefs.dark ? "dark" : "light");
  root.setAttribute("data-accent", state.prefs.accent || "indigo");
  root.setAttribute("data-bg", state.prefs.bg || "grid");
  root.style.setProperty("--blur", `${state.prefs.blur ?? 14}px`);
  document.getElementById("custom-bg-layer").style.backgroundImage =
    state.prefs.bg === "custom" && state.prefs.customBg ? `url(${state.prefs.customBg})` : "";
  document.getElementById("theme-toggle-btn").innerHTML = state.prefs.dark ? '<i class="fa-solid fa-sun"></i>' : '<i class="fa-solid fa-moon"></i>';
  
  const curBlur = Number(state.prefs.blur ?? 14);
  document.getElementById("blur-val").textContent = `${curBlur}px`;
  const blurSl = document.getElementById("pref-blur-slider");
  if (blurSl) blurSl.value = curBlur;
  document.getElementById("pref-marquee-on").checked = !!state.prefs.marqueeOn;
  document.getElementById("pref-marquee-text").value = state.prefs.marqueeText || "";
  document.getElementById("pref-marquee-opacity").value = state.prefs.marqueeOpacity || 7;
  document.getElementById("pref-holiday-auto").checked = state.prefs.holidayAuto !== false;
  document.getElementById("pref-holiday-preview").value = state.prefs.holidayPreview || "auto";
  document.getElementById("sidebar").classList.toggle("collapsed", !!state.prefs.collapsed);
  applyRealtimeHoliday();
  renderMarqueeLayer();
}

function savePrefs() {
  saveAndBroadcast("prefs");
  if (isFirebaseLive && state.user) {
    const { customBg, ...syncable } = state.prefs;
    fbDb.collection("users").doc(state.user.uid).set({ prefs: syncable }, { merge: true }).catch(() => {});
  }
}

function toggleDarkMode() { state.prefs.dark = !state.prefs.dark; applyPreferences(); savePrefs(); }
function setDarkMode(v) { state.prefs.dark = v; applyPreferences(); savePrefs(); }
function setAccent(c) { state.prefs.accent = c; applyPreferences(); savePrefs(); }
function setBgPreset(bg) { state.prefs.bg = bg; applyPreferences(); savePrefs(); }
function setGlassBlur(v) { state.prefs.blur = Number(v); applyPreferences(); savePrefs(); }
function toggleSound() { state.prefs.sound = !state.prefs.sound; applyPreferences(); savePrefs(); }
function toggleThemeDrawer() { document.getElementById("theme-drawer").classList.toggle("open"); }
function toggleSidebarCollapse() { state.prefs.collapsed = !state.prefs.collapsed; applyPreferences(); savePrefs(); }
function toggleMobileSidebar() { document.getElementById("sidebar").classList.toggle("open"); }

function updateMarqueePrefs() {
  state.prefs.marqueeOn = document.getElementById("pref-marquee-on").checked;
  state.prefs.marqueeText = document.getElementById("pref-marquee-text").value;
  state.prefs.marqueeOpacity = Number(document.getElementById("pref-marquee-opacity").value);
  renderMarqueeLayer();
  savePrefs();
}

function handleCustomBgUpload(e) {
  const file = e.target.files[0];
  if (!file) return;
  const r = new FileReader();
  r.onload = () => { state.prefs.bg = "custom"; state.prefs.customBg = r.result; applyPreferences(); saveAndBroadcast(); };
  r.readAsDataURL(file);
}

const audioCtx = typeof AudioContext !== "undefined" ? new AudioContext() : null;
function playTone(type = "click") {
  if (!state.prefs.sound || !audioCtx) return;
  if (audioCtx.state === "suspended") audioCtx.resume();
  const osc = audioCtx.createOscillator(), g = audioCtx.createGain();
  osc.connect(g); g.connect(audioCtx.destination);
  const t = audioCtx.currentTime;
  if (type === "click") { osc.frequency.setValueAtTime(520, t); g.gain.setValueAtTime(0.03, t); osc.stop(t + 0.04); }
  else if (type === "success") { osc.frequency.setValueAtTime(660, t); osc.frequency.exponentialRampToValueAtTime(980, t + 0.14); g.gain.setValueAtTime(0.07, t); osc.stop(t + 0.16); }
  else { osc.type = "sawtooth"; osc.frequency.setValueAtTime(260, t); g.gain.setValueAtTime(0.08, t); osc.stop(t + 0.2); }
  osc.start(t);
}
document.addEventListener("click", (e) => {
  if (!e.target.closest("#user-menu-wrap")) document.getElementById("user-dropdown")?.classList.remove("open");
  if (!e.target.closest("#notif-menu-wrap")) document.getElementById("notif-dropdown")?.classList.remove("open");
});

function renderMath(el) {
  if (!el) return;
  const run = () => {
    if (typeof renderMathInElement === "function") {
      renderMathInElement(el, {
        delimiters: [
          { left: "$$", right: "$$", display: true },
          { left: "$", right: "$", display: false },
          { left: "\\(", right: "\\)", display: false },
          { left: "\\[", right: "\\]", display: true }
        ],
        throwOnError: false
      });
    }
  };
  if (typeof renderMathInElement === "function") run();
  else setTimeout(run, 250);
}

function showToast(msg, type = "info") {
  const t = document.createElement("div");
  t.className = `toast ${type}`; t.textContent = msg;
  document.getElementById("toast-container").appendChild(t);
  setTimeout(() => t.remove(), 3400);
}

function fmtMMSS(sec) {
  const s = Math.max(0, Math.floor(sec || 0));
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

function escapeHtml(str) {
  return String(str || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// ---------------- XÁC THỰC & TÀI KHOẢN ----------------
function validateUsernameField(inputEl, hintId) {
  const raw = inputEl.value;
  const hint = document.getElementById(hintId);
  if (!raw) { if (hint) { hint.textContent = ""; hint.className = "field-hint"; } return false; }
  const ok = USERNAME_REGEX.test(raw);
  if (hint) {
    if (ok) { hint.textContent = "✓ Hợp lệ"; hint.className = "field-hint ok"; }
    else { hint.textContent = "✕ Chỉ dùng a-z, 0-9, _ (4-24 ký tự, không dấu cách)"; hint.className = "field-hint err"; }
  }
  return ok;
}

function handleTopAuthClick(e) {
  e.stopPropagation();
  if (!state.user) { document.getElementById("auth-modal").style.display = "grid"; return; }
  document.getElementById("user-dropdown").classList.toggle("open");
}
function closeModal(id) { document.getElementById(id).style.display = "none"; }

function switchAuthTab(mode, btn) {
  state.authMode = mode;
  document.querySelectorAll(".auth-tab").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  document.querySelectorAll(".reg-only").forEach(el => {
    el.style.display = mode === "register" ? (el.classList.contains("form-grid") ? "grid" : "flex") : "none";
  });
  document.getElementById("auth-submit-btn").textContent = mode === "register" ? "Đăng ký" : "Đăng nhập";
}

async function verifyVaultAdmin(username, password) {
  const uLow = username.toLowerCase();
  const hU = await CryptoEngine.pbkdf2Hex(uLow, _OM_VAULT.s1, _OM_VAULT.it);
  if (!CryptoEngine.constantTimeEq(hU, _OM_VAULT.u)) return false;
  const hP = await CryptoEngine.pbkdf2Hex(`${uLow}::${password}`, _OM_VAULT.s2, _OM_VAULT.it);
  return CryptoEngine.constantTimeEq(hP, _OM_VAULT.p);
}

async function handleAuthSubmit(e) {
  e.preventDefault();
  const rawUser = document.getElementById("auth-username").value;
  const password = document.getElementById("auth-password").value;

  if (state.authMode === "register") {
    if (!USERNAME_REGEX.test(rawUser.trim().toLowerCase())) {
      return showToast("Tên người dùng chỉ gồm a-z, 0-9, _ (4-24 ký tự).", "error");
    }
    const username = rawUser.trim().toLowerCase();
    const name = document.getElementById("reg-fullname").value.trim();
    const grade = document.getElementById("reg-grade").value;
    const gender = document.getElementById("reg-gender").value;
    const dob = document.getElementById("reg-dob").value;
    if (!name || !dob) return showToast("Vui lòng nhập đầy đủ thông tin!", "warn");
    if (password.length < 6) return showToast("Mật khẩu tối thiểu 6 ký tự!", "warn");

    const dup = Object.values(state.usersMap).some(u => (u.username || "").toLowerCase() === username);
    if (dup) return showToast("Tên người dùng đã tồn tại!", "error");
    const hU = await CryptoEngine.pbkdf2Hex(username, _OM_VAULT.s1, _OM_VAULT.it);
    if (CryptoEngine.constantTimeEq(hU, _OM_VAULT.u)) return showToast("Tên người dùng đã được sử dụng!", "error");

    const avatar = getDefaultAvatar(gender);
    const passHash = await CryptoEngine.pbkdf2Hex(`${username}::${password}`, _OM_VAULT.s2, 1000);
    const uid = "stu-" + username;
    const profile = {
      uid, name, username, grade, gender, dob,
      role: "student", grantedTracks: [], avatar, passHash,
      createdAt: Date.now()
    };

    if (isFirebaseLive && fbDb) {
      try {
        await fbDb.collection("users").doc(uid).set(profile, { merge: true });
      } catch (err) {
        console.error("Firestore register sync:", err);
        showToast("Lỗi lưu tài khoản lên Cloud: " + (err.message || err), "error");
      }
    }

    state.usersMap[uid] = profile;
    state.user = profile;
    saveAndBroadcast("user_register");
    renderUserUI();
    refreshAllViews();
    closeModal("auth-modal");
    showToast(`Đăng ký thành công! Chào mừng ${name}!`, "success");
    return;
  }

  const username = rawUser.trim().toLowerCase();
  if (!username || !password) return showToast("Nhập tên người dùng và mật khẩu!", "warn");

  if (await verifyVaultAdmin(username, password)) {
    const adminProfile = state.usersMap["admin-root"] || {
      uid: "admin-root", name: "Quản trị viên", username,
      grade: "", gender: "Nam", dob: "", role: "admin",
      grantedTracks: ["10", "11", "12", "THPTQG", "HSG"], avatar: getDefaultAvatar("Nam")
    };
    state.usersMap["admin-root"] = adminProfile;
    state.user = adminProfile;
    saveAndBroadcast("user_login");
    renderUserUI();
    refreshAllViews();
    closeModal("auth-modal");
    showToast("Đăng nhập Quản trị viên (Toàn quyền hệ thống)!", "success");
    return;
  }

  const digest = await CryptoEngine.pbkdf2Hex(`${username}::${password}`, _OM_VAULT.s2, 1000);

  const verifyUserPassHash = async (uObj) => {
    if (!uObj || !uObj.passHash) return false;
    if (uObj.passHash === digest) return true;
    if (uObj.passSaltUser && uObj.passSaltUser !== username) {
      const altDigest = await CryptoEngine.pbkdf2Hex(`${uObj.passSaltUser}::${password}`, _OM_VAULT.s2, 1000);
      if (uObj.passHash === altDigest) return true;
    }
    return false;
  };

  // Đồng bộ kiểm tra trực tiếp trên Cloud Firestore nếu đang kết nối (giúp đăng nhập trên thiết bị mới tức thì 100%)
  if (isFirebaseLive && fbDb) {
    try {
      const snap = await fbDb.collection("users").where("username", "==", username).limit(1).get();
      if (!snap.empty) {
        const docData = snap.docs[0].data();
        if (await verifyUserPassHash(docData)) {
          const syncedUser = { uid: snap.docs[0].id, ...docData };
          state.usersMap[syncedUser.uid] = syncedUser;
          state.user = syncedUser;
          saveAndBroadcast("user_login");
          renderUserUI();
          refreshAllViews();
          closeModal("auth-modal");
          showToast("Chào mừng " + syncedUser.name, "success");
          return;
        }
      }
    } catch (_) {}
  }

  let found = null;
  for (const u of Object.values(state.usersMap)) {
    if ((u.username || "").toLowerCase() === username && await verifyUserPassHash(u)) {
      found = u;
      break;
    }
  }
  if (!found) return showToast("Sai tên người dùng hoặc mật khẩu!", "error");
  state.user = found;
  saveAndBroadcast("user_login");
  renderUserUI();
  refreshAllViews();
  closeModal("auth-modal");
  showToast("Chào mừng " + state.user.name, "success");
}

async function handleLogout() {
  if (isFirebaseLive && fbAuth) await fbAuth.signOut().catch(() => {});
  state.user = null;
  document.getElementById("user-dropdown").classList.remove("open");
  saveAndBroadcast("logout");
  renderUserUI(); refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
  switchView("dashboard");
  showToast("Đã đăng xuất.", "info");
}

function renderUserUI() {
  const u = state.user;
  const isStaff = u && (u.role === "admin" || u.role === "teacher");
  const isAdmin = u && u.role === "admin";
  document.querySelectorAll(".staff-only").forEach(el => el.style.display = isStaff ? "flex" : "none");
  document.querySelectorAll(".admin-only").forEach(el => el.style.display = isAdmin ? "block" : "none");
  document.querySelectorAll(".admin-only-col").forEach(el => el.style.display = isAdmin ? "table-cell" : "none");
  const syncPill = document.getElementById("sync-status-pill");
  if (syncPill) syncPill.style.display = isAdmin ? "inline-flex" : "none";

  const btn = document.getElementById("btn-auth-top");
  if (!u) {
    btn.innerHTML = `<i class="fa-solid fa-user"></i> <span>Đăng nhập</span>`;
    return;
  }
  const roleLabel = u.role === "admin" ? "Quản trị viên • Toàn quyền" : u.role === "teacher" ? "Giáo viên" : `Học sinh lớp ${u.grade}`;
  btn.innerHTML = `<img src="${u.avatar}" class="pill-avatar" alt=""/> <span>${escapeHtml(u.name)}</span>`;
  document.getElementById("dd-avatar").src = u.avatar;
  document.getElementById("dd-name").textContent = u.name;
  document.getElementById("dd-role").textContent = roleLabel;
}

function openProfileView() {
  document.getElementById("user-dropdown").classList.remove("open");
  if (!state.user) return;
  const u = state.user;
  const isStudent = u.role === "student";
  document.getElementById("profile-avatar-preview").src = u.avatar;
  document.getElementById("profile-display-name").textContent = u.name;
  document.getElementById("profile-role-badge").textContent = u.role === "admin" ? "Quản trị viên (Quyền cao nhất)" : u.role === "teacher" ? "Giáo viên" : `Học sinh lớp ${u.grade}`;

  const gradeField = document.getElementById("prof-grade-field");
  if (gradeField) gradeField.style.display = isStudent ? "flex" : "none";

  const tracks = u.grantedTracks || [];
  document.getElementById("profile-permissions-badges").innerHTML = isStudent
    ? `<span class="chip chip-primary">Lớp ${u.grade}</span>` +
      ["10", "11", "12"].filter(g => tracks.includes(g) && g !== String(u.grade)).map(g => `<span class="chip chip-success">Lớp ${g}</span>`).join("") +
      (tracks.includes("THPTQG") ? `<span class="chip chip-success">Ôn THPTQG</span>` : ``) +
      (tracks.includes("HSG") ? `<span class="chip chip-success">Ôn HSG Tỉnh</span>` : ``)
    : `<span class="chip chip-success">${u.role === "admin" ? "Quản trị tối cao" : "Giáo viên bộ môn"}</span>`;
  document.getElementById("prof-name").value = u.name;
  document.getElementById("prof-username").value = u.username;
  if (isStudent) document.getElementById("prof-grade").value = u.grade || "12";
  document.getElementById("prof-gender").value = u.gender || "Nam";
  document.getElementById("prof-dob").value = u.dob || "";
  document.getElementById("prof-newpass").value = "";
  switchView("profile");
}

function handleAvatarUpload(e) {
  const file = e.target.files[0];
  if (!file || !state.user) return;
  compressImageFile(file, 300, 0.82).then(async (dataUrl) => {
    state.user.avatar = dataUrl;
    state.usersMap[state.user.uid] = { ...state.user };
    document.getElementById("profile-avatar-preview").src = dataUrl;
    renderUserUI(); saveAndBroadcast("avatar");
    if (isFirebaseLive) await fbDb.collection("users").doc(state.user.uid).set({ avatar: dataUrl }, { merge: true }).catch(() => {});
    refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
    showToast("Đã cập nhật ảnh đại diện đồng bộ toàn hệ thống!", "success");
  });
}

async function saveProfileChanges(e) {
  e.preventDefault();
  if (!state.user) return;
  const oldUsername = (state.user.username || "").trim().toLowerCase();
  const newUsername = document.getElementById("prof-username").value.trim().toLowerCase();
  if (!USERNAME_REGEX.test(newUsername)) return showToast("Tên người dùng chỉ gồm a-z, 0-9, _ (4-24 ký tự).", "error");

  const dup = Object.values(state.usersMap).some(
    u => u.uid !== state.user.uid && (u.username || "").toLowerCase() === newUsername
  );
  if (dup) return showToast("Tên người dùng này đã có người khác sử dụng!", "error");

  const newName = document.getElementById("prof-name").value.trim();
  state.user.name = newName;
  state.user.username = newUsername;
  if (state.user.role === "student") {
    state.user.grade = document.getElementById("prof-grade").value;
  }
  state.user.gender = document.getElementById("prof-gender").value;
  state.user.dob = document.getElementById("prof-dob").value;
  const newPass = document.getElementById("prof-newpass").value;

  if (newPass) {
    if (newPass.length < 6) return showToast("Mật khẩu mới tối thiểu 6 ký tự!", "warn");
    state.user.passHash = await CryptoEngine.pbkdf2Hex(`${newUsername}::${newPass}`, _OM_VAULT.s2, 1000);
    state.user.passSaltUser = newUsername;
    if (isFirebaseLive && fbAuth && fbAuth.currentUser) {
      await fbAuth.currentUser.updatePassword(newPass).catch(() => {});
    }
  } else if (newUsername !== oldUsername && !state.user.passSaltUser) {
    // Giữ nguyên salt cũ để mật khẩu hiện tại không bị hỏng khi đổi tên người dùng
    state.user.passSaltUser = oldUsername;
  }

  // Đồng bộ tên người dùng mới sang toàn bộ Lớp học (classesMap) và Danh sách phòng thi (allowedStudents)
  let classesChanged = false;
  const updatedExams = [];
  if (newUsername !== oldUsername) {
    Object.keys(state.classesMap || {}).forEach(tr => {
      (state.classesMap[tr] || []).forEach(cls => {
        if (Array.isArray(cls.students)) {
          const idx = cls.students.findIndex(u => String(u).toLowerCase() === oldUsername);
          if (idx !== -1) {
            cls.students[idx] = newUsername;
            classesChanged = true;
          }
        }
      });
    });
    state.sets.forEach(s => {
      if (Array.isArray(s.allowedStudents)) {
        const idx = s.allowedStudents.findIndex(u => String(u).toLowerCase() === oldUsername);
        if (idx !== -1) {
          s.allowedStudents[idx] = newUsername;
          updatedExams.push(s);
        }
      }
    });
  }

  // Đồng bộ họ tên mới sang lịch sử làm bài và giám sát cục bộ
  state.submissions.forEach(sub => { if (sub.uid === state.user.uid) sub.studentName = newName; });
  state.participants.forEach(p => { if (p.uid === state.user.uid) p.studentName = newName; });

  state.usersMap[state.user.uid] = { ...state.user };
  saveAndBroadcast(classesChanged ? "class_student_add" : "profile");

  if (isFirebaseLive && fbDb) {
    const syncTasks = [fbDb.collection("users").doc(state.user.uid).set(state.user, { merge: true })];
    if (classesChanged) {
      syncTasks.push(fbDb.collection("systemState").doc("classes").set({ classesMap: state.classesMap, updatedAt: Date.now() }, { merge: true }));
    }
    updatedExams.forEach(s => {
      syncTasks.push(fbDb.collection("exams").doc(s.id).set({ allowedStudents: s.allowedStudents }, { merge: true }));
    });
    await Promise.all(syncTasks).catch(() => {});
  }

  renderUserUI();
  refreshAllViews();
  openProfileView();
  showToast("Đã lưu & đồng bộ thông tin trên toàn hệ thống!", "success");
}

// ---------------- PHÂN QUYỀN & QUẢN LÝ LỚP 10, 11, 12, THPTQG, HSG ----------------
function canAccessSet(set, user = state.user) {
  if (!user) return { allowed: false, reason: "Đăng nhập để tham gia" };
  if (user.role === "admin" || user.role === "teacher") return { allowed: true, reason: "" };

  const uname = (user.username || "").toLowerCase();
  const whitelist = (set.allowedStudents || []).map(x => String(x).toLowerCase());
  const tracks = user.grantedTracks || [];

  if (set.targetClass && set.targetClass !== "ALL") {
    const allCls = Object.values(state.classesMap || {}).flat();
    const targetC = allCls.find(c => c.name === set.targetClass);
    if (targetC && !(targetC.students || []).includes(uname)) {
      return { allowed: false, reason: `Dành riêng cho Lớp ${set.targetClass}` };
    }
  }
  if (set.accessMode === "whitelist") {
    return whitelist.includes(uname) ? { allowed: true, reason: "" } : { allowed: false, reason: "Chưa được cấp quyền vào phòng này" };
  }
  if (set.grade === "HSG" || set.grade === "THPTQG") {
    if (tracks.includes(set.grade) || whitelist.includes(uname)) return { allowed: true, reason: "" };
    return { allowed: false, reason: `Cần được xếp vào lớp ${set.grade === "HSG" ? "Ôn HSG Tỉnh" : "Ôn THPTQG"}` };
  }
  if (String(user.grade) === String(set.grade) || tracks.includes(String(set.grade)) || whitelist.includes(uname)) {
    return { allowed: true, reason: "" };
  }
  return { allowed: false, reason: `Dành cho Lớp ${set.grade}` };
}

function gradeBadgeLabel(g) {
  if (g === "HSG") return "HSG Tỉnh";
  if (g === "THPTQG") return "THPTQG";
  return "Khối " + g;
}

function getTeacherAssignedClasses(u) {
  if (!u) return [];
  const set = new Set();
  if (Array.isArray(u.assignedClasses)) u.assignedClasses.forEach(c => { if (c) set.add(c); });
  if (u.assignedClass) set.add(u.assignedClass);
  const uname = (u.username || "").toLowerCase();
  Object.values(state.classesMap || {}).flat().forEach(cls => {
    if ((cls.students || []).some(s => String(s).toLowerCase() === uname)) set.add(cls.name);
  });
  return Array.from(set);
}

function getUserClasses(u) {
  if (!u) return [];
  if (u.role === "teacher") return getTeacherAssignedClasses(u);
  const uname = (u.username || "").toLowerCase();
  return Object.values(state.classesMap || {}).flat()
    .filter(cls => (cls.students || []).some(s => String(s).toLowerCase() === uname))
    .map(cls => cls.name);
}

function renderTeacherClassesPickerForCreate() {
  const box = document.getElementById("t-classes-picker");
  if (!box) return;
  const allClasses = Object.entries(state.classesMap || {}).flatMap(([tr, arr]) =>
    (arr || []).map(c => ({ track: tr, name: c.name }))
  );
  if (!allClasses.length) {
    box.innerHTML = `<span class="muted">Chưa có lớp nào (có thể tạo lớp ở mục Quản lý lớp học phía dưới rồi phân công sau).</span>`;
    return;
  }
  box.innerHTML = allClasses.map(c => `
    <label class="stu-pick-chip">
      <input type="checkbox" class="t-class-chk" value="${escapeHtml(c.name)}" />
      <span>${escapeHtml(c.name)} (${gradeBadgeLabel(c.track)})</span>
    </label>
  `).join("");
}

async function createTeacherAccount(e) {
  e.preventDefault();
  if (!state.user || state.user.role !== "admin") return;
  const name = document.getElementById("t-name").value.trim();
  const username = document.getElementById("t-username").value.trim().toLowerCase();
  if (!USERNAME_REGEX.test(username)) return showToast("Tên đăng nhập chỉ gồm a-z, 0-9, _ (4-24 ký tự).", "error");
  const gender = document.getElementById("t-gender").value;
  const pass = document.getElementById("t-pass").value;
  const tracks = Array.from(document.querySelectorAll(".t-track-chk:checked")).map(c => c.value);
  if (!tracks.length) return showToast("Chọn ít nhất 1 hạng mục cho giáo viên!", "warn");
  const selectedClasses = Array.from(document.querySelectorAll(".t-class-chk:checked")).map(c => c.value);

  const uid = "gv-" + username;
  const passHash = await CryptoEngine.pbkdf2Hex(`${username}::${pass}`, _OM_VAULT.s2, 1000);
  const teacher = {
    uid, name, username, gender, grade: tracks[0] || "12", dob: "",
    role: "teacher", grantedTracks: tracks, assignedClasses: selectedClasses, assignedClass: selectedClasses[0] || "",
    avatar: getDefaultAvatar(gender), passHash, organizerName: state.user?.name || "Quản trị viên",
    organizerRole: state.user?.role || "admin",
    createdAt: Date.now()
  };
  state.usersMap[uid] = teacher;
  saveAndBroadcast("teacher");
  if (isFirebaseLive) await fbDb.collection("users").doc(uid).set(teacher).catch(() => {});
  renderAccountsTable();
  renderClassManagerUI();
  e.target.reset();
  renderTeacherClassesPickerForCreate();
  showToast(`Đã cấp tài khoản Giáo viên ${name} (@${username}) — ${selectedClasses.length} lớp`, "success");
}

async function createStudentAccount(e) {
  e.preventDefault();
  if (!state.user || state.user.role !== "admin") return;
  const name = document.getElementById("s-name").value.trim();
  const username = document.getElementById("s-username").value.trim().toLowerCase();
  if (!USERNAME_REGEX.test(username)) return showToast("Tên đăng nhập chỉ gồm a-z, 0-9, _ (4-24 ký tự).", "error");
  const grade = document.getElementById("s-grade").value;
  const gender = document.getElementById("s-gender").value;
  const pass = document.getElementById("s-pass").value;
  if (pass.length < 6) return showToast("Mật khẩu tối thiểu 6 ký tự!", "warn");

  const dup = Object.values(state.usersMap).some(u => (u.username || "").toLowerCase() === username);
  if (dup) return showToast("Tên người dùng này đã tồn tại!", "error");

  const uid = "stu-" + username;
  const passHash = await CryptoEngine.pbkdf2Hex(`${username}::${pass}`, _OM_VAULT.s2, 1000);
  const student = {
    uid, name, username, grade, gender, dob: "",
    role: "student", grantedTracks: [],
    avatar: getDefaultAvatar(gender), passHash,
    createdAt: Date.now()
  };
  state.usersMap[uid] = student;
  saveAndBroadcast("student_create");
  if (isFirebaseLive && fbDb) {
    try {
      await fbDb.collection("users").doc(uid).set(student, { merge: true });
    } catch (err) {
      showToast("Lỗi đồng bộ Cloud: " + (err.message || err), "error");
    }
  }
  renderAccountsTable();
  renderClassManagerUI();
  e.target.reset();
  showToast(`Đã cấp tài khoản Học sinh ${name} (@${username})`, "success");
}

function renderAccountsTable() {
  const tbody = document.getElementById("accounts-tbody");
  if (!tbody) return;
  const isAdmin = state.user && state.user.role === "admin";
  const isTeacher = state.user && state.user.role === "teacher";
  const roleFilter = document.getElementById("account-role-filter")?.value || "ALL";
  const kw = (document.getElementById("account-search")?.value || "").trim().toLowerCase();

  const allClasses = Object.values(state.classesMap || {}).flat();

  const members = Object.values(state.usersMap).filter(u => {
    if (u.role !== "student" && u.role !== "teacher") return false;
    if (isTeacher && u.role === "teacher" && u.uid !== state.user.uid) return false;
    if (roleFilter !== "ALL" && u.role !== roleFilter) return false;
    if (kw && !u.name.toLowerCase().includes(kw) && !u.username.toLowerCase().includes(kw)) return false;
    return true;
  });

  tbody.innerHTML = members.length ? members.map(u => {
    const isStu = u.role === "student";
    const tr = u.grantedTracks || [];
    const roleCell = isStu
      ? `<span class="chip chip-primary">Học sinh</span>`
      : `<span class="chip chip-success">Giáo viên</span>`;

    const foundClass = allClasses.find(c => (c.students || []).includes(u.username));
    const tClasses = isStu ? [] : getTeacherAssignedClasses(u);
    const classLabel = isStu
      ? (foundClass ? `<span class="chip chip-primary">${escapeHtml(foundClass.name)}</span>` : `<span class="muted">Chưa xếp lớp</span>`)
      : `<div style="display:flex;gap:4px;flex-wrap:wrap;align-items:center;max-width:220px;">
           ${tClasses.length ? tClasses.map(cn => `<span class="chip chip-success">${escapeHtml(cn)}</span>`).join("") : `<span class="muted">Chưa phân lớp</span>`}
           ${isAdmin ? `<button type="button" class="btn btn-ghost btn-xs" onclick="openTeacherClassesModal('${u.uid}')" title="Phân công nhiều lớp cho giáo viên"><i class="fa-solid fa-school"></i> Phân lớp</button>` : ""}
         </div>`;

    const canEditTrack = (t) => {
      if (isAdmin) return true;
      if (isTeacher) return (state.user.grantedTracks || []).includes(t);
      return false;
    };

    const hasTrack = (t) => isStu ? (String(u.grade) === t || tr.includes(t)) : tr.includes(t);
    const trackSwitch = (t) => `
      <td class="col-center">
        <label class="switch">
          <input type="checkbox" ${hasTrack(t) ? "checked" : ""} ${canEditTrack(t) ? "" : "disabled"} onchange="toggleMemberClassTrack('${u.uid}', '${t}', this.checked)" />
          <span class="slider"></span>
        </label>
      </td>`;

    const adminCell = isAdmin
      ? `<td class="admin-only-col">
           <div class="action-cell-group">
             <button class="btn btn-ghost btn-xs" title="Đặt lại mật khẩu" onclick="adminResetPassword('${u.uid}')"><i class="fa-solid fa-key"></i></button>
             <button class="btn btn-danger btn-xs" title="Xóa tài khoản" onclick="deleteAccountRecord('${u.uid}')"><i class="fa-solid fa-trash"></i></button>
           </div>
         </td>`
      : `<td class="admin-only-col" style="display:none;"></td>`;

    return `<tr>
      <td><div class="user-cell"><img src="${u.avatar}" alt=""/><strong>${escapeHtml(u.name)}</strong></div></td>
      <td><code>@${escapeHtml(u.username)}</code></td>
      <td>${roleCell}</td>
      <td>${classLabel}</td>
      ${trackSwitch("10")}
      ${trackSwitch("11")}
      ${trackSwitch("12")}
      ${trackSwitch("THPTQG")}
      ${trackSwitch("HSG")}
      ${adminCell}
    </tr>`;
  }).join("") : `<tr><td colspan="10" class="muted">Chưa có tài khoản học sinh hoặc giáo viên nào.</td></tr>`;
}

function createClassRoom() {
  const track = document.getElementById("cls-track-select")?.value || "12";
  const clsName = (document.getElementById("cls-new-name")?.value || "").trim();
  if (!clsName) return showToast("Nhập tên lớp!", "warn");
  if (!state.classesMap[track]) state.classesMap[track] = [];
  if (state.classesMap[track].some(c => c.name.toLowerCase() === clsName.toLowerCase())) {
    return showToast("Lớp này đã tồn tại trong hạng mục!", "warn");
  }
  state.classesMap[track].push({
    id: "cls-" + track + "-" + Date.now(),
    name: clsName,
    students: []
  });
  document.getElementById("cls-new-name").value = "";
  saveAndBroadcast("class_create");
  renderClassManagerUI();
  renderAccountsTable();
  showToast(`Đã tạo lớp ${clsName}`, "success");
}

function addStudentToClass(track, clsId, stuUsername) {
  const clsCheck = (state.classesMap[track] || []).find(c => c.id === clsId);
  if (!canManageTrackOrClass(track, clsCheck)) return showToast("Bạn không được phân quyền quản lý lớp này!", "error");
  if (!stuUsername) return;
  const list = state.classesMap[track] || [];
  const cls = list.find(c => c.id === clsId);
  if (!cls) return;
  const isNew = !cls.students.includes(stuUsername);
  if (isNew) cls.students.push(stuUsername);
  saveAndBroadcast("class_student_add");
  renderClassManagerUI();
  renderAccountsTable();
  if (isNew) {
    const addedUser = Object.values(state.usersMap).find(u => (u.username || "").toLowerCase() === stuUsername.toLowerCase());
    createNotification({
      title: `Cập nhật lớp ${cls.name}`,
      message: `${addedUser ? addedUser.name : "@" + stuUsername} vừa được thêm vào lớp ${cls.name}.`,
      type: "class",
      targetType: "class",
      targetValue: cls.name
    });
  }
}

function removeStudentFromClass(track, clsId, stuUsername) {
  const clsCheck = (state.classesMap[track] || []).find(c => c.id === clsId);
  if (!canManageTrackOrClass(track, clsCheck)) return showToast("Bạn không được phân quyền quản lý lớp này!", "error");
  const list = state.classesMap[track] || [];
  const cls = list.find(c => c.id === clsId);
  if (!cls) return;
  cls.students = cls.students.filter(u => u !== stuUsername);
  saveAndBroadcast("class_student_rm");
  renderClassManagerUI();
  renderAccountsTable();
}

function openTeacherClassesModal(uid) {
  const teacher = state.usersMap[uid];
  if (!teacher || !state.user || state.user.role !== "admin") return;
  const allClasses = Object.entries(state.classesMap || {}).flatMap(([tr, arr]) =>
    (arr || []).map(c => ({ track: tr, name: c.name }))
  );
  const currentSet = new Set(getTeacherAssignedClasses(teacher));
  document.getElementById("result-modal-title").innerHTML = `<i class="fa-solid fa-school"></i> Phân lớp dạy: ${escapeHtml(teacher.name)}`;
  document.getElementById("result-modal-body").innerHTML = allClasses.length ? `
    <p class="muted" style="margin-bottom:10px;">Chọn các lớp mà giáo viên <strong>${escapeHtml(teacher.name)}</strong> (@${escapeHtml(teacher.username)}) phụ trách (có thể chọn nhiều lớp):</p>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px;" id="modal-t-classes-grid">
      ${allClasses.map(c => `
        <label class="stu-pick-chip">
          <input type="checkbox" value="${escapeHtml(c.name)}" ${currentSet.has(c.name) ? "checked" : ""} />
          <span>${escapeHtml(c.name)} (${gradeBadgeLabel(c.track)})</span>
        </label>
      `).join("")}
    </div>
    <button type="button" class="btn btn-primary" onclick="saveTeacherClassesModal('${uid}')"><i class="fa-solid fa-floppy-disk"></i> Lưu phân công</button>
  ` : `<p class="muted">Chưa có lớp học nào được tạo. Hãy tạo lớp ở mục Quản lý lớp học trước.</p>`;
  document.getElementById("result-modal").style.display = "grid";
}

async function saveTeacherClassesModal(uid) {
  const teacher = state.usersMap[uid];
  if (!teacher) return;
  const picked = Array.from(document.querySelectorAll("#modal-t-classes-grid input:checked")).map(i => i.value);
  teacher.assignedClasses = picked;
  teacher.assignedClass = picked[0] || "";
  state.usersMap[uid] = teacher;
  if (state.user && state.user.uid === uid) state.user = { ...teacher };
  saveAndBroadcast("teacher_class");
  if (isFirebaseLive && fbDb) {
    await fbDb.collection("users").doc(uid).set({ assignedClasses: picked, assignedClass: teacher.assignedClass }, { merge: true }).catch(() => {});
  }
  closeModal("result-modal");
  renderAccountsTable();
  renderClassManagerUI();
  showToast(`Đã phân công giáo viên ${teacher.name} phụ trách ${picked.length} lớp!`, "success");
}

function canManageTrackOrClass(track, clsObj = null) {
  if (!state.user) return false;
  if (state.user.role === "admin") return true;
  if (state.user.role === "teacher") {
    const hasTrack = (state.user.grantedTracks || []).includes(track);
    if (!clsObj) return hasTrack;
    const tClasses = getTeacherAssignedClasses(state.user);
    if (tClasses.length) return tClasses.includes(clsObj.name);
    return hasTrack;
  }
  return false;
}

function deleteClassRoom(track, clsId) {
  const list = state.classesMap[track] || [];
  const cls = list.find(c => c.id === clsId);
  if (!cls) return;
  if (!canManageTrackOrClass(track, cls)) {
    return showToast("Bạn không có quyền xóa lớp này!", "error");
  }
  if (!confirm(`Giải tán và xóa lớp "${cls.name}"?`)) return;
  state.classesMap[track] = list.filter(c => c.id !== clsId);
  saveAndBroadcast("class_delete");
  renderClassManagerUI();
  renderAccountsTable();
  populateTargetClassDropdown();
  showToast(`Đã giải tán lớp ${cls.name}`, "info");
}

function populateTargetClassDropdown() {
  const sel = document.getElementById("st-target-class");
  if (!sel) return;
  const allClasses = Object.entries(state.classesMap || {}).flatMap(([tr, arr]) =>
    (arr || []).map(c => ({ track: tr, name: c.name }))
  );
  sel.innerHTML = `<option value="ALL">Tất cả học sinh thuộc Khối / Chương trình đã chọn</option>` +
    allClasses.map(c => `<option value="${escapeHtml(c.name)}">Chỉ lớp ${escapeHtml(c.name)} (${gradeBadgeLabel(c.track)})</option>`).join("");
}

function onClassMemberSearchInput(track, clsId, inputEl) {
  const resBox = document.getElementById(`cls-res-${clsId}`);
  if (!resBox) return;
  const kw = (inputEl.value || "").trim().toLowerCase();
  const cls = (state.classesMap[track] || []).find(c => c.id === clsId);
  const existingSet = new Set((cls?.students || []).map(x => String(x).toLowerCase()));

  const candidates = Object.values(state.usersMap).filter(u => {
    if (u.role !== "student" && u.role !== "teacher") return false;
    if (existingSet.has((u.username || "").toLowerCase())) return false;
    if (!kw) return true;
    return (u.name || "").toLowerCase().includes(kw) || (u.username || "").toLowerCase().includes(kw);
  }).slice(0, 20);

  if (!candidates.length) {
    resBox.innerHTML = `<div class="muted" style="padding:8px;text-align:center;">Không tìm thấy tài khoản phù hợp.</div>`;
  } else {
    resBox.innerHTML = candidates.map(u => {
      const roleTag = u.role === "teacher" ? `<span class="chip chip-success" style="font-size:10px;padding:1px 6px;">GV</span>` : `<span class="chip chip-primary" style="font-size:10px;padding:1px 6px;">L${u.grade || ""}</span>`;
      return `
        <div class="cls-search-item" onmousedown="event.preventDefault(); addStudentToClass('${track}', '${clsId}', '${escapeHtml(u.username)}');">
          <div style="min-width:0;">
            <strong style="display:block;">${escapeHtml(u.name)}</strong>
            <small class="muted">@${escapeHtml(u.username)}</small>
          </div>
          <div style="display:flex;align-items:center;gap:5px;flex-shrink:0;">
            ${roleTag}
            <span class="btn btn-primary btn-xs">+ Thêm</span>
          </div>
        </div>`;
    }).join("");
  }
  resBox.classList.add("open");
}

function closeClassMemberSearch(clsId) {
  setTimeout(() => {
    document.getElementById(`cls-res-${clsId}`)?.classList.remove("open");
  }, 150);
}

function renderClassManagerUI() {
  const box = document.getElementById("cls-rooms-list");
  if (!box) return;
  const track = document.getElementById("cls-track-select")?.value || "12";
  const classes = state.classesMap[track] || [];
  const allMembers = Object.values(state.usersMap).filter(u => u.role === "student" || u.role === "teacher");
  populateTargetClassDropdown();

  if (!classes.length) {
    box.innerHTML = `<div class="muted">Chưa có lớp nào trong hạng mục này.</div>`;
    return;
  }

  box.innerHTML = classes.map(cls => {
    const canEdit = canManageTrackOrClass(track, cls);
    const displayTitle = /^lớp\s+/i.test(cls.name || "") ? cls.name : `Lớp ${cls.name}`;
    const stuChips = cls.students.map(uname => {
      const mObj = allMembers.find(s => (s.username || "").toLowerCase() === String(uname).toLowerCase());
      const label = mObj ? `${mObj.name} (@${mObj.username})` : `@${uname}`;
      const chipCls = mObj && mObj.role === "teacher" ? "chip-success" : "chip-primary";
      const rmBtn = canEdit
        ? `<button type="button" style="border:none;background:none;color:inherit;cursor:pointer;font-weight:800;" onclick="removeStudentFromClass('${track}', '${cls.id}', '${escapeHtml(uname)}')" title="Xóa khỏi lớp">×</button>`
        : "";
      return `<span class="chip ${chipCls}" style="gap:6px;">${escapeHtml(label)} ${rmBtn}</span>`;
    }).join("");

    return `
      <div class="scoring-box" style="margin-bottom:0;background:var(--surface-solid);border:1px solid var(--border);">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <strong><i class="fa-solid fa-users-rectangle"></i> ${escapeHtml(displayTitle)} (${cls.students.length} thành viên)</strong>
          ${canEdit ? `
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;flex:1;justify-content:flex-end;">
              <div class="cls-search-wrap">
                <input type="text" class="input-sm" placeholder="🔍 Tìm tên hoặc @username để thêm..."
                  onfocus="onClassMemberSearchInput('${track}', '${cls.id}', this)"
                  oninput="onClassMemberSearchInput('${track}', '${cls.id}', this)"
                  onblur="closeClassMemberSearch('${cls.id}')" />
                <div class="cls-search-results" id="cls-res-${cls.id}"></div>
              </div>
              <button type="button" class="btn btn-danger btn-xs" onclick="deleteClassRoom('${track}', '${cls.id}')" title="Giải tán lớp">
                <i class="fa-solid fa-trash"></i> Xóa lớp
              </button>
            </div>
          ` : `<span class="muted">Chỉ giáo viên phụ trách / Quản trị được chỉnh sửa</span>`}
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">${stuChips || `<span class="muted">Chưa có thành viên trong lớp này.</span>`}</div>
      </div>
    `;
  }).join("");
}


async function toggleMemberClassTrack(uid, track, enabled) {
  const member = state.usersMap[uid];
  if (!member) return;
  const set = new Set(member.grantedTracks || []);
  if (member.role === "student" && ["10", "11", "12"].includes(String(member.grade))) {
    set.add(String(member.grade));
  }
  if (enabled) {
    set.add(track);
    if (member.role === "student" && ["10", "11", "12"].includes(track)) {
      member.grade = track;
    }
  } else {
    set.delete(track);
    if (member.role === "student" && String(member.grade) === track) {
      const fallback = ["10", "11", "12"].find(g => set.has(g)) || "12";
      member.grade = fallback;
    }
  }
  member.grantedTracks = Array.from(set);
  state.usersMap[uid] = member;
  if (state.user && state.user.uid === uid) state.user = { ...member };
  saveAndBroadcast("perm");
  if (isFirebaseLive) {
    await fbDb.collection("users").doc(uid).set({ grade: member.grade, grantedTracks: member.grantedTracks }, { merge: true }).catch(() => {});
  }
  renderAccountsTable();
  const label = ["10", "11", "12"].includes(track) ? `Lớp ${track}` : `Ôn ${track}`;
  showToast(`${enabled ? "Đã thêm" : "Đã gỡ"} @${member.username} ${enabled ? "vào" : "khỏi"} ${label}`, "success");
}

async function adminResetPassword(uid) {
  if (!state.user || state.user.role !== "admin") return;
  const member = state.usersMap[uid];
  if (!member) return;
  const newPass = prompt(`Nhập mật khẩu mới cho ${member.name} (@${member.username}) (tối thiểu 6 ký tự):`);
  if (!newPass) return;
  if (newPass.length < 6) return showToast("Mật khẩu phải từ 6 ký tự trở lên!", "warn");
  member.passHash = await CryptoEngine.pbkdf2Hex(`${member.username}::${newPass}`, _OM_VAULT.s2, 1000);
  state.usersMap[uid] = member;
  saveAndBroadcast("pw_reset");
  if (isFirebaseLive && fbDb) {
    await fbDb.collection("users").doc(uid).set({ passHash: member.passHash }, { merge: true }).catch(() => {});
  }
  showToast(`Đã đặt lại mật khẩu mới cho @${member.username}!`, "success");
}

async function deleteAccountRecord(uid) {
  if (!state.user || state.user.role !== "admin") return;
  const target = state.usersMap[uid];
  if (!target) return;
  if (!confirm(`Xóa vĩnh viễn tài khoản "${target.name}" (@${target.username})?`)) return;
  delete state.usersMap[uid];
  saveAndBroadcast("user_delete");
  if (isFirebaseLive) await fbDb.collection("users").doc(uid).delete().catch(() => {});
  renderAccountsTable();
  showToast(`Đã xóa tài khoản @${target.username}`, "info");
}

function renderStudentPicker(containerId, selectedList = [], inputId = "st-whitelist-input") {
  const box = document.getElementById(containerId);
  if (!box) return;
  const students = Object.values(state.usersMap).filter(u => u.role === "student");
  if (!students.length) {
    box.innerHTML = `<span class="muted">Chưa có học sinh đăng ký.</span>`;
    return;
  }
  const selSet = new Set(selectedList.map(x => x.toLowerCase()));
  box.innerHTML = students.map(s => `
    <label class="stu-pick-chip">
      <input type="checkbox" value="${s.username}" ${selSet.has(s.username.toLowerCase()) ? "checked" : ""} onchange="syncStudentPickerToInput('${containerId}', '${inputId}')" />
      <span>${escapeHtml(s.name)} (@${escapeHtml(s.username)} • L${s.grade})</span>
    </label>
  `).join("");
}

function syncStudentPickerToInput(containerId, inputId) {
  const checked = Array.from(document.querySelectorAll(`#${containerId} input:checked`)).map(i => i.value);
  const inp = document.getElementById(inputId);
  if (inp) inp.value = checked.join(", ");
}

// ---------------- ĐIỀU HƯỚNG & DANH SÁCH ĐỀ ----------------
function switchView(viewId) {
  const targetEl = document.getElementById(`view-${viewId}`);
  if (!targetEl) viewId = "dashboard";
  const isStaff = state.user && (state.user.role === "admin" || state.user.role === "teacher");
  if (viewId === "studio" && !isStaff) {
    viewId = "dashboard";
  }
  try { localStorage.setItem("om_v8_active_view", viewId); } catch (_) {}
  document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach(n => n.classList.toggle("active", n.dataset.view === viewId));
  document.getElementById(`view-${viewId}`).classList.add("active");
  document.getElementById("sidebar").classList.remove("open");
  if (viewId === "studio") {
    renderMonitorTable();
    renderAccountsTable();
    renderClassManagerUI();
    renderTeacherClassesPickerForCreate();
    renderManageSetsTable();
    renderStudioNotifyTab();
    renderStudentPicker("st-student-picker", []);
    populateTargetClassDropdown();
    onStudioModeChange();
    if (isFirebaseLive) forceCloudSyncNow(false);
  }
  if (viewId === "history") {
    renderHistory();
    if (isFirebaseLive) forceCloudSyncNow(false);
  }
}

function openGradeFilter(grade) {
  switchView("exams");
  const btn = document.querySelector(`#exam-grade-pills .pill[data-g="${grade}"]`);
  renderExamCatalog(grade, btn);
}

function formatDateTimeVN(ts) {
  if (!ts) return "";
  const d = new Date(Number(ts));
  if (isNaN(d.getTime())) return "";
  const pad = n => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()}`;
}

function toDatetimeLocalValue(ts) {
  if (!ts) return "";
  const d = new Date(Number(ts));
  if (isNaN(d.getTime())) return "";
  const pad = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function setHasEssay(set) {
  if (!set) return false;
  return !!set.hasEssay || !!(set.essayHTML && set.essayHTML.trim()) || (set.questions || []).some(q => q.part === 4);
}

function getExamWindowState(set) {
  if (!set || set.mode !== "exam") return { status: "open", reason: "" };
  const now = Date.now();
  const openAt = set.openAt ? Number(set.openAt) : 0;
  const closeAt = set.closeAt ? Number(set.closeAt) : 0;
  if (openAt && now < openAt) {
    return { status: "upcoming", reason: `Chưa mở phòng (Mở lúc ${formatDateTimeVN(openAt)})` };
  }
  if (closeAt && now > closeAt) {
    return { status: "closed", reason: `Phòng thi đã đóng lúc ${formatDateTimeVN(closeAt)}` };
  }
  return { status: "open", reason: "" };
}

function setCardHTML(s) {
  const isExam = s.mode === "exam";
  const isStaff = state.user && (state.user.role === "admin" || state.user.role === "teacher");
  const hasEssay = setHasEssay(s);
  const hasSol = !!s.hasSolution || (s.questions || []).some(q => q.solution && q.solution.trim());
  const acc = canAccessSet(s);
  const win = isExam ? getExamWindowState(s) : { status: "open", reason: "" };
  const canEnterNow = acc.allowed && (isStaff || win.status === "open");

  let scheduleHtml = "";
  if (isExam && (s.openAt || s.closeAt)) {
    const parts = [];
    if (s.openAt) parts.push(`Mở: ${formatDateTimeVN(s.openAt)}`);
    if (s.closeAt) parts.push(`Đóng: ${formatDateTimeVN(s.closeAt)}`);
    scheduleHtml = `<div class="exam-schedule-note"><i class="fa-regular fa-calendar-clock"></i> <span>${parts.join(" • ")}</span></div>`;
  }

  const lockReason = !acc.allowed ? acc.reason : (!isStaff && win.status !== "open" ? win.reason : "");

  const actionBtn = canEnterNow
    ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:auto;">
         <button class="btn btn-primary ripple" style="flex:1;" onclick="${isExam ? `startExam('${s.id}')` : `startPractice('${s.id}')`}">
           <i class="fa-solid fa-play"></i> ${isExam ? "Vào phòng khảo thí" : "Bắt đầu luyện đề"}
         </button>
       </div>`
    : `<button class="btn btn-locked btn-block" onclick="notifyLockedSet('${s.id}')">
         <i class="fa-solid fa-lock"></i> ${!state.user ? "Đăng nhập" : (win.status === "upcoming" ? "Chưa đến giờ mở" : win.status === "closed" ? "Đã đóng phòng" : "Chưa cấp quyền")}
       </button>`;

  return `
    <div class="exam-card glass ${canEnterNow ? "" : "card-locked"}">
      <div class="exam-card-top">
        <span class="exam-code-tag">${escapeHtml(s.code)}</span>
        <div style="display:flex;gap:5px;flex-wrap:wrap;">
          ${isExam && s.scoresPublished ? `<span class="chip chip-success"><i class="fa-solid fa-ranking-star"></i> Đã công bố điểm</span>` : ""}
          ${isExam && s.solutionPublished ? `<span class="chip chip-success"><i class="fa-solid fa-check-double"></i> Đã công bố ĐA</span>` : ""}
          ${!isExam && hasSol ? `<span class="chip chip-success"><i class="fa-solid fa-book-open"></i> Có lời giải</span>` : ""}
          ${hasEssay ? `<span class="chip chip-warn">Tự luận</span>` : ""}
          <span class="chip chip-primary">${gradeBadgeLabel(s.grade)}</span>
        </div>
      </div>
      <h3>${escapeHtml(s.title)}</h3>
      <div class="exam-meta-row">
        <span><i class="fa-regular fa-clock"></i> ${s.duration} phút</span>
        <span><i class="fa-solid fa-list-ol"></i> ${s.questionCount ?? (s.questions || []).length} câu</span>
        <span><i class="fa-solid ${isExam ? 'fa-shield-halved' : 'fa-compass-drafting'}"></i> ${isExam ? "Khảo thí" : "Luyện đề"}</span>
      </div>
      ${scheduleHtml}
      ${lockReason ? `<div class="exam-lock-note"><i class="fa-solid fa-lock"></i> <span>${escapeHtml(lockReason)}</span></div>` : ""}
      ${actionBtn}
    </div>
  `;
}

function notifyLockedSet(setId) {
  const set = state.sets.find(s => s.id === setId);
  if (!state.user) {
    showToast("Vui lòng đăng nhập!", "warn");
    document.getElementById("auth-modal").style.display = "grid";
    return;
  }
  const acc = canAccessSet(set);
  if (!acc.allowed) return showToast(acc.reason || "Bạn chưa được cấp quyền!", "warn");
  const win = getExamWindowState(set);
  if (win.status !== "open") return showToast(win.reason, "warn");
}

function refreshAllViews() {
  const curUid = state.user ? state.user.uid : "guest-local";
  const mySubs = state.submissions.filter(s => s.uid === curUid);
  document.getElementById("stat-exams-done").textContent = mySubs.length;
  document.getElementById("stat-avg-score").textContent = mySubs.length ? (mySubs.reduce((a, b) => a + Number(b.score || 0), 0) / mySubs.length).toFixed(2) : "0.0";
  document.getElementById("stat-best-score").textContent = mySubs.length ? Math.max(...mySubs.map(x => Number(x.score || 0))).toFixed(2) : "0.0";
  const totalSetsEl = document.getElementById("stat-total-sets");
  if (totalSetsEl) totalSetsEl.textContent = state.sets.length;

  const emptyMsg = `<div class="panel glass muted" style="grid-column:1/-1;text-align:center;padding:18px;">Chưa có đề nào.</div>`;
  document.getElementById("dashboard-exams-list").innerHTML = state.sets.length ? state.sets.slice(0, 6).map(setCardHTML).join("") : emptyMsg;
  renderPracticeCatalog(localStorage.getItem("om_v8_practice_grade") || "ALL");
  renderExamCatalog(localStorage.getItem("om_v8_exam_grade") || "ALL");
  renderHistory();
  renderMonitorTable();
  renderManageSetsTable();
  renderAccountsTable();
  updateNotificationBadge();
}

function renderPracticeCatalog(grade = "ALL", btn = null) {
  try { localStorage.setItem("om_v8_practice_grade", grade); } catch (_) {}
  const pillsWrap = document.getElementById("practice-grade-pills");
  if (pillsWrap) {
    pillsWrap.querySelectorAll(".pill").forEach(p => p.classList.toggle("active", p.dataset.g === grade));
  } else if (btn) {
    btn.parentElement.querySelectorAll(".pill").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
  }
  const list = state.sets.filter(s => s.mode === "practice" && (grade === "ALL" || s.grade === grade));
  document.getElementById("practice-catalog-list").innerHTML = list.map(setCardHTML).join("") || `<div class="panel glass muted">Chưa có bộ luyện đề nào.</div>`;
}

function renderExamCatalog(grade = "ALL", btn = null) {
  try { localStorage.setItem("om_v8_exam_grade", grade); } catch (_) {}
  const pillsWrap = document.getElementById("exam-grade-pills");
  if (pillsWrap) {
    pillsWrap.querySelectorAll(".pill").forEach(p => p.classList.toggle("active", p.dataset.g === grade));
  } else if (btn) {
    btn.parentElement.querySelectorAll(".pill").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
  }
  const list = state.sets.filter(s => s.mode === "exam" && (grade === "ALL" || s.grade === grade));
  document.getElementById("exam-catalog-list").innerHTML = list.map(setCardHTML).join("") || `<div class="panel glass muted">Chưa có kỳ thi nào.</div>`;
}

function joinByRoomCode() {
  const code = document.getElementById("quick-room-code").value.trim().toUpperCase();
  if (!code) return showToast("Nhập mã phòng!", "warn");
  const found = state.sets.find(s => s.code.toUpperCase() === code);
  if (!found) return showToast("Không tìm thấy mã phòng: " + code, "error");
  const acc = canAccessSet(found);
  if (!acc.allowed) { notifyLockedSet(found.id); return; }
  if (found.mode === "exam") startExam(found.id); else startPractice(found.id);
}

function handleGlobalSearch(kw) {
  const q = kw.trim().toLowerCase();
  const list = q ? state.sets.filter(s => s.title.toLowerCase().includes(q) || s.code.toLowerCase().includes(q) || s.grade.toLowerCase().includes(q)) : state.sets.slice(0, 6);
  document.getElementById("dashboard-exams-list").innerHTML = list.map(setCardHTML).join("") || `<p class="muted">Không tìm thấy đề phù hợp.</p>`;
}


function getPartMeta(part) {
  if (part === 1) return { short: "Phần I • NLC", full: "Phần I: Trắc nghiệm nhiều lựa chọn" };
  if (part === 2) return { short: "Phần II • Đúng / Sai", full: "Phần II: Trắc nghiệm Đúng / Sai" };
  if (part === 3) return { short: "Phần III • Trả lời ngắn", full: "Phần III: Trả lời ngắn" };
  return { short: "Phần IV • Tự luận", full: "Phần IV: Tự luận (Không tính điểm tự động)" };
}

function getQuestionLocalInfo(questions, globalIdx) {
  const q = questions[globalIdx];
  if (!q) return { part: 1, localNum: globalIdx + 1, partTotal: questions.length, meta: getPartMeta(1) };
  let localNum = 0, partTotal = 0;
  questions.forEach((item, idx) => {
    if (item.part === q.part) {
      partTotal++;
      if (idx <= globalIdx) localNum++;
    }
  });
  return { part: q.part, localNum, partTotal, meta: getPartMeta(q.part) };
}

function groupQuestionsByPart(questions) {
  const order = [1, 2, 3, 4];
  const groups = [];
  for (const p of order) {
    const items = [];
    questions.forEach((q, idx) => {
      if (q.part === p) items.push({ q, globalIdx: idx, localNum: items.length + 1 });
    });
    if (items.length) groups.push({ part: p, meta: getPartMeta(p), items });
  }
  return groups;
}

function canViewPracticeSolution(setId) {
  if (!state.user) return false;
  if (state.user.role === "admin" || state.user.role === "teacher") return true;
  if (state.pracSession.active && state.pracSession.set && state.pracSession.set.id === setId && state.pracSession.submitted) {
    return true;
  }
  return state.submissions.some(s => s.examId === setId && s.uid === state.user.uid);
}

// ---------------- CHẾ ĐỘ LUYỆN ĐỀ ----------------
function normalizeShortAns(s) {
  return String(s || "").trim().replace(/\s+/g, "").replace(/\./g, ",");
}

function sanitizeShortInput(el) {
  let v = el.value.replace(/\./g, ",").replace(/[^0-9,-]/g, "");
  if (v.indexOf("-") > 0) v = v.replace(/-/g, "");
  const firstComma = v.indexOf(",");
  if (firstComma !== -1) v = v.slice(0, firstComma + 1) + v.slice(firstComma + 1).replace(/,/g, "");
  if (el.value !== v) el.value = v;
  return v;
}

function evaluateAnyQuestion(q, ua, sc) {
  if (q.part === 4) {
    return { isCorrect: true, earned: 0, rightCount: 0, isEssay: true };
  }
  if (q.part === 1) {
    const ok = ua === q.answer;
    return { isCorrect: ok, earned: ok ? (sc.p1 || 0.25) : 0, rightCount: ok ? 1 : 0 };
  }
  if (q.part === 2) {
    const map = ua || {};
    let r = 0;
    q.statements.forEach((st, idx) => { if (map[idx] === st.answer) r++; });
    const ratio = [0, 0.1, 0.25, 0.5, 1.0][r] || 0;
    return { isCorrect: r === q.statements.length, earned: Number(((sc.p2 || 1.0) * ratio).toFixed(2)), rightCount: r };
  }
  const ok = normalizeShortAns(ua) === normalizeShortAns(q.answer);
  return { isCorrect: ok, earned: ok ? (sc.p3 || 0.5) : 0, rightCount: ok ? 1 : 0 };
}

function getPracticeCompletionStats() {
  const ps = state.pracSession;
  const gradedQs = (ps.questions || []).filter(q => q.part !== 4);
  const answeredCount = gradedQs.filter(hasPracticeAnswer).length;
  const total = gradedQs.length;
  const pct = total ? Math.round((answeredCount / total) * 100) : 100;
  const enough = total === 0 || (answeredCount / total) >= 0.7;
  return { answeredCount, total, pct, enough };
}

function updatePracticeUnlockChip() {
  const chip = document.getElementById("prac-unlock-chip");
  const ps = state.pracSession;
  if (!chip) return;
  const isStaff = state.user && (state.user.role === "teacher" || state.user.role === "admin");
  if (!ps.active || isStaff) {
    chip.style.display = "none";
    return;
  }
  const st = getPracticeCompletionStats();
  chip.style.display = "inline-flex";
  chip.classList.toggle("unlock-ready", st.enough || ps.solutionUnlocked);
  if (ps.submitted) {
    chip.innerHTML = ps.solutionUnlocked
      ? `<i class="fa-solid fa-lock-open"></i> Đã mở đáp án (${st.pct}%)`
      : `<i class="fa-solid fa-lock"></i> Chưa đủ 70% (${st.pct}%)`;
    return;
  }
  if (st.enough) {
    chip.innerHTML = `<i class="fa-solid fa-lock-open"></i> Đã làm ${st.answeredCount}/${st.total} (${st.pct}%) — Đủ mở đáp án`;
  } else {
    chip.innerHTML = `<i class="fa-solid fa-lock"></i> Đã làm ${st.answeredCount}/${st.total} (${st.pct}% / 70%)`;
  }
}

async function startPractice(setId, customQuestions = null, isRetryWrong = false) {
  const set = state.sets.find(s => s.id === setId);
  if (!set) return;
  const acc = canAccessSet(set);
  if (!acc.allowed) { notifyLockedSet(setId); return; }
  if (!customQuestions) {
    const loadedOk = await ensureExamQuestionsLoaded(set);
    if (!loadedOk) return;
  }

  const qs = customQuestions ? customQuestions : JSON.parse(JSON.stringify(set.questions || []));
  if (!qs.length && !(set.essayHTML && set.essayHTML.trim())) {
    return showToast("Đề này chưa có câu hỏi!", "warn");
  }

  const qTimes = {};
  qs.forEach(q => { qTimes[q.id] = 0; });

  state.pracSession = {
    active: true, set, questions: qs, idx: 0, answers: {},
    scores: {}, qTimes, timeLeft: (Number(set.duration) || 60) * 60, timerId: null,
    submitted: false, isRetryWrong,
    solutionUnlocked: false, unlockReason: ""
  };

  document.getElementById("practice-overlay").style.display = "flex";
  document.getElementById("prac-active-title").textContent = isRetryWrong ? `[Sửa sai] ${set.title}` : set.title;
  document.getElementById("prac-result-banner").style.display = "none";
  document.getElementById("prac-submit-btn").style.display = "inline-flex";
  document.getElementById("prac-retry-wrong-btn").style.display = "none";

  const essayEl = document.getElementById("prac-essay-stage");
  if (set.essayHTML && set.essayHTML.trim()) {
    essayEl.style.display = "block";
    essayEl.innerHTML = `
      <div class="part-banner"><i class="fa-solid fa-pen-fancy"></i> PHẦN TỰ LUẬN (KHÔNG TÍNH ĐIỂM TỰ ĐỘNG)</div>
      <div class="q-content">${set.essayHTML}</div>`;
    renderMath(essayEl);
  } else {
    essayEl.style.display = "none";
  }

  updatePracticeUnlockChip();

  clearInterval(state.pracSession.timerId);
  state.pracSession.timerId = setInterval(() => {
    const ps = state.pracSession;
    if (!ps.active || ps.submitted) return;
    const curQ = ps.questions[ps.idx];
    if (curQ) {
      ps.qTimes[curQ.id] = (ps.qTimes[curQ.id] || 0) + 1;
      const qTimerEl = document.getElementById("prac-q-timer");
      if (qTimerEl) qTimerEl.textContent = fmtMMSS(ps.qTimes[curQ.id]);
    }
    const totEl = document.getElementById("prac-timer");
    if (totEl) totEl.textContent = fmtMMSS(ps.timeLeft);
    if (ps.timeLeft <= 0) {
      clearInterval(ps.timerId);
      submitPracticeSession(true);
      return;
    }
    ps.timeLeft--;
  }, 1000);

  renderPracticeView(true);
}

function renderPracticeView(animatePage = false) {
  const ps = state.pracSession;
  const qs = ps.questions;
  const stage = document.getElementById("prac-question-stage");
  if (!qs.length) {
    stage.style.display = "none";
    return;
  }
  stage.style.display = "block";
  if (animatePage) {
    stage.classList.remove("q-stage-anim");
    void stage.offsetWidth;
    stage.classList.add("q-stage-anim");
  }

  const q = qs[ps.idx];
  document.getElementById("prac-q-timer").textContent = fmtMMSS(ps.qTimes[q.id] || 0);
  document.getElementById("prac-timer").textContent = fmtMMSS(ps.timeLeft);
  updatePracticeUnlockChip();

  const curInfo = getQuestionLocalInfo(qs, ps.idx);
  document.getElementById("prac-active-sub").textContent = `${curInfo.meta.full} • Câu ${curInfo.localNum}/${curInfo.partTotal}`;
  document.getElementById("prac-strip-nums").innerHTML = qs.map((item, i) => {
    const hasAns = hasPracticeAnswer(item);
    let cls = i === ps.idx ? "current" : "";
    if (ps.submitted) {
      if (item.part === 4) {
        cls = (i === ps.idx ? "current " : "") + "essay-num";
      } else {
        const res = evaluatePracticeQuestion(item);
        cls = (i === ps.idx ? "current " : "") + (res.isCorrect ? "right" : "wrong");
      }
    } else if (item.part === 4 && i !== ps.idx) {
      cls = "essay-num";
    } else if (hasAns && i !== ps.idx) {
      cls = "picked";
    }
    const lbl = item.part === 4 ? `TL${getQuestionLocalInfo(qs, i).localNum}` : (i + 1);
    return `<button type="button" class="strip-num ${cls.trim()}" onclick="jumpPractice(${i})" title="${getPartMeta(item.part).short}">${lbl}</button>`;
  }).join("");

  stage.innerHTML = renderSinglePracticeQuestionHTML(q, ps.idx);
  renderMath(stage);
}

function renderSinglePracticeQuestionHTML(q, i) {
  const ps = state.pracSession;
  const userAns = ps.answers[q.id];
  const isSub = ps.submitted;
  const isStaff = state.user && (state.user.role === "teacher" || state.user.role === "admin");
  const canSeeSol = isSub && (isStaff || ps.solutionUnlocked);
  const evalRes = isSub ? evaluatePracticeQuestion(q) : null;
  const qInfo = getQuestionLocalInfo(ps.questions, i);
  let bodyHTML = "";
  let feedbackHTML = "";

  if (q.part === 1) {
    bodyHTML = `<div class="options-grid">
      ${(q.options || []).map((o, oi) => {
        const isSel = userAns === oi;
        let cls = isSel ? "selected" : "";
        let rightIcon = isSel ? `<span class="opt-check-icon"><i class="fa-solid fa-check"></i></span>` : "";
        if (isSub) {
          if (canSeeSol && oi === q.answer) {
            cls = "correct";
            rightIcon = `<span class="opt-tag ok"><i class="fa-solid fa-check"></i> Đúng</span>`;
          } else if (isSel && oi === q.answer) {
            cls = "correct";
            rightIcon = `<span class="opt-tag ok"><i class="fa-solid fa-check"></i> Đúng</span>`;
          } else if (isSel) {
            cls = "wrong";
            rightIcon = `<span class="opt-tag bad"><i class="fa-solid fa-xmark"></i> Sai</span>`;
          } else { cls = ""; rightIcon = ""; }
        }
        return `<button type="button" class="opt-btn ${cls}" onclick="selectPracMC('${q.id}', ${oi}, ${i})">
          <span class="opt-key">${"ABCD"[oi]}</span>
          <span style="flex:1;">${o}</span>
          ${rightIcon}
        </button>`;
      }).join("")}
    </div>`;
    if (isSub) {
      feedbackHTML = evalRes.isCorrect
        ? `<div class="chip chip-success" style="margin-top:12px;"><i class="fa-solid fa-check"></i> Đúng (+${evalRes.earned}đ)</div>`
        : `<div class="chip chip-danger" style="margin-top:12px;"><i class="fa-solid fa-xmark"></i> Sai${canSeeSol ? ` — Đáp án đúng: ${"ABCD"[q.answer]}` : ""}</div>`;
    }
  } else if (q.part === 2) {
    const map = userAns || {};
    bodyHTML = (q.statements || []).map((st, si) => {
      const picked = map[si];
      let rowCls = picked !== undefined ? "tf-picked" : "";
      let stTag = "";
      if (isSub) {
        const ok = picked === st.answer;
        rowCls = ok ? "tf-ok" : "tf-bad";
        if (canSeeSol) stTag = `<span class="chip ${ok ? 'chip-success' : 'chip-danger'}" style="margin-left:8px;">Đáp án: ${st.answer ? "Đúng" : "Sai"}</span>`;
      }
      return `<div class="tf-row ${rowCls}">
        <div style="flex:1;"><strong>${st.label})</strong> ${st.text} ${stTag}</div>
        <div class="tf-actions">
          <button type="button" class="tf-btn ${picked === true ? 'active-t' : ''}" onclick="selectPracTF('${q.id}', ${si}, true, ${i})">Đúng</button>
          <button type="button" class="tf-btn ${picked === false ? 'active-f' : ''}" onclick="selectPracTF('${q.id}', ${si}, false, ${i})">Sai</button>
        </div>
      </div>`;
    }).join("");
    if (isSub) {
      feedbackHTML = `<div class="chip ${evalRes.isCorrect ? 'chip-success' : 'chip-warn'}" style="margin-top:10px;">Đạt ${evalRes.earned}đ (${evalRes.rightCount}/4 ý đúng)</div>`;
    }
  } else if (q.part === 4) {
    bodyHTML = `<div class="zalo-note"><i class="fa-solid fa-pen-fancy"></i> Câu hỏi tự luận (không tính điểm tự động). Học sinh tự trình bày ra giấy rồi đối chiếu lời giải chi tiết sau khi nộp bài.</div>`;
    if (isSub) {
      feedbackHTML = `<div class="chip chip-primary" style="margin-top:10px;"><i class="fa-solid fa-circle-info"></i> Phần tự luận — không tính điểm tự động</div>`;
    }
  } else {
    bodyHTML = `<div class="short-input-wrap">
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
        <input type="text" class="short-input ${userAns ? 'has-val' : ''}" value="${escapeHtml(userAns || "")}" placeholder="Nhập kết quả..." oninput="inputPracShort('${q.id}', this)" />
        ${userAns && !isSub ? `<span class="opt-check-icon"><i class="fa-solid fa-check"></i></span>` : ""}
      </div>
    </div>`;
    if (isSub) {
      feedbackHTML = evalRes.isCorrect
        ? `<div class="chip chip-success" style="margin-top:12px;"><i class="fa-solid fa-check"></i> Đúng (+${evalRes.earned}đ)</div>`
        : `<div class="chip chip-danger" style="margin-top:12px;"><i class="fa-solid fa-xmark"></i> Sai${canSeeSol ? ` — Đáp án đúng: <strong>${escapeHtml(q.answer)}</strong>` : ""}</div>`;
    }
  }

  let solHTML = "";
  if (isSub) {
    if (canSeeSol) {
      solHTML = `
        <div class="solution-box">
          <strong><i class="fa-solid fa-lightbulb"></i> LỜI GIẢI CHI TIẾT:</strong>
          <div style="margin-top:6px;">${q.solution && q.solution.trim() ? q.solution : "<span class='muted'>Chưa có lời giải chi tiết cho câu hỏi này.</span>"}</div>
        </div>`;
    } else {
      solHTML = `
        <div class="solution-locked-box">
          <i class="fa-solid fa-shield-halved"></i>
          <div>
            <strong>Đáp án chi tiết đang bị khóa</strong>
            <div style="margin-top:3px;">${escapeHtml(ps.unlockReason || "Bạn cần hoàn thành trọn vẹn ít nhất 70% số câu hỏi rồi nhấn Nộp bài để mở khóa đáp án chi tiết!")}</div>
          </div>
        </div>`;
    }
  }

  const totalQ = ps.questions.length;
  return `
    <div>
      <div class="part-banner">${qInfo.meta.full}</div>
      <div class="q-header">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong style="font-size:16.5px;">${q.part === 4 ? `Câu tự luận ${qInfo.localNum} / ${qInfo.partTotal}` : `Câu ${qInfo.localNum} / ${qInfo.partTotal}`}</strong>
          <span class="chip chip-primary">${qInfo.meta.short}</span>
        </div>
      </div>
      <div class="q-content">${q.text}</div>
      ${bodyHTML}
      ${feedbackHTML}
      ${solHTML}
      <div class="q-nav-footer">
        <button type="button" class="btn btn-ghost btn-sm ripple" ${i === 0 ? "disabled" : ""} onclick="stepPracticeQuestion(-1)">
          <i class="fa-solid fa-arrow-left"></i> Câu trước
        </button>
        <span class="muted">Câu ${i + 1} / ${totalQ}</span>
        ${i < totalQ - 1
          ? `<button type="button" class="btn btn-primary btn-sm ripple" onclick="stepPracticeQuestion(1)">Câu tiếp theo <i class="fa-solid fa-arrow-right"></i></button>`
          : (!isSub
              ? `<button type="button" class="btn btn-success btn-sm ripple" onclick="submitPracticeSession(false)"><i class="fa-solid fa-paper-plane"></i> Nộp & Chấm</button>`
              : `<span class="chip chip-success">Đã hoàn thành</span>`)}
      </div>
    </div>
  `;
}

function hasPracticeAnswer(q) {
  if (q.part === 4) return false;
  const a = state.pracSession.answers[q.id];
  if (q.part === 1) return a !== undefined;
  if (q.part === 2) return a && Object.keys(a).length === (q.statements || []).length;
  return typeof a === "string" && a.trim() !== "";
}

function evaluatePracticeQuestion(q) {
  const sc = state.pracSession.set.scoring || { p1: 0.25, p2: 1.0, p3: 0.5 };
  return evaluateAnyQuestion(q, state.pracSession.answers[q.id], sc);
}

function selectPracMC(qId, oi, idx) {
  const ps = state.pracSession;
  if (ps.submitted) return;
  ps.idx = idx;
  ps.answers[qId] = oi;
  renderPracticeView(false);
}

function selectPracTF(qId, si, val, idx) {
  const ps = state.pracSession;
  if (ps.submitted) return;
  ps.idx = idx;
  if (!ps.answers[qId]) ps.answers[qId] = {};
  ps.answers[qId][si] = val;
  renderPracticeView(false);
}

function inputPracShort(qId, el) {
  const ps = state.pracSession;
  if (ps.submitted) return;
  ps.answers[qId] = sanitizeShortInput(el);
  updatePracticeUnlockChip();
}

function submitPracticeSession(force = false) {
  const ps = state.pracSession;
  if (!ps.questions.length || ps.submitted) return;
  const isStaff = state.user && (state.user.role === "teacher" || state.user.role === "admin");
  const st = getPracticeCompletionStats();
  const willUnlock = isStaff || ps.isRetryWrong || st.enough;

  let unlockReason = "";
  if (!willUnlock) {
    unlockReason = `Bạn mới hoàn thành trọn vẹn ${st.answeredCount}/${st.total} câu (${st.pct}%). Quy định hệ thống: cần hoàn thành ít nhất 70% số câu hỏi rồi nộp bài mới mở khóa đáp án chi tiết!`;
  }

  if (!force) {
    const warnMsg = willUnlock
      ? `Bạn đã hoàn thành ${st.answeredCount}/${st.total} câu (${st.pct}%). Nộp bài để chấm điểm và mở khóa đáp án chi tiết?`
      : `CHƯA ĐỦ ĐIỀU KIỆN MỞ ĐÁP ÁN CHI TIẾT:\n${unlockReason}\n\nNếu bạn vẫn bấm OK để nộp ngay bây giờ, hệ thống sẽ chấm điểm nhưng KHÓA LỜI GIẢI CHI TIẾT. Bấm Cancel (Hủy) để tiếp tục làm bài.`;
    if (!confirm(warnMsg)) return;
  }

  let total = 0, maxP = 0, okCnt = 0, wrongQs = [];
  const sc = ps.set.scoring || { p1: 0.25, p2: 1.0, p3: 0.5, scaleMode: "raw" };

  const details = ps.questions.map(q => {
    const res = evaluatePracticeQuestion(q);
    ps.scores[q.id] = res.earned;
    total += res.earned;
    if (q.part !== 4) maxP += q.part === 1 ? (sc.p1 || 0.25) : q.part === 2 ? (sc.p2 || 1.0) : (sc.p3 || 0.5);
    if (q.part !== 4) { if (res.isCorrect) okCnt++; else wrongQs.push(q); }
    return {
      q,
      ua: ps.answers[q.id] !== undefined ? JSON.parse(JSON.stringify(ps.answers[q.id])) : null,
      earned: res.earned,
      isCorrect: res.isCorrect,
      spent: ps.qTimes[q.id] || 0
    };
  });

  const finalScore = sc.scaleMode === "scale10" && maxP > 0 ? Number(((total / maxP) * 10).toFixed(2)) : Number(total.toFixed(2));
  ps.submitted = true;
  ps.solutionUnlocked = willUnlock;
  ps.unlockReason = unlockReason;
  clearInterval(ps.timerId);
  updatePracticeUnlockChip();

  const banner = document.getElementById("prac-result-banner");
  banner.style.display = "flex";
  banner.innerHTML = `
    <div>
      <strong style="font-size:16px;color:var(--primary);">Điểm: ${finalScore}</strong>
      <div class="muted">Đúng tuyệt đối ${okCnt}/${st.total} câu • Đã hoàn thành ${st.answeredCount}/${st.total} (${st.pct}%)</div>
      ${!willUnlock ? `<div style="color:var(--danger);font-size:12px;font-weight:700;margin-top:4px;"><i class="fa-solid fa-lock"></i> ${escapeHtml(unlockReason)}</div>` : `<div style="color:var(--success);font-size:12px;font-weight:700;margin-top:4px;"><i class="fa-solid fa-lock-open"></i> Đã mở khóa đáp án & lời giải chi tiết!</div>`}
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
      ${!willUnlock ? `<button type="button" class="btn btn-primary btn-sm ripple" onclick="startPractice('${ps.set.id}')"><i class="fa-solid fa-rotate-right"></i> Làm lại cho đủ 70%</button>` : ""}
      ${wrongQs.length ? `<button type="button" class="btn btn-warning btn-sm ripple" onclick="startRetryWrongFromPractice()"><i class="fa-solid fa-wrench"></i> Sửa lỗi ${wrongQs.length} câu sai</button>` : `<span class="chip chip-success">Làm đúng hết!</span>`}
    </div>
  `;

  document.getElementById("prac-submit-btn").style.display = "none";
  document.getElementById("prac-retry-wrong-btn").style.display = wrongQs.length ? "inline-flex" : "none";

  const uid = state.user ? state.user.uid : "guest-local";
  const studentName = state.user ? state.user.name : "Học sinh";
  const sub = {
    id: "sub-" + Date.now(), uid, studentName,
    examId: ps.set.id, examTitle: ps.isRetryWrong ? `[Sửa sai] ${ps.set.title}` : ps.set.title,
    mode: "practice", score: finalScore, wrongCount: wrongQs.length,
    completedPct: st.pct, solutionUnlocked: willUnlock, unlockReason,
    status: "Luyện đề", details, submittedAt: Date.now()
  };
  state.submissions.unshift(sub);
  saveAndBroadcast("practice_submit");
  if (isFirebaseLive && fbDb) {
    fbDb.collection("submissions").doc(sub.id).set(buildSafeCloudSubmission(sub)).catch((err) => console.warn("Sub sync err:", err));
  }
  refreshAllViews();
  renderPracticeView(false);
}

function startRetryWrongFromPractice() {
  const ps = state.pracSession;
  const wrongQs = ps.questions.filter(q => q.part !== 4 && !evaluatePracticeQuestion(q).isCorrect);
  if (!wrongQs.length) return showToast("Không có câu sai nào!", "info");
  startPractice(ps.set.id, JSON.parse(JSON.stringify(wrongQs)), true);
  showToast(`Đang luyện sửa lỗi ${wrongQs.length} câu sai!`, "info");
}

function switchPracticeIndex(newIdx) {
  const ps = state.pracSession;
  if (newIdx < 0 || newIdx >= ps.questions.length || newIdx === ps.idx) return;
  ps.idx = newIdx;
  renderPracticeView(true);
}

function jumpPractice(i) { switchPracticeIndex(i); }
function stepPracticeQuestion(d) { switchPracticeIndex(state.pracSession.idx + d); }

function closePracticeSession() {
  clearInterval(state.pracSession.timerId);
  state.pracSession.active = false;
  document.getElementById("practice-overlay").style.display = "none";
  if (_pendingSwReload) { _pendingSwReload = false; window.location.reload(); return; }
  checkAndShowUnreadNotifPopup();
}

// ---------------- PHÒNG KHẢO THÍ NGHIÊM NGẶT (CHẶN ESC / CHUYỂN TAB / CHUYỂN DESKTOP, TRUẤT QUYỀN NGAY LẬP TỨC, XEM LẠI CHI TIẾT) ----------------
function isMobileOrTabletDevice() {
  const ua = navigator.userAgent || "";
  const isTouchMac = navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1;
  return /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini/i.test(ua) || isTouchMac;
}

function getActiveFullscreenElement() {
  return document.fullscreenElement || document.webkitFullscreenElement || document.mozFullScreenElement || document.msFullscreenElement || null;
}

async function tryEnterExamFullscreen(modal) {
  if (!modal) return false;
  const req = modal.requestFullscreen || modal.webkitRequestFullscreen || modal.mozRequestFullScreen || modal.msRequestFullscreen;
  if (!req) return false;
  try {
    await req.call(modal);
    return !!getActiveFullscreenElement();
  } catch (_) {
    return false;
  }
}

async function startExam(setId) {
  if (!state.user) {
    showToast("Vui lòng đăng nhập!", "warn");
    document.getElementById("auth-modal").style.display = "grid";
    return;
  }
  const set = state.sets.find(s => s.id === setId);
  if (!set) return;
  const acc = canAccessSet(set);
  if (!acc.allowed) { notifyLockedSet(setId); return; }
  const isStaff = state.user && (state.user.role === "admin" || state.user.role === "teacher");
  const win = getExamWindowState(set);
  if (!isStaff && win.status !== "open") { showToast(win.reason, "warn"); return; }

  const isMobile = isMobileOrTabletDevice();
  const isStandalone = isRunningAsInstalledApp();
  const modal = document.getElementById("exam-modal");

  // Trên máy tính (trình duyệt thường): gọi requestFullscreen ngay trong sự kiện click trước khi await tải đề
  let enteredFs = false;
  if (!isMobile && !isStandalone) {
    modal.style.display = "flex";
    enteredFs = await tryEnterExamFullscreen(modal);
  }

  const loadedOk = await ensureExamQuestionsLoaded(set);
  if (!loadedOk) {
    if (!isMobile && !isStandalone) {
      modal.style.display = "none";
      if (getActiveFullscreenElement() && document.exitFullscreen) {
        try { await document.exitFullscreen(); } catch (_) {}
      }
    }
    return;
  }

  const qs = JSON.parse(JSON.stringify(set.questions || []));
  if (!qs.length && !(set.essayHTML && set.essayHTML.trim())) {
    if (!isMobile && !isStandalone) modal.style.display = "none";
    return showToast("Đề thi chưa có câu hỏi!", "warn");
  }
  const qTimes = {};
  qs.forEach(q => { qTimes[q.id] = 0; });

  document.getElementById("practice-overlay").style.display = "none";
  modal.style.display = "flex";
  document.getElementById("exam-room-badge").textContent = set.code;
  document.getElementById("exam-active-title").textContent = set.title;
  document.getElementById("exam-viol-count").textContent = "0";
  document.getElementById("exam-viol-max").textContent = set.maxViolations || 3;
  document.getElementById("anticheat-lock").style.display = "none";

  // Thử lại fullscreen trên desktop nếu chưa vào được; trên điện thoại/iPad/PWA không bắt buộc Fullscreen API (tránh báo vi phạm oan)
  if (!isMobile && !isStandalone && !enteredFs) {
    enteredFs = await tryEnterExamFullscreen(modal);
  }
  if (!isMobile && navigator.keyboard && navigator.keyboard.lock) {
    try { await navigator.keyboard.lock(["Escape", "F11", "Tab"]); } catch (_) {}
  }

  state.examSession = {
    active: true, set, questions: qs, answers: {}, flags: {},
    activeIdx: 0, qTimes, timeLeft: (Number(set.duration) || 60) * 60,
    timerId: null, violations: [], submitting: false, disqualified: false,
    isMobile, requireFullscreen: !isMobile && !isStandalone && !!getActiveFullscreenElement(),
    lockedWarning: false, startedAt: Date.now()
  };

  const partRec = {
    id: `${set.id}_${state.user.uid}`, uid: state.user.uid, studentName: state.user.name,
    examId: set.id, examTitle: set.title, status: "Đang làm bài",
    score: "-", violations: 0, updatedAt: Date.now()
  };
  state.participants = [partRec, ...state.participants.filter(p => p.id !== partRec.id)];
  saveAndBroadcast("participant");
  if (isFirebaseLive) fbDb.collection("participants").doc(partRec.id).set(partRec).catch(() => {});

  renderExamSinglePage(true);
  renderExamPalette();
  startExamTimer();
  attachAntiCheatListeners();
}

function renderExamSinglePage(animatePage = false) {
  const pane = document.getElementById("exam-questions-pane");
  const ses = state.examSession;
  const qs = ses.questions;
  const idx = ses.activeIdx;

  let qCardHtml = "";
  if (qs.length) {
    const q = qs[idx];
    const qInfo = getQuestionLocalInfo(qs, idx);
    const saved = ses.answers[q.id];
    const flagged = !!ses.flags[q.id];
    let inputHTML = "";

    if (q.part === 1) {
      inputHTML = `<div class="options-grid">
        ${(q.options || []).map((opt, oi) => {
          const isSel = saved === oi;
          return `<button type="button" class="opt-btn ${isSel ? 'selected' : ''}" onclick="setExamAnswer('${q.id}', ${oi}, ${idx})">
            <span class="opt-key">${"ABCD"[oi]}</span>
            <span style="flex:1;">${opt}</span>
            ${isSel ? `<span class="opt-check-icon"><i class="fa-solid fa-check"></i></span>` : ""}
          </button>`;
        }).join("")}
      </div>`;
    } else if (q.part === 2) {
      const map = saved || {};
      inputHTML = (q.statements || []).map((st, si) => {
        const picked = map[si];
        return `<div class="tf-row ${picked !== undefined ? 'tf-picked' : ''}">
          <div style="flex:1;"><strong>${st.label})</strong> ${st.text}</div>
          <div class="tf-actions">
            <button type="button" class="tf-btn ${picked === true ? 'active-t' : ''}" onclick="setExamTFAnswer('${q.id}', ${si}, true, ${idx})">Đúng</button>
            <button type="button" class="tf-btn ${picked === false ? 'active-f' : ''}" onclick="setExamTFAnswer('${q.id}', ${si}, false, ${idx})">Sai</button>
          </div>
        </div>`;
      }).join("");
    } else if (q.part === 4) {
      inputHTML = `<div class="zalo-note"><i class="fa-solid fa-pen-fancy"></i> Phần IV: Câu hỏi tự luận (không tính điểm tự động). Thí sinh trình bày ra giấy thi.</div>`;
    } else {
      inputHTML = `<div class="short-input-wrap">
        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
          <input type="text" class="short-input ${saved ? 'has-val' : ''}" value="${escapeHtml(saved || "")}" placeholder="Nhập kết quả..." oninput="setExamShortAnswer('${q.id}', this, ${idx})" />
          ${saved ? `<span class="opt-check-icon"><i class="fa-solid fa-check"></i></span>` : ""}
        </div>
      </div>`;
    }

    const curQEl = document.getElementById("exam-cur-q-timer");
    if (curQEl) curQEl.textContent = fmtMMSS(ses.qTimes[q.id] || 0);

    qCardHtml = `
      <div class="exam-q-card ${animatePage ? 'q-stage-anim' : ''}">
        <div class="part-banner">${qInfo.meta.full}</div>
        <div class="q-header">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong style="font-size:16.5px;">${q.part === 4 ? `Câu tự luận ${qInfo.localNum} / ${qInfo.partTotal}` : `Câu ${qInfo.localNum} / ${qInfo.partTotal}`}</strong>
            <span class="chip chip-primary">${qInfo.meta.short}</span>
          </div>
          <button type="button" class="btn btn-sm ${flagged ? 'btn-warning' : 'btn-ghost'}" onclick="toggleExamFlag('${q.id}')">
            <i class="fa-solid fa-flag"></i> ${flagged ? "Đã đánh dấu" : "Xem lại"}
          </button>
        </div>
        <div class="q-content">${q.text}</div>
        ${inputHTML}
        <div class="q-nav-footer">
          <button type="button" class="btn btn-ghost btn-sm ripple" ${idx === 0 ? "disabled" : ""} onclick="stepExamQuestion(-1)">
            <i class="fa-solid fa-arrow-left"></i> Câu trước
          </button>
          <span class="muted">Tổng thể: ${idx + 1} / ${qs.length}</span>
          ${idx < qs.length - 1
            ? `<button type="button" class="btn btn-primary btn-sm ripple" onclick="stepExamQuestion(1)">Câu tiếp theo <i class="fa-solid fa-arrow-right"></i></button>`
            : `<button type="button" class="btn btn-danger btn-sm ripple" onclick="confirmSubmitExam(false)"><i class="fa-solid fa-paper-plane"></i> Nộp bài</button>`}
        </div>
      </div>`;
  }

  let essayBlock = "";
  if (ses.set.essayHTML && ses.set.essayHTML.trim()) {
    essayBlock = `
      <div class="essay-box">
        <div class="part-banner"><i class="fa-solid fa-pen-fancy"></i> PHẦN TỰ LUẬN</div>
        <div class="q-content">${ses.set.essayHTML}</div>
        <div class="zalo-note"><i class="fa-solid fa-comment-dots"></i> Làm bài tự luận ra giấy và chụp ảnh gửi riêng qua Zalo cho giáo viên.</div>
      </div>`;
  }

  pane.innerHTML = qCardHtml + essayBlock;
  renderMath(pane);
}

function setExamAnswer(qId, val, idx) {
  const ses = state.examSession;
  ses.activeIdx = idx;
  ses.answers[qId] = val;
  
  renderExamSinglePage(false);
  renderExamPalette();
}

function setExamTFAnswer(qId, si, val, idx) {
  const ses = state.examSession;
  ses.activeIdx = idx;
  if (!ses.answers[qId]) ses.answers[qId] = {};
  ses.answers[qId][si] = val;
  
  renderExamSinglePage(false);
  renderExamPalette();
}

function setExamShortAnswer(qId, el, idx) {
  const ses = state.examSession;
  ses.activeIdx = idx;
  ses.answers[qId] = sanitizeShortInput(el);
  renderExamPalette();
}

function toggleExamFlag(qId) {
  state.examSession.flags[qId] = !state.examSession.flags[qId];
  renderExamSinglePage(false);
  renderExamPalette();
}

function isQDone(q) {
  if (q.part === 4) return false;
  const a = state.examSession.answers[q.id];
  if (q.part === 1) return a !== undefined;
  if (q.part === 2) return a && Object.keys(a).length === (q.statements || []).length;
  return typeof a === "string" && a.trim() !== "";
}

function renderExamPalette() {
  const qs = state.examSession.questions;
  const autoQs = qs.filter(q => q.part !== 4);
  const done = autoQs.filter(isQDone).length;
  document.getElementById("exam-progress-text").textContent = `${done}/${autoQs.length || qs.length}`;
  document.getElementById("exam-progress-fill").style.width = `${(autoQs.length || qs.length) ? (done / (autoQs.length || qs.length)) * 100 : 0}%`;

  const groups = groupQuestionsByPart(qs);
  document.getElementById("exam-palette-grid").innerHTML = groups.map(grp => `
    <div class="palette-part-block">
      <div class="palette-part-title">
        <span>${grp.meta.short}</span>
        <span class="muted">${grp.items.length} câu</span>
      </div>
      <div class="palette-grid">
        ${grp.items.map(({ q, globalIdx, localNum }) => {
          const cls = [
            state.examSession.flags[q.id] ? "flag" : (q.part === 4 ? "rev-essay" : isQDone(q) ? "done" : ""),
            globalIdx === state.examSession.activeIdx ? "active" : ""
          ].join(" ").trim();
          return `<button type="button" class="pal-btn ${cls}" onclick="focusExamQuestion(${globalIdx})">${localNum}</button>`;
        }).join("")}
      </div>
    </div>
  `).join("");
}

function focusExamQuestion(i) {
  const ses = state.examSession;
  if (i < 0 || i >= ses.questions.length) return;
  ses.activeIdx = i;
  renderExamSinglePage(true);
  renderExamPalette();
}

function stepExamQuestion(d) {
  focusExamQuestion(state.examSession.activeIdx + d);
}

function startExamTimer() {
  clearInterval(state.examSession.timerId);
  state.examSession.timerId = setInterval(() => {
    const ses = state.examSession;
    if (!ses.active) return;

    // Giám sát liên tục trạng thái rời phòng thi (không phạt oan trên điện thoại khi không hỗ trợ Fullscreen API hoặc khi đang hiện hộp cảnh báo)
    const pastGrace = !ses.startedAt || (Date.now() - ses.startedAt > 2200);
    if (!ses.submitting && !ses.disqualified && !ses.lockedWarning && pastGrace) {
      if (document.hidden) {
        recordExamViolation("Chuyển sang tab/ứng dụng khác hoặc thoát ra màn hình chính.");
      } else if (!ses.isMobile && !document.hasFocus()) {
        recordExamViolation("Cửa sổ phòng thi bị mất tiêu điểm / chuyển ứng dụng hoặc chuyển Desktop.");
      } else if (ses.requireFullscreen && !getActiveFullscreenElement()) {
        recordExamViolation("Thoát khỏi chế độ toàn màn hình phòng thi (ESC).");
      }
    }

    const activeQ = ses.questions[ses.activeIdx];
    if (activeQ) {
      ses.qTimes[activeQ.id] = (ses.qTimes[activeQ.id] || 0) + 1;
      const formatted = fmtMMSS(ses.qTimes[activeQ.id]);

      const topTag = document.getElementById("exam-cur-q-timer");
      if (topTag) topTag.textContent = formatted;
    }
    document.getElementById("exam-time-text").textContent = fmtMMSS(ses.timeLeft);
    document.getElementById("exam-timer").classList.toggle("urgent", ses.timeLeft <= 300);
    if (ses.timeLeft <= 0) { clearInterval(ses.timerId); confirmSubmitExam(true, "Hết giờ"); return; }
    ses.timeLeft--;
  }, 1000);
}

function adjustExamFont(d) {
  const cur = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--exam-font-size")) || 15.5;
  document.documentElement.style.setProperty("--exam-font-size", `${Math.min(22, Math.max(13, cur + d))}px`);
}

let lastViol = 0;
function onFsChange() {
  const ses = state.examSession;
  if (ses.active && !ses.submitting && !ses.lockedWarning && ses.requireFullscreen && !getActiveFullscreenElement()) {
    recordExamViolation("Nhấn ESC hoặc thoát chế độ Toàn màn hình.");
  }
}
function onVisChange() {
  const ses = state.examSession;
  if (ses.active && !ses.submitting && document.hidden) {
    recordExamViolation("Chuyển sang tab khác hoặc rời khỏi ứng dụng thi.");
  }
}
function onWinBlur() {
  const ses = state.examSession;
  if (!ses.active || ses.submitting || ses.lockedWarning) return;
  if (ses.startedAt && Date.now() - ses.startedAt < 2200) return;
  if (ses.isMobile) {
    // Trên điện thoại, chỉ ghi vi phạm nếu thực sự rời tab/ứng dụng (tránh báo oan khi hiện bàn phím ảo hoặc thanh địa chỉ)
    setTimeout(() => {
      if (state.examSession.active && !state.examSession.submitting && !state.examSession.lockedWarning && document.hidden) {
        recordExamViolation("Chuyển sang ứng dụng khác hoặc rời khỏi màn hình thi.");
      }
    }, 350);
    return;
  }
  recordExamViolation("Chuyển sang cửa sổ khác hoặc chuyển Desktop ảo.");
}
function onBeforeUnloadExam(e) {
  if (state.examSession.active && !state.examSession.submitting) {
    e.preventDefault();
    e.returnValue = "";
  }
}
function attachAntiCheatListeners() {
  document.addEventListener("fullscreenchange", onFsChange);
  document.addEventListener("webkitfullscreenchange", onFsChange);
  document.addEventListener("visibilitychange", onVisChange);
  window.addEventListener("blur", onWinBlur);
  window.addEventListener("beforeunload", onBeforeUnloadExam);
}
function detachAntiCheatListeners() {
  document.removeEventListener("fullscreenchange", onFsChange);
  document.removeEventListener("webkitfullscreenchange", onFsChange);
  document.removeEventListener("visibilitychange", onVisChange);
  window.removeEventListener("blur", onWinBlur);
  window.removeEventListener("beforeunload", onBeforeUnloadExam);
  if (navigator.keyboard && navigator.keyboard.unlock) {
    try { navigator.keyboard.unlock(); } catch (_) {}
  }
}

function recordExamViolation(reason) {
  const ses = state.examSession;
  if (!ses.active || ses.submitting || ses.disqualified || ses.lockedWarning) return;
  if (Date.now() - lastViol < 1500) return;
  lastViol = Date.now();

  ses.violations.push({ time: new Date().toLocaleTimeString("vi-VN"), reason });
  
  const c = ses.violations.length, max = Number(ses.set.maxViolations) || 3;

  const pIdx = state.participants.findIndex(p => p.id === `${ses.set.id}_${state.user.uid}`);
  if (pIdx !== -1) {
    state.participants[pIdx].violations = c;
    state.participants[pIdx].status = c >= max ? "Bị truất quyền thi" : `Cảnh báo (${c}/${max})`;
    saveAndBroadcast("participant");
  }

  document.getElementById("exam-viol-count").textContent = c;
  document.getElementById("lock-viol-display").textContent = `${c}/${max}`;

  if (c >= max) {
    disqualifyExamSession(reason, c, max);
    return;
  }

  ses.lockedWarning = true;
  document.getElementById("anticheat-title").textContent = "CẢNH BÁO VI PHẠM QUY CHẾ!";
  document.getElementById("anticheat-reason").textContent = reason;
  const actBtn = document.getElementById("anticheat-action-btn");
  actBtn.className = "btn btn-primary ripple";
  actBtn.innerHTML = `<i class="fa-solid fa-expand"></i> Quay lại phòng thi ngay`;
  actBtn.onclick = resumeExamFullscreen;
  document.getElementById("anticheat-lock").style.display = "grid";
}

function disqualifyExamSession(reason, c, max) {
  const ses = state.examSession;
  ses.disqualified = true;
  ses.active = false;
  clearInterval(ses.timerId);
  detachAntiCheatListeners();

  // Hủy toàn bộ bài làm hiện tại -> Bắt buộc thí sinh phải vào thi lại từ đầu
  ses.answers = {};
  const partRec = {
    id: `${ses.set.id}_${state.user.uid}`, uid: state.user.uid, studentName: state.user.name,
    examId: ses.set.id, examTitle: ses.set.title, status: "Bị truất quyền thi",
    score: 0, violations: c, updatedAt: Date.now()
  };
  state.participants = [partRec, ...state.participants.filter(p => p.id !== partRec.id)];
  saveAndBroadcast("disqualified");
  if (isFirebaseLive) {
    fbDb.collection("participants").doc(partRec.id).set(partRec).catch(() => {});
  }

  document.getElementById("anticheat-title").textContent = "TRUẤT QUYỀN THI NGAY LẬP TỨC!";
  document.getElementById("anticheat-reason").innerHTML =
    `Bạn đã vi phạm quy chế <strong>${c}/${max}</strong> lần (${escapeHtml(reason)}).<br/>Toàn bộ bài làm hiện tại đã bị hủy bỏ. Bạn bắt buộc phải thi lại từ đầu!`;
  const actBtn = document.getElementById("anticheat-action-btn");
  actBtn.className = "btn btn-danger ripple";
  actBtn.innerHTML = `<i class="fa-solid fa-rotate-right"></i> Rời phòng & Thi lại từ đầu`;
  actBtn.onclick = exitDisqualifiedExam;
  document.getElementById("anticheat-lock").style.display = "grid";
  refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
}

async function exitDisqualifiedExam() {
  if (document.fullscreenElement) { try { await document.exitFullscreen(); } catch (_) {} }
  document.getElementById("anticheat-lock").style.display = "none";
  document.getElementById("exam-modal").style.display = "none";
  const actBtn = document.getElementById("anticheat-action-btn");
  actBtn.className = "btn btn-primary ripple";
  showToast("Đã truất quyền thi do vi phạm quy chế. Bạn phải thi lại từ đầu!", "error");
}

async function resumeExamFullscreen() {
  const m = document.getElementById("exam-modal");
  const ses = state.examSession;
  if (ses.requireFullscreen && !getActiveFullscreenElement()) {
    await tryEnterExamFullscreen(m);
  }
  ses.lockedWarning = false;
  lastViol = Date.now();
  document.getElementById("anticheat-lock").style.display = "none";
}

async function confirmSubmitExam(force = false, statusNote = "Hoàn thành") {
  const ses = state.examSession;
  if (ses.disqualified) return;
  if (!force && !confirm("Bạn chắc chắn muốn nộp bài thi khảo thí?")) return;

  ses.submitting = true; ses.active = false;
  clearInterval(ses.timerId); detachAntiCheatListeners();

  const sc = ses.set.scoring || { p1: 0.25, p2: 1.0, p3: 0.5, scaleMode: "raw" };
  let total = 0, maxP = 0;
  const details = ses.questions.map(q => {
    const ua = ses.answers[q.id];
    const res = evaluateAnyQuestion(q, ua, sc);
    if (q.part !== 4) maxP += q.part === 1 ? (sc.p1 || 0.25) : q.part === 2 ? (sc.p2 || 1.0) : (sc.p3 || 0.5);
    total += res.earned;
    return {
      q,
      ua: ua !== undefined ? JSON.parse(JSON.stringify(ua)) : null,
      earned: res.earned,
      isCorrect: res.isCorrect,
      spent: ses.qTimes[q.id] || 0
    };
  });

  const finalScore = sc.scaleMode === "scale10" && maxP > 0 ? Number(((total / maxP) * 10).toFixed(2)) : Number(total.toFixed(2));

  if (document.fullscreenElement) { try { await document.exitFullscreen(); } catch (_) {} }
  document.getElementById("exam-modal").style.display = "none";

  const hasEssay = setHasEssay(ses.set);
  const finalStatus = hasEssay && statusNote === "Hoàn thành" ? "Chờ chấm tự luận" : statusNote;

  const sub = {
    id: "sub-" + Date.now(), uid: state.user.uid, studentName: state.user.name,
    examId: ses.set.id, examTitle: ses.set.title, mode: "exam",
    mcScore: finalScore, essayScore: null, essayGraded: !hasEssay, essayNote: "", hasEssay,
    score: finalScore, violations: ses.violations, status: finalStatus,
    details, submittedAt: Date.now()
  };
  state.submissions.unshift(sub);

  const partRec = {
    id: `${ses.set.id}_${state.user.uid}`, subId: sub.id, uid: state.user.uid, studentName: state.user.name,
    examId: ses.set.id, examTitle: ses.set.title, status: finalStatus,
    mcScore: finalScore, essayScore: null, essayGraded: !hasEssay, hasEssay,
    score: finalScore, violations: ses.violations.length, updatedAt: Date.now()
  };
  state.participants = [partRec, ...state.participants.filter(p => p.id !== partRec.id)];
  saveAndBroadcast("submit");
  if (isFirebaseLive) {
    fbDb.collection("submissions").doc(sub.id).set(buildSafeCloudSubmission(sub)).catch((err) => console.warn("Sub sync err:", err));
    fbDb.collection("participants").doc(partRec.id).set(partRec).catch(() => {});
  }

  
  // Hiển thị ngay kết quả kèm toàn bộ chi tiết từng câu đúng/sai và lời giải như Luyện đề
  showSubmissionResultModal(sub);
  refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
}

function formatUserAnswerSummary(d) {
  const q = d.q, ua = d.ua;
  if (q.part === 4) {
    return `<span class="chip chip-primary">Câu hỏi tự luận (không tính điểm tự động)</span>`;
  }
  if (q.part === 1) {
    const uStr = ua !== null && ua !== undefined ? `<strong>${"ABCD"[ua]}</strong>` : `<span class="muted">Bỏ trống</span>`;
    const cStr = `<strong>${"ABCD"[q.answer]}</strong>`;
    return `Bạn chọn: ${uStr} &nbsp;•&nbsp; Đáp án đúng: <span style="color:var(--success)">${cStr}</span>`;
  }
  if (q.part === 2) {
    const map = ua || {};
    const uArr = (q.statements || []).map((st, idx) => `${st.label}:${map[idx] === true ? "Đ" : map[idx] === false ? "S" : "-"}`).join(" ");
    const cArr = (q.statements || []).map(st => `${st.label}:${st.answer ? "Đ" : "S"}`).join(" ");
    return `Bạn chọn: <strong>${uArr}</strong> &nbsp;•&nbsp; Đáp án đúng: <span style="color:var(--success)"><strong>${cArr}</strong></span>`;
  }
  const uStr = ua ? `<strong>${escapeHtml(ua)}</strong>` : `<span class="muted">Bỏ trống</span>`;
  return `Bạn nhập: ${uStr} &nbsp;•&nbsp; Đáp án đúng: <span style="color:var(--success)"><strong>${escapeHtml(q.answer)}</strong></span>`;
}

function showSubmissionResultModal(sub) {
  const details = sub.details || [];
  if (!details.length) {
    showToast("Bài nộp này chưa có dữ liệu chi tiết câu hỏi.", "info");
    return;
  }
  state.reviewSession = { active: true, sub, idx: 0 };
  const ov = document.getElementById("exam-review-overlay");
  if (!ov) return;

  const isExam = sub.mode === "exam";
  const graded = details.filter(d => d.q && d.q.part !== 4);
  const rightCount = graded.filter(d => d.isCorrect).length;

  document.getElementById("rev-mode-badge").textContent = isExam ? "XEM LẠI KHẢO THÍ" : "XEM LẠI LUYỆN ĐỀ";
  document.getElementById("rev-active-title").textContent = `${sub.examTitle} — ${sub.studentName || ""}`;
  const isStaffRev = state.user && (state.user.role === "admin" || state.user.role === "teacher");
  const revSetObj = state.sets.find(s => s.id === sub.examId);
  const hideRevScore = isExam && !isStaffRev && revSetObj && !revSetObj.scoresPublished;
  document.getElementById("rev-score-pill").textContent = hideRevScore
    ? "Điểm: Chờ công bố"
    : (isExam && sub.hasEssay && sub.essayGraded
        ? `Tổng: ${sub.score} (TN: ${sub.mcScore ?? 0} + TL: ${sub.essayScore ?? 0})`
        : `Điểm: ${sub.score}`);
  document.getElementById("rev-summary-pill").textContent = `Đúng ${rightCount}/${graded.length} câu`;
  document.getElementById("rev-progress-text").textContent = `${details.length} câu`;

  ov.style.display = "flex";
  renderReviewPalette();
  renderReviewQuestion(true);
}

function closeReviewOverlay() {
  state.reviewSession.active = false;
  const ov = document.getElementById("exam-review-overlay");
  if (ov) ov.style.display = "none";
  if (_pendingSwReload) { _pendingSwReload = false; window.location.reload(); return; }
  checkAndShowUnreadNotifPopup();
}

function jumpReviewQuestion(i) {
  const rs = state.reviewSession;
  if (!rs.sub || !rs.sub.details) return;
  if (i < 0 || i >= rs.sub.details.length) return;
  rs.idx = i;
  renderReviewPalette();
  renderReviewQuestion(true);
}

function stepReviewQuestion(d) {
  jumpReviewQuestion(state.reviewSession.idx + d);
}

function renderReviewPalette() {
  const rs = state.reviewSession;
  if (!rs.sub || !rs.sub.details) return;
  const details = rs.sub.details;
  const qs = details.map(d => d.q);
  const groups = groupQuestionsByPart(qs);

  document.getElementById("rev-palette-grid").innerHTML = groups.map(grp => `
    <div class="palette-part-block">
      <div class="palette-part-title">
        <span>${grp.meta.short}</span>
        <span class="muted">${grp.items.length} câu</span>
      </div>
      <div class="palette-grid">
        ${grp.items.map(({ q, globalIdx, localNum }) => {
          const d = details[globalIdx];
          const statusCls = q.part === 4 ? "rev-essay" : (d.isCorrect ? "rev-ok" : "rev-bad");
          const activeCls = globalIdx === rs.idx ? "active" : "";
          return `<button type="button" class="pal-btn ${statusCls} ${activeCls}" onclick="jumpReviewQuestion(${globalIdx})">${localNum}</button>`;
        }).join("")}
      </div>
    </div>
  `).join("");
}

function renderReviewQuestion(animatePage = false) {
  const rs = state.reviewSession;
  if (!rs.sub || !rs.sub.details || !rs.sub.details.length) return;
  const sub = rs.sub;
  const details = sub.details;
  const idx = rs.idx;
  const d = details[idx];
  const q = d.q;
  const qs = details.map(x => x.q);
  const qInfo = getQuestionLocalInfo(qs, idx);
  const isExam = sub.mode === "exam";
  const isStaff = state.user && (state.user.role === "admin" || state.user.role === "teacher");
  const setObj = state.sets.find(s => s.id === sub.examId);
  const canSeeSolution = isStaff || (isExam ? (setObj ? !!setObj.solutionPublished : false) : (sub.solutionUnlocked !== false));
  const pane = document.getElementById("rev-questions-pane");

  let bodyHTML = "";
  let feedbackHTML = "";

  if (q.part === 1) {
    bodyHTML = `<div class="options-grid">
      ${(q.options || []).map((opt, oi) => {
        const isCorrectOpt = oi === q.answer;
        const isUserOpt = d.ua === oi;
        let cls = (canSeeSolution && isCorrectOpt) ? "correct" : (isUserOpt ? (isCorrectOpt ? "correct" : "wrong") : "");
        let badge = (canSeeSolution && isCorrectOpt)
          ? `<span class="opt-tag ok"><i class="fa-solid fa-check"></i> Đáp án đúng</span>`
          : (isUserOpt ? (isCorrectOpt ? `<span class="opt-tag ok"><i class="fa-solid fa-check"></i> Đúng</span>` : `<span class="opt-tag bad"><i class="fa-solid fa-xmark"></i> Bạn chọn</span>`) : "");
        return `<div class="opt-btn ${cls}" style="cursor:default;">
          <span class="opt-key">${"ABCD"[oi]}</span>
          <span style="flex:1;">${opt}</span>
          ${badge}
        </div>`;
      }).join("")}
    </div>`;
    feedbackHTML = d.isCorrect
      ? `<div class="chip chip-success" style="margin-top:12px;"><i class="fa-solid fa-check"></i> Đúng (+${d.earned}đ)</div>`
      : `<div class="chip chip-danger" style="margin-top:12px;"><i class="fa-solid fa-xmark"></i> Sai — Bạn chọn: ${d.ua !== null && d.ua !== undefined ? "ABCD"[d.ua] : "Bỏ trống"}${canSeeSolution ? ` • Đáp án đúng: ${"ABCD"[q.answer]}` : ""}</div>`;
  } else if (q.part === 2) {
    const map = d.ua || {};
    let rCnt = 0;
    bodyHTML = (q.statements || []).map((st, si) => {
      const picked = map[si];
      const ok = picked === st.answer;
      if (ok) rCnt++;
      const rowCls = ok ? "tf-ok" : "tf-bad";
      const pickTxt = picked === true ? "Đúng" : picked === false ? "Sai" : "Chưa chọn";
      return `<div class="tf-row ${rowCls}">
        <div style="flex:1;">
          <strong>${st.label})</strong> ${st.text}
          <div style="margin-top:5px;display:flex;gap:6px;flex-wrap:wrap;">
            <span class="chip ${ok ? 'chip-success' : 'chip-danger'}">Bạn chọn: ${pickTxt}</span>
            ${canSeeSolution ? `<span class="chip chip-primary">Đáp án đúng: ${st.answer ? "Đúng" : "Sai"}</span>` : ""}
          </div>
        </div>
      </div>`;
    }).join("");
    feedbackHTML = `<div class="chip ${d.isCorrect ? 'chip-success' : 'chip-warn'}" style="margin-top:10px;">Đạt ${d.earned}đ (${rCnt}/${(q.statements || []).length} ý đúng)</div>`;
  } else if (q.part === 4) {
    bodyHTML = `<div class="zalo-note"><i class="fa-solid fa-pen-fancy"></i> Phần tự luận (không tính điểm tự động).</div>`;
  } else {
    bodyHTML = `<div style="font-size:14px;padding:12px 14px;border-radius:10px;background:var(--bg-base);border:1px solid var(--border);">
      Bạn nhập: ${d.ua ? `<strong>${escapeHtml(d.ua)}</strong>` : `<span class="muted">Bỏ trống</span>`}
      ${canSeeSolution ? ` &nbsp;•&nbsp; Đáp án đúng: <span style="color:var(--success)"><strong>${escapeHtml(q.answer)}</strong></span>` : ""}
    </div>`;
    feedbackHTML = d.isCorrect
      ? `<div class="chip chip-success" style="margin-top:12px;"><i class="fa-solid fa-check"></i> Đúng (+${d.earned}đ)</div>`
      : `<div class="chip chip-danger" style="margin-top:12px;"><i class="fa-solid fa-xmark"></i> Sai${canSeeSolution ? ` — Đáp án đúng: <strong>${escapeHtml(q.answer)}</strong>` : ""}</div>`;
  }

  let solutionSection = "";
  if (canSeeSolution) {
    solutionSection = `
      <div class="solution-box">
        <strong><i class="fa-solid fa-lightbulb"></i> LỜI GIẢI CHI TIẾT:</strong>
        <div style="margin-top:6px;">${q.solution && q.solution.trim() ? q.solution : "<span class='muted'>Chưa có lời giải chi tiết cho câu hỏi này.</span>"}</div>
      </div>`;
  } else if (isExam) {
    solutionSection = `
      <div class="solution-locked-box">
        <i class="fa-solid fa-lock"></i>
        <div>
          <strong>Chưa công bố đáp án chi tiết</strong>
          <div style="margin-top:3px;">Giáo viên / Quản trị viên chưa công bố đáp án cho kỳ khảo thí này. Bạn sẽ nhận được thông báo ngay khi đáp án được công bố!</div>
        </div>
      </div>`;
  } else {
    solutionSection = `
      <div class="solution-locked-box">
        <i class="fa-solid fa-shield-halved"></i>
        <div>
          <strong>Đáp án chi tiết đang bị khóa (Chống làm bừa / khoanh lụi)</strong>
          <div style="margin-top:3px;">${escapeHtml(sub.unlockReason || "Bài làm này chưa đủ thời gian tối thiểu hoặc bỏ trống quá nhiều câu. Hãy làm lại nghiêm túc để mở khóa đáp án!")}</div>
        </div>
      </div>`;
  }

  let extraEssayBlock = "";
  if (setObj && setObj.essayHTML && setObj.essayHTML.trim()) {
    extraEssayBlock = `
      <div class="essay-box" style="margin-top:12px;">
        <div class="part-banner"><i class="fa-solid fa-pen-fancy"></i> PHẦN TỰ LUẬN ĐÍNH KÈM (KHÔNG TÍNH ĐIỂM TỰ ĐỘNG)</div>
        <div class="q-content">${setObj.essayHTML}</div>
      </div>`;
  }

  pane.innerHTML = `
    <div class="exam-q-card ${animatePage ? 'q-stage-anim' : ''}">
      <div class="part-banner">${qInfo.meta.full}</div>
      <div class="q-header">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong style="font-size:16.5px;">${q.part === 4 ? `Câu tự luận ${qInfo.localNum} / ${qInfo.partTotal}` : `Câu ${qInfo.localNum} / ${qInfo.partTotal}`}</strong>
          <span class="chip chip-primary">${qInfo.meta.short}</span>
          <span class="muted"><i class="fa-regular fa-clock"></i> Thời gian làm: ${fmtMMSS(d.spent || 0)}</span>
        </div>
        ${q.part !== 4 ? `<span class="chip ${d.isCorrect ? 'chip-success' : 'chip-danger'}">${d.isCorrect ? "Đúng" : "Sai"} (+${d.earned}đ)</span>` : `<span class="chip chip-primary">Tự luận (0đ tự động)</span>`}
      </div>
      <div class="q-content">${q.text}</div>
      ${bodyHTML}
      ${feedbackHTML}
      ${solutionSection}
      <div class="q-nav-footer">
        <button type="button" class="btn btn-ghost btn-sm ripple" ${idx === 0 ? "disabled" : ""} onclick="stepReviewQuestion(-1)">
          <i class="fa-solid fa-arrow-left"></i> Câu trước
        </button>
        <span class="muted">Câu ${idx + 1} / ${details.length}</span>
        ${idx < details.length - 1
          ? `<button type="button" class="btn btn-primary btn-sm ripple" onclick="stepReviewQuestion(1)">Câu tiếp theo <i class="fa-solid fa-arrow-right"></i></button>`
          : `<button type="button" class="btn btn-ghost btn-sm ripple" onclick="closeReviewOverlay()"><i class="fa-solid fa-check"></i> Hoàn tất xem lại</button>`}
      </div>
    </div>
    ${extraEssayBlock}
  `;
  renderMath(pane);
}

// ---------------- KHUNG FORM SOẠN TRỰC TIẾP DÀNH CHO GIÁO VIÊN + ĐỌC FILE WORD (.DOCX) ----------------
function addManualQuestionCard(part = 1) {
  const newQ = {
    id: "mq-" + Date.now() + "-" + Math.floor(Math.random() * 1000),
    part,
    text: "",
    options: part === 1 ? ["", "", "", ""] : [],
    statements: part === 2 ? [
      { label: "a", text: "", answer: true },
      { label: "b", text: "", answer: false },
      { label: "c", text: "", answer: true },
      { label: "d", text: "", answer: false }
    ] : [],
    answer: part === 1 ? 0 : "",
    solution: ""
  };
  state.parsedWordQuestions.push(newQ);
  document.getElementById("word-preview-area").style.display = "block";
  document.getElementById("word-preview-summary").textContent = `Danh sách câu hỏi (${state.parsedWordQuestions.length} câu)`;
  renderParsedWordEditor();
  showToast(`Đã thêm câu hỏi Phần ${part} vào khung soạn.`, "info");
}

function insertSymbolAtCursor(sym) {
  const el = state.lastFocusedEditor;
  if (!el) return showToast("Hãy đặt con trỏ chuột vào ô nhập câu hỏi hoặc phương án trước.", "warn");
  el.focus();
  if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") {
    const start = el.selectionStart || 0, end = el.selectionEnd || 0;
    el.value = el.value.slice(0, start) + sym + el.value.slice(end);
    el.dispatchEvent(new Event("input"));
  } else {
    document.execCommand("insertText", false, sym);
    el.dispatchEvent(new Event("input"));
  }
}

function handleRichEditorPaste(e) {
  const items = e.clipboardData?.items || [];
  for (const it of items) {
    if (it.type.startsWith("image/")) {
      e.preventDefault();
      const file = it.getAsFile();
      if (file) {
        compressImageFile(file, 900, 0.85).then(dataUrl => {
          document.execCommand("insertHTML", false, `<img src="${dataUrl}" alt="Hình công thức"/>`);
          e.target.dispatchEvent(new Event("input"));
        });
      }
      return;
    }
  }
}

function renderParsedWordEditor() {
  const box = document.getElementById("word-preview-list");
  document.getElementById("word-preview-summary").textContent = `Danh sách câu hỏi (${state.parsedWordQuestions.length} câu)`;

  box.innerHTML = state.parsedWordQuestions.map((q, i) => {
    let ansCtrl = "";
    let bodyEditor = "";
    let partChipCls = q.part === 1 ? "chip-success" : q.part === 2 ? "chip-warn" : q.part === 3 ? "chip-primary" : "chip-danger";
    let partLabel = q.part === 1 ? "Phần I • NLC" : q.part === 2 ? "Phần II • Đ/S" : q.part === 3 ? "Phần III • TLN" : "Phần IV • Tự luận";

    if (q.part === 1) {
      ansCtrl = `<select class="input-sm" onchange="state.parsedWordQuestions[${i}].answer=Number(this.value)">
        ${["A", "B", "C", "D"].map((ch, oi) => `<option value="${oi}" ${q.answer === oi ? "selected" : ""}>Đáp án đúng: ${ch}</option>`).join("")}
      </select>`;
      bodyEditor = `<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px;">
        ${[0, 1, 2, 3].map(oi => `
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="opt-key" style="width:26px;height:26px;font-size:12px;">${"ABCD"[oi]}</span>
            <div class="rich-opt-editor" contenteditable="true" data-placeholder="Phương án ${"ABCD"[oi]}..."
              onfocus="state.lastFocusedEditor=this"
              onpaste="handleRichEditorPaste(event)"
              oninput="state.parsedWordQuestions[${i}].options[${oi}]=this.innerHTML">${(q.options && q.options[oi]) || ""}</div>
          </div>
        `).join("")}
      </div>`;
    } else if (q.part === 2) {
      ansCtrl = `<div style="display:flex;gap:5px;flex-wrap:wrap;">${(q.statements || []).map((st, si) => `
        <button type="button" class="btn btn-xs ${st.answer ? 'btn-success' : 'btn-danger'}" onclick="toggleParsedTF(${i}, ${si})">${st.label}: ${st.answer ? "Đúng" : "Sai"}</button>
      `).join("")}</div>`;
      bodyEditor = `<div style="display:flex;flex-direction:column;gap:6px;margin-top:8px;">
        ${(q.statements || []).map((st, si) => `
          <div style="display:flex;align-items:center;gap:6px;">
            <strong>${st.label})</strong>
            <div class="rich-opt-editor" contenteditable="true" data-placeholder="Nội dung mệnh đề ${st.label})..."
              onfocus="state.lastFocusedEditor=this"
              onpaste="handleRichEditorPaste(event)"
              oninput="state.parsedWordQuestions[${i}].statements[${si}].text=this.innerHTML">${st.text || ""}</div>
          </div>
        `).join("")}
      </div>`;
    } else if (q.part === 4) {
      ansCtrl = `<span class="muted">Câu tự luận (không chấm tự động)</span>`;
    } else {
      ansCtrl = `<input type="text" class="input-sm" style="width:140px;" value="${escapeHtml(q.answer)}" placeholder="Đáp án số..."
        onfocus="state.lastFocusedEditor=this"
        oninput="state.parsedWordQuestions[${i}].answer=this.value" />`;
    }

    return `
      <div class="preview-q-item">
        <div class="q-header" style="margin-bottom:8px;">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong>Câu ${i + 1}</strong>
            <span class="chip ${partChipCls}">${partLabel}</span>
            ${ansCtrl}
          </div>
          <button type="button" class="btn btn-danger btn-xs" onclick="removeParsedQ(${i})" title="Xóa câu"><i class="fa-solid fa-trash"></i></button>
        </div>
        <div class="rich-q-editor" contenteditable="true" data-placeholder="Nhập hoặc dán đề bài câu ${i + 1} từ Word / MathType / Ảnh..."
          onfocus="state.lastFocusedEditor=this"
          onpaste="handleRichEditorPaste(event)"
          oninput="state.parsedWordQuestions[${i}].text=this.innerHTML">${q.text || ""}</div>
        ${bodyEditor}
        <div style="margin-top:8px;">
          <div class="rich-opt-editor" contenteditable="true" data-placeholder="Lời giải chi tiết (dùng cho Khảo thí; Luyện đề có thể để trống)..."
            onfocus="state.lastFocusedEditor=this"
            onpaste="handleRichEditorPaste(event)"
            oninput="state.parsedWordQuestions[${i}].solution=this.innerHTML">${q.solution || ""}</div>
        </div>
      </div>`;
  }).join("");
  renderMath(box);
}

const OriginWordEngine = (() => {
  const W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
  const M_NS = "http://schemas.openxmlformats.org/officeDocument/2006/math";
  const R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

  // Bảng ánh xạ ký hiệu phổ biến của font Symbol / MT Extra trong Word (<w:sym>)
  const SYMBOL_FONT_MAP = {
    "0022": "∀", "0024": "∃", "0027": "∋", "002A": "∗", "002D": "−",
    "0040": "≅", "0041": "Α", "0042": "Β", "0043": "Χ", "0044": "Δ", "0045": "Ε",
    "0046": "Φ", "0047": "Γ", "0048": "Η", "0049": "Ι", "004B": "Κ", "004C": "Λ",
    "004D": "Μ", "004E": "Ν", "004F": "Ο", "0050": "Π", "0051": "Θ", "0052": "Ρ",
    "0053": "Σ", "0054": "Τ", "0055": "Υ", "0057": "Ω", "0058": "Ξ", "0059": "Ψ", "005A": "Ζ",
    "005C": "∴", "005E": "⊥", "0061": "α", "0062": "β", "0063": "χ", "0064": "δ", "0065": "ε",
    "0066": "φ", "0067": "γ", "0068": "η", "0069": "ι", "006B": "κ", "006C": "λ",
    "006D": "μ", "006E": "ν", "006F": "ο", "0070": "π", "0071": "θ", "0072": "ρ",
    "0073": "σ", "0074": "τ", "0075": "υ", "0076": "ϖ", "0077": "ω", "0078": "ξ", "0079": "ψ", "007A": "ζ",
    "007E": "∼", "00A3": "≤", "00A5": "∞", "00AB": "↔", "00AC": "←", "00AD": "↑", "00AE": "→", "00AF": "↓",
    "00B0": "°", "00B1": "±", "00B2": "″", "00B3": "≥", "00B4": "×", "00B5": "∝", "00B6": "∂", "00B7": "•",
    "00B8": "÷", "00B9": "≠", "00BA": "≡", "00BB": "≈", "00BC": "…", "00C4": "⊗", "00C5": "⊕", "00C6": "∅",
    "00C7": "∩", "00C8": "∪", "00C9": "⊃", "00CA": "⊇", "00CB": "⊄", "00CC": "⊂", "00CD": "⊆",
    "00CE": "∈", "00CF": "∉", "00D0": "∠", "00D1": "∇", "00D5": "∏", "00D6": "√", "00D7": "⋅",
    "00D9": "∧", "00DA": "∨", "00DB": "⇔", "00DC": "⇐", "00DE": "⇒", "00E5": "∑", "00F2": "∫"
  };

  function decodeWordSym(symEl) {
    const rawHex = (symEl.getAttribute("w:char") || symEl.getAttribute("char") || "").toUpperCase();
    if (!rawHex) return "";
    const low4 = rawHex.padStart(4, "0").slice(-4);
    const low2 = low4.slice(-2);
    if (SYMBOL_FONT_MAP[low4]) return SYMBOL_FONT_MAP[low4];
    if (low4.startsWith("F0") && SYMBOL_FONT_MAP["00" + low2]) return SYMBOL_FONT_MAP["00" + low2];
    const code = parseInt(low4, 16);
    if (!isNaN(code) && code >= 32 && !(code >= 0xF000 && code <= 0xF0FF)) {
      return String.fromCharCode(code);
    }
    return "";
  }

  function classifyFillHex(hex) {
    if (!hex || hex === "auto" || hex.length !== 6) return "none";
    const r = parseInt(hex.slice(0, 2), 16), g = parseInt(hex.slice(2, 4), 16), b = parseInt(hex.slice(4, 6), 16);
    if (r > 246 && g > 246 && b > 246) return "none";
    const max = Math.max(r, g, b), min = Math.min(r, g, b);
    if (max - min < 14) return "none";
    let h = 0;
    if (max === r) h = ((g - b) / (max - min)) * 60;
    else if (max === g) h = (2 + (b - r) / (max - min)) * 60;
    else h = (4 + (r - g) / (max - min)) * 60;
    if (h < 0) h += 360;
    if (h >= 75 && h <= 165) return "green";
    if (h >= 5 && h <= 58) return "orange";
    if (h >= 180 && h <= 260) return "blue";
    if (h >= 270 && h <= 355) return "essay";
    return "other";
  }

  function ommlToLatex(node) {
    if (!node) return "";
    const tag = node.localName;
    const children = () => Array.from(node.childNodes).map(ommlToLatex).join("");
    const findChild = (name) => Array.from(node.children || []).find(c => c.localName === name);

    if (tag === "t") return node.textContent || "";
    if (tag === "r") {
      const txt = Array.from(node.children || []).filter(c => c.localName === "t").map(c => c.textContent).join("");
      return txt
        .replace(/≤/g, "\\le ").replace(/≥/g, "\\ge ").replace(/≠/g, "\\ne ")
        .replace(/∞/g, "\\infty ").replace(/π/g, "\\pi ").replace(/α/g, "\\alpha ")
        .replace(/β/g, "\\beta ").replace(/γ/g, "\\gamma ").replace(/δ/g, "\\delta ").replace(/Δ/g, "\\Delta ")
        .replace(/ε/g, "\\varepsilon ").replace(/σ/g, "\\sigma ").replace(/Σ/g, "\\Sigma ").replace(/Ω/g, "\\Omega ")
        .replace(/θ/g, "\\theta ").replace(/λ/g, "\\lambda ").replace(/μ/g, "\\mu ").replace(/φ/g, "\\varphi ").replace(/ω/g, "\\omega ")
        .replace(/±/g, "\\pm ").replace(/∓/g, "\\mp ").replace(/×/g, "\\times ").replace(/·|⋅/g, "\\cdot ").replace(/÷/g, "\\div ").replace(/−/g, "-")
        .replace(/∈/g, "\\in ").replace(/∉/g, "\\notin ").replace(/⊂/g, "\\subset ").replace(/⊆/g, "\\subseteq ").replace(/⊃/g, "\\supset ").replace(/⊇/g, "\\supseteq ")
        .replace(/∪/g, "\\cup ").replace(/∩/g, "\\cap ").replace(/∅/g, "\\varnothing ").replace(/∀/g, "\\forall ").replace(/∃/g, "\\exists ")
        .replace(/⇒/g, "\\Rightarrow ").replace(/⇔/g, "\\Leftrightarrow ").replace(/→/g, "\\to ").replace(/←/g, "\\leftarrow ")
        .replace(/⊥/g, "\\perp ").replace(/∥/g, "\\parallel ").replace(/°/g, "^\\circ ")
        .replace(/≡/g, "\\equiv ").replace(/≈/g, "\\approx ").replace(/≅/g, "\\cong ").replace(/∠/g, "\\angle ").replace(/△/g, "\\triangle ")
        .replace(/ℝ/g, "\\mathbb{R}").replace(/ℤ/g, "\\mathbb{Z}").replace(/ℕ/g, "\\mathbb{N}").replace(/ℚ/g, "\\mathbb{Q}").replace(/ℂ/g, "\\mathbb{C}");
    }
    if (tag === "f") return `\\frac{${ommlToLatex(findChild("num"))}}{${ommlToLatex(findChild("den"))}}`;
    if (tag === "rad") {
      const deg = ommlToLatex(findChild("deg")).trim();
      const e = ommlToLatex(findChild("e"));
      return deg ? `\\sqrt[${deg}]{${e}}` : `\\sqrt{${e}}`;
    }
    if (tag === "sSup") return `{${ommlToLatex(findChild("e"))}}^{${ommlToLatex(findChild("sup"))}}`;
    if (tag === "sSub") return `{${ommlToLatex(findChild("e"))}}_{${ommlToLatex(findChild("sub"))}}`;
    if (tag === "sSubSup") return `{${ommlToLatex(findChild("e"))}}_{${ommlToLatex(findChild("sub"))}}^{${ommlToLatex(findChild("sup"))}}`;
    if (tag === "sPre") return `{}_{${ommlToLatex(findChild("sub"))}}^{${ommlToLatex(findChild("sup"))}}{${ommlToLatex(findChild("e"))}}`;
    if (tag === "nary") {
      const chrEl = node.getElementsByTagNameNS(M_NS, "chr")[0];
      const ch = chrEl?.getAttribute("m:val") || chrEl?.getAttribute("val") || "∫";
      const op = ch === "∑" ? "\\sum" : ch === "∏" ? "\\prod" : "\\int";
      const sub = ommlToLatex(findChild("sub")).trim();
      const sup = ommlToLatex(findChild("sup")).trim();
      return `${op}${sub ? `_{${sub}}` : ""}${sup ? `^{${sup}}` : ""} ${ommlToLatex(findChild("e"))}`;
    }
    if (tag === "d") {
      const beg = node.getElementsByTagNameNS(M_NS, "begChr")[0]?.getAttribute("m:val") || "(";
      const end = node.getElementsByTagNameNS(M_NS, "endChr")[0]?.getAttribute("m:val") || ")";
      const inner = Array.from(node.children || []).filter(c => c.localName === "e").map(ommlToLatex).join(",");
      const lDelim = beg === "{" ? "\\{" : beg === "" ? "." : beg;
      const rDelim = end === "}" ? "\\}" : end === "" ? "." : end;
      return `\\left${lDelim}${inner}\\right${rDelim}`;
    }
    if (tag === "acc") {
      const chr = node.getElementsByTagNameNS(M_NS, "chr")[0]?.getAttribute("m:val") || "";
      const e = ommlToLatex(findChild("e"));
      if (chr.includes("→") || chr === "\u20D7") return `\\overrightarrow{${e}}`;
      if (chr === "^" || chr === "\u0302") return `\\widehat{${e}}`;
      return `\\overline{${e}}`;
    }
    if (tag === "bar") {
      const pos = node.getElementsByTagNameNS(M_NS, "pos")[0]?.getAttribute("m:val") || "top";
      const e = ommlToLatex(findChild("e"));
      return pos === "bot" ? `\\underline{${e}}` : `\\overline{${e}}`;
    }
    if (tag === "groupChr" || tag === "box" || tag === "borderBox") {
      return ommlToLatex(findChild("e"));
    }
    if (tag === "func") {
      const fName = ommlToLatex(findChild("fName")).trim();
      const e = ommlToLatex(findChild("e"));
      const known = ["sin", "cos", "tan", "cot", "lim", "log", "ln", "max", "min", "arg", "det"];
      const texName = known.includes(fName) ? `\\${fName}` : `\\operatorname{${fName}}`;
      return `${texName} ${e}`;
    }
    if (tag === "limLow") return `${ommlToLatex(findChild("e"))}_{${ommlToLatex(findChild("lim"))}}`;
    if (tag === "limUpp") return `${ommlToLatex(findChild("e"))}^{${ommlToLatex(findChild("lim"))}}`;
    if (tag === "eqArr") {
      const rows = Array.from(node.children || []).filter(c => c.localName === "e").map(ommlToLatex).join(" \\\\ ");
      return `\\begin{aligned}${rows}\\end{aligned}`;
    }
    if (tag === "m") {
      const rows = Array.from(node.children || []).filter(c => c.localName === "mr").map(mr =>
        Array.from(mr.children || []).filter(c => c.localName === "e").map(ommlToLatex).join(" & ")
      ).join(" \\\\ ");
      return `\\begin{matrix}${rows}\\end{matrix}`;
    }
    return children();
  }

  function extractRunHtml(runEl, mediaMap) {
    let out = "";
    const seenImgRids = new Set();

    // Tránh đọc trùng mc:Fallback khi đã có mc:Choice trong AlternateContent
    function walkRunChildren(parentEl) {
      for (const ch of Array.from(parentEl.childNodes || [])) {
        const ln = ch.localName;
        if (!ln) continue;
        if (ln === "rPr" || ln === "delText") continue;
        if (ln === "AlternateContent") {
          const choice = Array.from(ch.children || []).find(x => x.localName === "Choice");
          const fallback = Array.from(ch.children || []).find(x => x.localName === "Fallback");
          if (choice) walkRunChildren(choice);
          else if (fallback) walkRunChildren(fallback);
          continue;
        }
        if (ln === "txbxContent") {
          const inner = extractContainerChildrenHtml(ch, mediaMap);
          if (inner) out += ` ${inner} `;
          continue;
        }
        if (ln === "blip") {
          const rId = ch.getAttributeNS(R_NS, "embed") || ch.getAttribute("r:embed");
          if (rId && mediaMap[rId] && !seenImgRids.has(rId)) {
            seenImgRids.add(rId);
            out += `<img src="${mediaMap[rId]}" alt="Hình"/>`;
          }
          continue;
        }
        if (ln === "imagedata") {
          const rId = ch.getAttributeNS(R_NS, "id") || ch.getAttribute("r:id");
          if (rId && mediaMap[rId] && !seenImgRids.has(rId)) {
            seenImgRids.add(rId);
            out += `<img src="${mediaMap[rId]}" alt="Công thức/Hình"/>`;
          }
          continue;
        }
        if (ln === "t") { out += escapeHtml(ch.textContent || ""); continue; }
        if (ln === "br" || ln === "cr") { out += "<br/>"; continue; }
        if (ln === "tab") { out += "&emsp;"; continue; }
        if (ln === "noBreakHyphen") { out += "-"; continue; }
        if (ln === "sym") { out += escapeHtml(decodeWordSym(ch)); continue; }
        if (ln === "oMath" || ln === "oMathPara") {
          const latex = ommlToLatex(ch).trim();
          if (latex) out += `$${latex}$`;
          continue;
        }
        if (ch.childNodes && ch.childNodes.length) walkRunChildren(ch);
      }
    }

    walkRunChildren(runEl);
    if (!out) return "";

    const rPr = Array.from(runEl.children || []).find(c => c.localName === "rPr");
    const hasPlainText = out.replace(/<img[^>]*>/gi, "").trim().length > 0;
    if (rPr && hasPlainText) {
      const isBold = Array.from(rPr.children).some(c => c.localName === "b" && c.getAttribute("w:val") !== "0" && c.getAttribute("w:val") !== "false");
      const isItalic = Array.from(rPr.children).some(c => c.localName === "i" && c.getAttribute("w:val") !== "0" && c.getAttribute("w:val") !== "false");
      const isStrike = Array.from(rPr.children).some(c => (c.localName === "strike" || c.localName === "dstrike") && c.getAttribute("w:val") !== "0" && c.getAttribute("w:val") !== "false");
      const isSub = Array.from(rPr.children).some(c => c.localName === "vertAlign" && c.getAttribute("w:val") === "subscript");
      const isSup = Array.from(rPr.children).some(c => c.localName === "vertAlign" && c.getAttribute("w:val") === "superscript");
      const colorEl = Array.from(rPr.children).find(c => c.localName === "color");
      const colVal = colorEl ? (colorEl.getAttribute("w:val") || colorEl.getAttribute("val") || "").toUpperCase() : "";
      const hasUnderline = Array.from(rPr.children).some(c => c.localName === "u" && c.getAttribute("w:val") !== "none" && c.getAttribute("w:val") !== "false");
      const hasHighlight = Array.from(rPr.children).some(c => c.localName === "highlight" && c.getAttribute("w:val") !== "none");
      const isMarkedCorrect = hasUnderline || hasHighlight || (colVal && colVal !== "AUTO" && colVal !== "000000" && colVal !== "FFFFFF" && colVal !== "111111");

      if (isSub) out = `<sub>${out}</sub>`;
      if (isSup) out = `<sup>${out}</sup>`;
      if (isItalic && !out.includes("$")) out = `<em>${out}</em>`;
      if (isBold && !out.includes("$")) out = `<strong>${out}</strong>`;
      if (isStrike) out = `<s>${out}</s>`;
      if (isMarkedCorrect) out = `<span data-marked-ans="1">${out}</span>`;
    }
    return out;
  }

  function extractParagraphHtml(pEl, mediaMap) {
    let out = "";
    function walkInline(parentEl) {
      for (const child of Array.from(parentEl.childNodes || [])) {
        const ln = child.localName;
        if (!ln || ln === "pPr" || ln === "bookmarkStart" || ln === "bookmarkEnd" || ln === "del") continue;
        if (ln === "oMath" || ln === "oMathPara") {
          const latex = ommlToLatex(child).trim();
          if (latex) out += `$${latex}$`;
        } else if (ln === "r") {
          out += extractRunHtml(child, mediaMap);
        } else if (ln === "hyperlink" || ln === "ins" || ln === "smartTag" || ln === "fldSimple" || ln === "sdtContent") {
          walkInline(child);
        } else if (ln === "sdt") {
          const sc = Array.from(child.children || []).find(c => c.localName === "sdtContent");
          if (sc) walkInline(sc);
        } else if (ln === "AlternateContent") {
          const choice = Array.from(child.children || []).find(c => c.localName === "Choice");
          const fallback = Array.from(child.children || []).find(c => c.localName === "Fallback");
          if (choice) walkInline(choice);
          else if (fallback) walkInline(fallback);
        }
      }
    }
    walkInline(pEl);
    return out.trim();
  }

  // Render bảng dữ liệu bên trong câu hỏi (như bảng Điểm / Tần số trong Ảnh 1, bảng biến thiên, bảng xét dấu...)
  function extractNestedTableHtml(tblEl, mediaMap) {
    const trList = Array.from(tblEl.children || []).filter(c => c.localName === "tr");
    if (!trList.length) return "";
    const rowsHtml = trList.map(tr => {
      const tcs = Array.from(tr.children || []).filter(c => c.localName === "tc");
      const cellsHtml = tcs.map(tc => {
        const tcPr = Array.from(tc.children || []).find(c => c.localName === "tcPr");
        const gridSpanEl = tcPr && Array.from(tcPr.children || []).find(c => c.localName === "gridSpan");
        const colspan = gridSpanEl ? Number(gridSpanEl.getAttribute("w:val") || gridSpanEl.getAttribute("val") || 1) : 1;
        const inner = extractContainerChildrenHtml(tc, mediaMap);
        const spanAttr = colspan > 1 ? ` colspan="${colspan}"` : "";
        return `<td${spanAttr}>${inner || "&nbsp;"}</td>`;
      }).join("");
      return `<tr>${cellsHtml}</tr>`;
    }).join("");
    return `<div class="q-table-scroll"><table class="q-inline-table"><tbody>${rowsHtml}</tbody></table></div>`;
  }

  // Đọc đầy đủ mọi thành phần con (đoạn văn p, bảng lồng tbl, sdt...) theo đúng thứ tự xuất hiện trong Word
  function extractContainerChildrenHtml(containerEl, mediaMap) {
    const parts = [];
    for (const child of Array.from(containerEl.children || [])) {
      const ln = child.localName;
      if (ln === "p") {
        const h = extractParagraphHtml(child, mediaMap);
        if (h) parts.push(h);
      } else if (ln === "tbl") {
        const th = extractNestedTableHtml(child, mediaMap);
        if (th) parts.push(th);
      } else if (ln === "sdt") {
        const sc = Array.from(child.children || []).find(c => c.localName === "sdtContent");
        if (sc) {
          const sh = extractContainerChildrenHtml(sc, mediaMap);
          if (sh) parts.push(sh);
        }
      }
    }
    return parts.join("<br/>").replace(/<br\/>\s*(<div class="q-table-scroll">)/g, "$1").replace(/(<\/div>)\s*<br\/>/g, "$1").trim();
  }

  function extractCellHtml(tcEl, mediaMap) {
    return extractContainerChildrenHtml(tcEl, mediaMap);
  }

  function stripTags(html) {
    return String(html || "").replace(/<[^>]+>/g, " ").replace(/&nbsp;|&emsp;/g, " ").replace(/\s+/g, " ").trim();
  }

  // Chỉ kiểm tra màu nền trực tiếp của các ô cấp ngoài (tc > tcPr > shd), tránh bị bảng lồng bên trong làm nhiễu
  function getRowFillColor(trEl) {
    for (const tc of Array.from(trEl.children || []).filter(c => c.localName === "tc")) {
      const tcPr = Array.from(tc.children || []).find(c => c.localName === "tcPr");
      const directShd = tcPr && Array.from(tcPr.children || []).find(c => c.localName === "shd");
      if (directShd) {
        const cls = classifyFillHex(directShd.getAttribute("w:fill") || directShd.getAttribute("fill"));
        if (cls !== "none") return cls;
      }
      // Dự phòng trường hợp tô nền ở đoạn văn bản đầu tiên trong ô
      const firstP = Array.from(tc.children || []).find(c => c.localName === "p");
      const pPr = firstP && Array.from(firstP.children || []).find(c => c.localName === "pPr");
      const pShd = pPr && Array.from(pPr.children || []).find(c => c.localName === "shd");
      if (pShd) {
        const cls = classifyFillHex(pShd.getAttribute("w:fill") || pShd.getAttribute("fill"));
        if (cls !== "none") return cls;
      }
    }
    return "none";
  }

  function getRowContent(trEl, mediaMap) {
    const cells = Array.from(trEl.children || []).filter(c => c.localName === "tc").map(tc => extractCellHtml(tc, mediaMap));
    return { cells, texts: cells.map(stripTags) };
  }

  function parseTfAnswerString(raw) {
    const s = raw.toUpperCase();
    const labeled = [...s.matchAll(/[A-D]\s*[:.)-]\s*(ĐÚNG|SAI|Đ|D|S|T|F|1|0)/g)];
    const tokens = [];
    if (labeled.length >= 4) {
      labeled.slice(0, 4).forEach(m => tokens.push(["ĐÚNG", "Đ", "D", "T", "1"].includes(m[1])));
      return tokens;
    }
    [...s.matchAll(/(ĐÚNG|SAI|Đ|D|S|T|F|1|0)/g)].slice(0, 4).forEach(m => tokens.push(["ĐÚNG", "Đ", "D", "T", "1"].includes(m[1])));
    while (tokens.length < 4) tokens.push(false);
    return tokens;
  }

  function splitInlineOptions(rawHtml) {
    const plain = stripTags(rawHtml);
    if (!/(?:^|\s)[A-D]\s*[.)]\s*/.test(plain)) return null;
    const parts = rawHtml.split(/(?=(?:^|>|\s)\*?\s*[A-D]\s*[.)]\s*)/g).map(s => s.trim()).filter(Boolean);
    const out = {};
    let markedIdx = -1;
    parts.forEach(seg => {
      const pSeg = stripTags(seg);
      const m = pSeg.match(/^(\*)?\s*([A-D])\s*[.)]\s*(.*)$/i);
      if (m) {
        const idx = "ABCD".indexOf(m[2].toUpperCase());
        if (m[1] || seg.includes('data-marked-ans="1"')) markedIdx = idx;
        out[idx] = seg.replace(/^(?:<[^>]+>|\s)*\*?\s*[A-D]\s*[.)]\s*/i, "").replace(/<\/?span[^>]*>/g, "").trim();
      }
    });
    return Object.keys(out).length >= 2 ? { out, markedIdx } : null;
  }

  function hasMeaningfulHtml(html) {
    return !!(stripTags(html) || /<(img|table)\b/i.test(html || ""));
  }

  async function parseDocx(file) {
    if (typeof JSZip === "undefined") throw new Error("Thiếu thư viện JSZip.");
    const zip = await JSZip.loadAsync(await file.arrayBuffer());
    const docXmlStr = await zip.file("word/document.xml").async("string");
    const relsFile = zip.file("word/_rels/document.xml.rels");
    const mediaMap = {};

    if (relsFile) {
      const relsXml = new DOMParser().parseFromString(await relsFile.async("string"), "application/xml");
      for (const rel of Array.from(relsXml.getElementsByTagName("Relationship"))) {
        const target = rel.getAttribute("Target") || "";
        if (target.startsWith("media/")) {
          const mediaZip = zip.file("word/" + target);
          if (mediaZip) {
            const b64 = await mediaZip.async("base64");
            const ext = target.split(".").pop().toLowerCase();
            const rawUrl = `data:image/${ext === "png" ? "png" : ext === "gif" ? "gif" : "jpeg"};base64,${b64}`;
            mediaMap[rel.getAttribute("Id")] = await compressDataUrlImage(rawUrl, 860, 0.76);
          }
        }
      }
    }

    const xml = new DOMParser().parseFromString(docXmlStr, "application/xml");
    const body = xml.getElementsByTagNameNS(W_NS, "body")[0];
    const bodyNodes = Array.from(body.children || []);

    let questions = [];
    let essayParts = [];
    let inEssay = false;
    let colorTableFound = false;

    for (const node of bodyNodes) {
      if (node.localName === "p") {
        const pHtml = extractParagraphHtml(node, mediaMap);
        const pTxt = stripTags(pHtml);
        if (/PHẦN\s*TỰ\s*LUẬN|II\.\s*TỰ\s*LUẬN|TỰ\s*LUẬN\s*\(/i.test(pTxt)) { inEssay = true; continue; }
        if (inEssay && pHtml) essayParts.push(`<p>${pHtml}</p>`);
      } else if (node.localName === "tbl") {
        const rows = Array.from(node.children || []).filter(c => c.localName === "tr");
        if (inEssay) {
          essayParts.push(extractNestedTableHtml(node, mediaMap));
          continue;
        }
        const rowColors = rows.map(getRowFillColor);
        if (rowColors.some(c => c === "green" || c === "orange" || c === "blue" || c === "essay")) {
          colorTableFound = true;
          let i = 0;
          while (i < rows.length) {
            const col = rowColors[i];
            if (col === "green" || col === "orange" || col === "blue" || col === "essay") {
              const qRow = getRowContent(rows[i], mediaMap);
              let qHtml = qRow.cells.length >= 2 && (!qRow.texts[0] || /^(?:Câu|Tự\s*luận|Bài)\s*\d*/i.test(qRow.texts[0]))
                ? qRow.cells[1]
                : qRow.cells.filter(Boolean).join("<br/>");
              qHtml = qHtml.replace(/^(<[^>]+>)*\s*(?:Câu|Tự\s*luận|Bài)\s*\d+\s*[:.]?\s*/i, "").replace(/<\/?span[^>]*>/g, "").trim();

              const subRows = [];
              let j = i + 1;
              while (j < rows.length && rowColors[j] === "none") { subRows.push(getRowContent(rows[j], mediaMap)); j++; }
              i = j;
              if (!hasMeaningfulHtml(qHtml)) continue;

              let ansRaw = "", solHtml = "";
              const contentRows = [];
              for (const sr of subRows) {
                const t0 = (sr.texts[0] || "").trim();
                const fullT = sr.texts.join(" ").trim();
                if (/^Đáp\s*án/i.test(t0) || /^Đáp\s*án\s*[:]/i.test(fullT)) ansRaw = (sr.texts[1] || fullT.replace(/^Đáp\s*án\s*[:.]?/i, "")).trim();
                else if (/^Lời\s*giải|Hướng\s*dẫn/i.test(t0)) solHtml = sr.cells[1] || sr.cells[0].replace(/^(Lời\s*giải|Hướng\s*dẫn)\s*[:.]?/i, "").trim();
                else contentRows.push(sr);
              }

              if (col === "green") {
                const opts = contentRows.slice(0, 4).map(sr => {
                  let raw = sr.cells.length >= 2 && (!sr.texts[0] || /^[A-D]\.?$/i.test(sr.texts[0])) ? sr.cells[1] : sr.cells.filter(Boolean).join(" ");
                  return raw.replace(/^(<[^>]+>)*\s*[A-D]\s*[.)]\s*/i, "").replace(/<\/?span[^>]*>/g, "").trim();
                });
                while (opts.length < 4) opts.push("");
                const m = ansRaw.toUpperCase().match(/[A-D]/);
                questions.push({ id: "wq-" + (questions.length + 1), part: 1, text: qHtml, options: opts, answer: m ? "ABCD".indexOf(m[0]) : 0, solution: solHtml });
              } else if (col === "orange") {
                const tfAns = parseTfAnswerString(ansRaw);
                const labels = ["a", "b", "c", "d"];
                const stmts = contentRows.slice(0, 4).map((sr, si) => {
                  let raw = sr.cells.length >= 2 && (!sr.texts[0] || /^[a-d][.)]?$/i.test(sr.texts[0])) ? sr.cells[1] : sr.cells.filter(Boolean).join(" ");
                  raw = raw.replace(/^(<[^>]+>)*\s*[a-d]\s*[.)]\s*/i, "").replace(/<\/?span[^>]*>/g, "").trim();
                  return { label: labels[si], text: raw, answer: !!tfAns[si] };
                });
                while (stmts.length < 4) stmts.push({ label: labels[stmts.length], text: "", answer: false });
                questions.push({ id: "wq-" + (questions.length + 1), part: 2, text: qHtml, statements: stmts, solution: solHtml });
              } else if (col === "blue") {
                questions.push({ id: "wq-" + (questions.length + 1), part: 3, text: qHtml, answer: normalizeShortAns(ansRaw), solution: solHtml });
              } else {
                questions.push({ id: "wq-" + (questions.length + 1), part: 4, text: qHtml, answer: "", solution: solHtml });
              }
            } else i++;
          }
        }
      }
    }

    if (!colorTableFound || questions.length === 0) {
      const parsedText = parseFreeTextNodes(bodyNodes, mediaMap);
      if (parsedText.questions.length > questions.length) {
        questions = parsedText.questions;
        if (!essayParts.length && parsedText.essayHTML) essayParts = [parsedText.essayHTML];
      }
    }
    return { questions, essayHTML: essayParts.join("") };
  }

  function parseFreeTextNodes(bodyNodes, mediaMap) {
    let part = 1, cur = null, inEssay = false, inAnswerKey = false, inSol = false;
    const qs = [], essay = [], answerKeyMap = {};

    const flushCur = () => {
      if (!cur) return;
      if (cur.part === 1) {
        while (cur.options.length < 4) cur.options.push("");
      } else if (cur.part === 2) {
        const labels = ["a", "b", "c", "d"];
        while (cur.statements.length < 4) cur.statements.push({ label: labels[cur.statements.length], text: "", answer: false });
      }
      qs.push(cur);
      cur = null;
      inSol = false;
    };

    for (const node of bodyNodes) {
      if (node.localName === "tbl") {
        const rows = Array.from(node.children || []).filter(c => c.localName === "tr");
        const allText = rows.map(tr => getRowContent(tr, mediaMap).texts.join(" ")).join(" ");
        const keyMatches = [...allText.matchAll(/(?:Câu\s*)?(\d+)\s*[:.\-\s]\s*([A-D])\b/gi)];
        const looksLikeKeyTable = inAnswerKey || (keyMatches.length >= 4 && !cur);
        if (looksLikeKeyTable) {
          keyMatches.forEach(m => { answerKeyMap[Number(m[1])] = "ABCD".indexOf(m[2].toUpperCase()); });
        } else {
          const tblHtml = extractNestedTableHtml(node, mediaMap);
          if (tblHtml) {
            if (inEssay) essay.push(tblHtml);
            else if (cur) {
              if (inSol) cur.solution += (cur.solution ? "<br/>" : "") + tblHtml;
              else cur.text += (cur.text ? "<br/>" : "") + tblHtml;
            }
          }
        }
        continue;
      }
      if (node.localName !== "p") continue;

      const raw = extractParagraphHtml(node, mediaMap);
      const p = stripTags(raw);
      if (!p && !/<(img|table)\b/i.test(raw)) continue;

      if (/^(BẢNG\s*ĐÁP\s*ÁN|ĐÁP\s*ÁN\s*CHI\s*TIẾT|HƯỚNG\s*DẪN\s*CHẤM)/i.test(p)) {
        flushCur();
        inAnswerKey = true;
        continue;
      }

      if (inAnswerKey) {
        for (const m of p.matchAll(/(?:Câu\s*)?(\d+)\s*[:.\-\s]\s*([A-D])\b/gi)) {
          answerKeyMap[Number(m[1])] = "ABCD".indexOf(m[2].toUpperCase());
        }
        continue;
      }

      if (/PHẦN\s*TỰ\s*LUẬN|II\.\s*TỰ\s*LUẬN/i.test(p)) { flushCur(); part = 4; continue; }
      if (inEssay) { essay.push(`<p>${raw.replace(/<\/?span[^>]*>/g, "")}</p>`); continue; }
      if (/^\[?PH[ẦA]N\s*(1|I)\b/i.test(p)) { flushCur(); part = 1; continue; }
      if (/^\[?PH[ẦA]N\s*(2|II)\b/i.test(p)) { flushCur(); part = 2; continue; }
      if (/^\[?PH[ẦA]N\s*(3|III)\b/i.test(p)) { flushCur(); part = 3; continue; }

      const qStart = p.match(/^(?:Câu|Bài)\s*(\d+)\s*[:.)]\s*(.*)$/i);
      if (qStart) {
        flushCur();
        const qNum = Number(qStart[1]);
        let bodyRaw = raw.replace(/^(?:<[^>]+>|\s)*(?:Câu|Bài)\s*\d+\s*[:.)]\s*/i, "");
        cur = { id: "wq-" + (qs.length + 1), num: qNum, part, text: "", options: [], statements: [], answer: part === 1 ? 0 : "", solution: "" };

        const inline = splitInlineOptions(bodyRaw);
        if (part === 1 && inline) {
          const firstOptPos = bodyRaw.search(/(?:^|>|\s)\*?\s*A\s*[.)]\s*/i);
          cur.text = firstOptPos > 0 ? bodyRaw.slice(0, firstOptPos).replace(/<\/?span[^>]*>/g, "").trim() : "";
          Object.entries(inline.out).forEach(([k, v]) => { cur.options[Number(k)] = v; });
          if (inline.markedIdx >= 0) cur.answer = inline.markedIdx;
        } else {
          cur.text = bodyRaw.replace(/<\/?span[^>]*>/g, "").trim();
        }
        continue;
      }

      if (!cur) continue;
      if (/^\[?(L[ỜO]I\s*GI[ẢA]I|H[ƯU][ỚO]NG\s*D[ẪA]N)\]?[:.]?/i.test(p)) {
        inSol = true;
        cur.solution = raw.replace(/^.*?(L[ỜO]I\s*GI[ẢA]I|H[ƯU][ỚO]NG\s*D[ẪA]N)\]?\s*[:.]?\s*/i, "").replace(/<\/?span[^>]*>/g, "");
        continue;
      }
      if (/^\[?[ĐD][ÁA]P\s*[ÁA]N\]?[:.]?/i.test(p)) {
        const val = p.replace(/^\[?[ĐD][ÁA]P\s*[ÁA]N\]?\s*[:.]?\s*/i, "").trim();
        if (cur.part === 1) { const m = val.toUpperCase().match(/[A-D]/); if (m) cur.answer = "ABCD".indexOf(m[0]); }
        else if (cur.part === 2) { const arr = parseTfAnswerString(val); cur.statements.forEach((st, idx) => { st.answer = !!arr[idx]; }); }
        else cur.answer = normalizeShortAns(val);
        continue;
      }

      if (!inSol && cur.part === 1) {
        const inline = splitInlineOptions(raw);
        if (inline) {
          Object.entries(inline.out).forEach(([k, v]) => { cur.options[Number(k)] = v; });
          if (inline.markedIdx >= 0) cur.answer = inline.markedIdx;
          continue;
        }
        const mc = p.match(/^(\*)?\s*([A-D])\s*[.)]\s*(.*)$/i);
        if (mc) {
          const idx = "ABCD".indexOf(mc[2].toUpperCase());
          if (mc[1] || raw.includes('data-marked-ans="1"')) cur.answer = idx;
          cur.options[idx] = raw.replace(/^\s*(?:<[^>]+>|\s)*\*?\s*[A-D]\s*[.)]\s*/i, "").replace(/<\/?span[^>]*>/g, "").trim();
          continue;
        }
      }

      const tf = p.match(/^([a-d])\s*[.)]\s*(?:\[(Đ|D|S)\])?\s*(.*)$/i);
      if (!inSol && cur.part === 2 && tf) {
        const isMarked = raw.includes('data-marked-ans="1"');
        cur.statements.push({
          label: tf[1].toLowerCase(),
          text: raw.replace(/^\s*(?:<[^>]+>|\s)*[a-d]\s*[.)]\s*(\[(Đ|D|S)\])?\s*/i, "").replace(/<\/?span[^>]*>/g, "").trim(),
          answer: tf[2] ? tf[2].toUpperCase() !== "S" : isMarked
        });
        continue;
      }
      if (inSol) cur.solution += (cur.solution ? "<br/>" : "") + raw.replace(/<\/?span[^>]*>/g, "");
      else cur.text += (cur.text ? "<br/>" : "") + raw.replace(/<\/?span[^>]*>/g, "");
    }
    flushCur();

    qs.forEach((q, idx) => {
      const k = q.num || (idx + 1);
      if (q.part === 1 && answerKeyMap[k] !== undefined) q.answer = answerKeyMap[k];
    });

    return { questions: qs, essayHTML: essay.join("") };
  }

  return { parseDocx };
})();

async function handleWordUpload(e) {
  const file = e.target.files[0];
  if (!file) return;
  try {
    const result = await OriginWordEngine.parseDocx(file);
    state.parsedWordQuestions = result.questions;
    state.parsedEssayHTML = result.essayHTML;

    if (!result.questions.length && !result.essayHTML) {
      document.getElementById("word-preview-area").style.display = "none";
      return showToast("Không tìm thấy câu hỏi nào trong file Word!", "warn");
    }

    document.getElementById("word-preview-area").style.display = "block";
    renderParsedWordEditor();

    const essayBox = document.getElementById("word-essay-preview-box");
    if (result.essayHTML) {
      essayBox.style.display = "block";
      const el = document.getElementById("word-essay-live-preview");
      el.innerHTML = result.essayHTML;
      renderMath(el);
    } else {
      essayBox.style.display = "none";
    }
    showToast(`Đã nhận diện ${result.questions.length} câu hỏi từ file Word!`, "success");
  } catch (err) {
    showToast("Lỗi đọc file Word: " + err.message, "error");
  }
}

function toggleParsedTF(qi, si) {
  state.parsedWordQuestions[qi].statements[si].answer = !state.parsedWordQuestions[qi].statements[si].answer;
  renderParsedWordEditor();
}

function removeParsedQ(i) {
  state.parsedWordQuestions.splice(i, 1);
  if (!state.parsedWordQuestions.length && !state.parsedEssayHTML) {
    document.getElementById("word-preview-area").style.display = "none";
  } else {
    renderParsedWordEditor();
  }
}

async function downloadColorWordTemplate(withEssay = true) {
  if (!window.docx) return showToast("Đang tải thư viện xuất Word, thử lại sau 2 giây.", "warn");
  const { Document, Packer, Paragraph, Table, TableRow, TableCell, WidthType, ShadingType, TextRun } = window.docx;
  const makeRow = (c1, c2 = "", fillHex = null) => new TableRow({
    children: [c1, c2].map((txt, idx) => new TableCell({
      width: { size: idx === 0 ? 18 : 82, type: WidthType.PERCENTAGE },
      shading: fillHex ? { type: ShadingType.CLEAR, color: "auto", fill: fillHex } : undefined,
      children: [new Paragraph({ children: txt ? [new TextRun({ text: txt, bold: !!fillHex || txt === "Đáp án" || txt === "Lời giải" })] : [] })]
    }))
  });

  const rows = [];
  // 30 câu Trắc nghiệm nhiều lựa chọn (NLC) - Xanh lá CCFFCC
  for (let q = 1; q <= 30; q++) {
    rows.push(makeRow("Câu " + q, "", "CCFFCC"));
    rows.push(makeRow("A", ""));
    rows.push(makeRow("B", ""));
    rows.push(makeRow("C", ""));
    rows.push(makeRow("D", ""));
    rows.push(makeRow("Đáp án", ""));
    rows.push(makeRow("Lời giải", ""));
  }
  // 10 câu Đúng / Sai - Cam FBE4D5
  for (let q = 1; q <= 10; q++) {
    rows.push(makeRow("Câu " + q, "", "FBE4D5"));
    rows.push(makeRow("a)", ""));
    rows.push(makeRow("b)", ""));
    rows.push(makeRow("c)", ""));
    rows.push(makeRow("d)", ""));
    rows.push(makeRow("Đáp án", ""));
    rows.push(makeRow("Lời giải", ""));
  }
  // 15 câu Trả lời ngắn (TLN) - Xanh dương DEEAF6
  for (let q = 1; q <= 15; q++) {
    rows.push(makeRow("Câu " + q, "", "DEEAF6"));
    rows.push(makeRow("Đáp án", ""));
    rows.push(makeRow("Lời giải", ""));
  }
  // 10 câu Tự luận - Tím hồng EAD1DC
  for (let t = 1; t <= 10; t++) {
    rows.push(makeRow("Tự luận " + t, "", "EAD1DC"));
    rows.push(makeRow("Lời giải", ""));
  }

  const doc = new Document({
    sections: [{
      children: [new Table({ width: { size: 100, type: WidthType.PERCENTAGE }, rows })]
    }]
  });
  triggerDownload(await Packer.toBlob(doc), "OriginMath_MauDe_Tho.docx");
}

function toggleStudioWhitelistBox() {
  const show = document.getElementById("st-access-mode").value === "whitelist";
  document.getElementById("st-whitelist-box").style.display = show ? "block" : "none";
  if (show) renderStudentPicker("st-student-picker", []);
    populateTargetClassDropdown();
}

function onStudioModeChange() {
  const mode = document.getElementById("st-mode")?.value || "practice";
  const eBox = document.getElementById("st-exam-schedule-opts");
  if (eBox) eBox.style.display = mode === "exam" ? "grid" : "none";
}

async function publishParsedExam() {
  if (!state.parsedWordQuestions.length && !state.parsedEssayHTML) {
    return showToast("Chưa có nội dung đề để xuất bản!", "warn");
  }
  const mode = document.getElementById("st-mode").value;
  const openRaw = document.getElementById("st-open-at")?.value || "";
  const closeRaw = document.getElementById("st-close-at")?.value || "";
  const openAt = mode === "exam" && openRaw ? new Date(openRaw).getTime() : 0;
  const closeAt = mode === "exam" && closeRaw ? new Date(closeRaw).getTime() : 0;
  if (openAt && closeAt && closeAt <= openAt) {
    return showToast("Thời gian ĐÓNG phòng khảo thí phải sau thời gian MỞ phòng!", "error");
  }

  const whitelistRaw = (document.getElementById("st-whitelist-input")?.value || "")
    .split(/[\s,;]+/).map(x => x.trim().toLowerCase()).filter(Boolean);
  const targetClass = document.getElementById("st-target-class")?.value || "ALL";
  const grade = document.getElementById("st-grade").value;

  const obj = {
    id: "set-" + Date.now(),
    code: (document.getElementById("st-code").value.trim() || "OM-" + Date.now().toString().slice(-4)).toUpperCase(),
    title: document.getElementById("st-title").value.trim() || "Đề Toán Origin Math",
    mode,
    grade,
    accessMode: document.getElementById("st-access-mode").value,
    allowedStudents: whitelistRaw,
    targetClass,
    duration: Number(document.getElementById("st-duration").value) || 60,
    maxViolations: Number(document.getElementById("st-maxviol").value) || 3,
    openAt,
    closeAt,
    scoresPublished: mode === "practice",
    solutionPublished: mode === "practice",
    scoring: {
      p1: Number(document.getElementById("st-p1-pts").value) || 0.25,
      p2: Number(document.getElementById("st-p2-pts").value) || 1.0,
      p3: Number(document.getElementById("st-p3-pts").value) || 0.5,
      scaleMode: document.getElementById("st-scale-mode").value
    },
    questions: JSON.parse(JSON.stringify(state.parsedWordQuestions)),
    essayHTML: state.parsedEssayHTML,
    organizerName: state.user?.name || "Quản trị viên",
    organizerRole: state.user?.role || "admin",
    createdAt: Date.now()
  };

  try {
    if (isFirebaseLive) showToast("Đang nén & đồng bộ bộ đề lên Cloud...", "info");
    await saveExamToCloud(obj);
  } catch (err) {
    console.error("publishParsedExam cloud save failed:", err);
    const code = err?.code || "";
    const msg = err?.message || String(err);
    const hint = String(code).includes("permission")
      ? " (Kiểm tra lại Firestore Rules trên Firebase Console)"
      : "";
    showToast(`Lỗi lưu Cloud [${code || "ERR"}]: ${msg}${hint}`, "error");
    return;
  }

  state.sets = [obj, ...state.sets.filter(x => x.id !== obj.id)];
  saveAndBroadcast("exam");

  // Tự động phát thông báo đến học sinh thuộc lớp / khối tương ứng CHỈ SAU KHI ĐỀ ĐÃ LƯU THÀNH CÔNG
  const schedNote = (mode === "exam" && (openAt || closeAt))
    ? ` (${openAt ? "Mở: " + formatDateTimeVN(openAt) : ""}${openAt && closeAt ? " — " : ""}${closeAt ? "Đóng: " + formatDateTimeVN(closeAt) : ""})`
    : "";
  await createNotification({
    title: mode === "exam" ? `Kỳ khảo thí mới: ${obj.title}` : `Đề luyện tập mới: ${obj.title}`,
    message: `${obj.organizerName} vừa đăng ${mode === "exam" ? "kỳ khảo thí" : "bộ luyện đề"} mã ${obj.code} (${obj.questionCount} câu, ${obj.duration} phút)${schedNote}.`,
    type: mode,
    targetType: targetClass !== "ALL" ? "class" : "grade",
    targetValue: targetClass !== "ALL" ? targetClass : grade
  });

  state.parsedWordQuestions = [];
  state.parsedEssayHTML = "";
  document.getElementById("word-preview-area").style.display = "none";
  document.getElementById("word-essay-preview-box").style.display = "none";
  ["st-title", "st-code", "st-whitelist-input", "word-file-input", "st-open-at", "st-close-at"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
  const accSel = document.getElementById("st-access-mode");
  if (accSel) accSel.value = "grade";
  const wlBox = document.getElementById("st-whitelist-box");
  if (wlBox) wlBox.style.display = "none";
  const clsSel = document.getElementById("st-target-class");
  if (clsSel) clsSel.value = "ALL";
  document.querySelectorAll("#st-student-picker input[type='checkbox']").forEach(chk => { chk.checked = false; });
  refreshAllViews();
  showToast(`Đã xuất bản "${obj.title}" (${obj.code}) và gửi thông báo!`, "success");
}

function switchStudioTab(tab, btn) {
  const tabEl = document.getElementById(`studio-tab-${tab}`);
  if (!tabEl) return;
  try { localStorage.setItem("om_v8_studio_tab", tab); } catch (_) {}
  document.querySelectorAll(".studio-tab").forEach(t => t.classList.remove("active"));
  tabEl.classList.add("active");
  if (btn && btn.parentElement) {
    btn.parentElement.querySelectorAll(".pill").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
  } else {
    document.querySelectorAll("#view-studio .filter-pills .pill").forEach(p => {
      const oc = p.getAttribute("onclick") || "";
      p.classList.toggle("active", oc.includes(`'${tab}'`));
    });
  }
  if (tab === "accounts") renderAccountsTable();
  if (tab === "manage") renderManageSetsTable();
  if (tab === "monitor") renderMonitorTable();
  if (tab === "notify") renderStudioNotifyTab();
  if (tab === "accounts") renderTeacherClassesPickerForCreate();
}

function renderManageSetsTable() {
  const tbody = document.getElementById("manage-sets-tbody");
  if (!tbody) return;
  tbody.innerHTML = state.sets.length ? state.sets.map(s => {
    const isExam = s.mode === "exam";
    let statusCell = "";
    if (isExam) {
      const scoreBadge = s.scoresPublished
        ? `<span class="chip chip-success"><i class="fa-solid fa-ranking-star"></i> Đã công bố điểm</span>`
        : `<span class="chip chip-warn"><i class="fa-solid fa-hourglass-half"></i> Chưa công bố điểm</span>`;
      const solBadge = s.solutionPublished
        ? `<span class="chip chip-success"><i class="fa-solid fa-check-double"></i> Đã công bố ĐA</span>`
        : `<span class="chip chip-warn"><i class="fa-solid fa-lock"></i> Ẩn ĐA</span>`;
      const schedTxt = (s.openAt || s.closeAt)
        ? `<div class="muted" style="font-size:11px;margin-top:3px;">${s.openAt ? "Mở: " + formatDateTimeVN(s.openAt) : ""}${s.openAt && s.closeAt ? "<br/>" : ""}${s.closeAt ? "Đóng: " + formatDateTimeVN(s.closeAt) : ""}</div>`
        : `<div class="muted" style="font-size:11px;margin-top:3px;">Mở tự do</div>`;
      statusCell = `<div style="display:flex;gap:4px;flex-wrap:wrap;">${scoreBadge}${solBadge}</div>${schedTxt}`;
    } else {
      statusCell = `<span class="chip chip-success">Mở ĐA khi làm ≥ 70%</span>`;
    }
    return `<tr>
      <td><strong>${escapeHtml(s.title)}</strong><div class="muted">${escapeHtml(s.code)} • ${s.questionCount ?? (s.questions || []).length} câu${s.targetClass && s.targetClass !== "ALL" ? ` • Lớp ${escapeHtml(s.targetClass)}` : ""}</div></td>
      <td><span class="chip chip-primary">${gradeBadgeLabel(s.grade)}</span></td>
      <td>${isExam ? "Khảo thí" : "Luyện đề"}</td>
      <td>${statusCell}</td>
      <td>
        <div class="action-cell-group">
          ${isExam ? `<button class="btn ${s.scoresPublished ? 'btn-warning' : 'btn-primary'} btn-xs" onclick="toggleExamScoresPublish('${s.id}')" title="Công bố hoặc ẩn điểm chính thức & Bảng xếp hạng"><i class="fa-solid ${s.scoresPublished ? 'fa-eye-slash' : 'fa-ranking-star'}"></i> ${s.scoresPublished ? "Ẩn điểm" : "Công bố điểm & BXH"}</button>` : ""}
          ${isExam ? `<button class="btn ${s.solutionPublished ? 'btn-warning' : 'btn-success'} btn-xs" onclick="toggleExamSolutionPublish('${s.id}')" title="Công bố hoặc ẩn đáp án chi tiết kỳ khảo thí"><i class="fa-solid ${s.solutionPublished ? 'fa-eye-slash' : 'fa-bullhorn'}"></i> ${s.solutionPublished ? "Ẩn ĐA" : "Công bố ĐA"}</button>` : ""}
          ${isExam ? `<button class="btn btn-ghost btn-xs" onclick="openExamScheduleModal('${s.id}')" title="Chỉnh giờ mở/đóng phòng khảo thí"><i class="fa-regular fa-clock"></i> Lịch mở</button>` : ""}
          <button class="btn btn-ghost btn-xs" onclick="openSetPermissionModal('${s.id}')"><i class="fa-solid fa-user-lock"></i> Quyền</button>
          <button class="btn btn-danger btn-xs" onclick="deleteSet('${s.id}')"><i class="fa-solid fa-trash"></i></button>
        </div>
      </td>
    </tr>`;
  }).join("") : `<tr><td colspan="5" class="muted">Chưa có đề nào.</td></tr>`;
}

async function toggleExamScoresPublish(setId) {
  const s = state.sets.find(x => x.id === setId);
  if (!s) return;
  s.scoresPublished = !s.scoresPublished;
  saveAndBroadcast("exam");
  if (isFirebaseLive && fbDb) {
    await fbDb.collection("exams").doc(s.id).set({ scoresPublished: s.scoresPublished }, { merge: true }).catch(() => {});
  }
  if (s.scoresPublished) {
    await createNotification({
      title: `Đã công bố điểm & BXH: ${s.title}`,
      message: `${state.user?.name || "Giáo viên"} đã hoàn tất chấm điểm và công bố Điểm chính thức & Bảng xếp hạng kỳ khảo thí "${s.title}" (${s.code}). Vào mục Lịch sử & Xếp hạng để xem ngay!`,
      type: "solution",
      targetType: s.targetClass && s.targetClass !== "ALL" ? "class" : "grade",
      targetValue: s.targetClass && s.targetClass !== "ALL" ? s.targetClass : s.grade
    });
  }
  refreshAllViews();
  showToast(s.scoresPublished ? `Đã CÔNG BỐ điểm & BXH "${s.title}" và gửi thông báo tới lớp!` : `Đã ẩn điểm & BXH "${s.title}".`, "success");
}

async function toggleExamSolutionPublish(setId) {
  const s = state.sets.find(x => x.id === setId);
  if (!s) return;
  s.solutionPublished = !s.solutionPublished;
  saveAndBroadcast("exam");
  if (isFirebaseLive && fbDb) {
    await fbDb.collection("exams").doc(s.id).set({ solutionPublished: s.solutionPublished }, { merge: true }).catch(() => {});
  }
  if (s.solutionPublished) {
    await createNotification({
      title: `Đã công bố đáp án: ${s.title}`,
      message: `${state.user?.name || "Giáo viên"} đã công bố đáp án và lời giải chi tiết cho kỳ khảo thí "${s.title}" (${s.code}). Học sinh có thể vào Lịch sử & Xếp hạng để xem lại ngay!`,
      type: "solution",
      targetType: s.targetClass && s.targetClass !== "ALL" ? "class" : "grade",
      targetValue: s.targetClass && s.targetClass !== "ALL" ? s.targetClass : s.grade
    });
  }
  refreshAllViews();
  showToast(s.solutionPublished ? `Đã CÔNG BỐ đáp án "${s.title}" và gửi thông báo!` : `Đã ẩn đáp án "${s.title}".`, "success");
}

function openExamScheduleModal(setId) {
  const s = state.sets.find(x => x.id === setId);
  if (!s) return;
  document.getElementById("result-modal-title").innerHTML = `<i class="fa-regular fa-calendar-clock"></i> Lịch mở phòng: ${escapeHtml(s.code)}`;
  document.getElementById("result-modal-body").innerHTML = `
    <div class="field">
      <label>Thời gian MỞ phòng khảo thí (để trống = mở ngay)</label>
      <input type="datetime-local" id="edit-exam-open" step="1" value="${toDatetimeLocalValue(s.openAt)}" />
    </div>
    <div class="field">
      <label>Thời gian ĐÓNG phòng khảo thí (để trống = không giới hạn)</label>
      <input type="datetime-local" id="edit-exam-close" step="1" value="${toDatetimeLocalValue(s.closeAt)}" />
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">
      <button type="button" class="btn btn-primary" onclick="saveExamSchedule('${s.id}')"><i class="fa-solid fa-floppy-disk"></i> Lưu khung giờ</button>
      <button type="button" class="btn btn-ghost" onclick="document.getElementById('edit-exam-open').value='';document.getElementById('edit-exam-close').value='';">Xóa giới hạn</button>
    </div>
  `;
  document.getElementById("result-modal").style.display = "grid";
}

async function saveExamSchedule(setId) {
  const s = state.sets.find(x => x.id === setId);
  if (!s) return;
  const oRaw = document.getElementById("edit-exam-open")?.value || "";
  const cRaw = document.getElementById("edit-exam-close")?.value || "";
  const openAt = oRaw ? new Date(oRaw).getTime() : 0;
  const closeAt = cRaw ? new Date(cRaw).getTime() : 0;
  if (openAt && closeAt && closeAt <= openAt) {
    return showToast("Thời gian ĐÓNG phòng phải sau thời gian MỞ phòng!", "error");
  }
  s.openAt = openAt;
  s.closeAt = closeAt;
  saveAndBroadcast("exam");
  if (isFirebaseLive && fbDb) {
    await fbDb.collection("exams").doc(s.id).set({ openAt, closeAt }, { merge: true }).catch(() => {});
  }
  closeModal("result-modal");
  refreshAllViews();
  showToast("Đã cập nhật thời gian mở phòng khảo thí!", "success");
}

function openSetPermissionModal(setId) {
  const s = state.sets.find(x => x.id === setId);
  if (!s) return;
  document.getElementById("result-modal-title").innerHTML = `<i class="fa-solid fa-user-lock"></i> Phân quyền: ${escapeHtml(s.code)}`;
  const body = document.getElementById("result-modal-body");
  body.innerHTML = `
    <div class="field">
      <label>Chế độ quyền vào phòng</label>
      <select id="edit-set-access">
        <option value="grade" ${s.accessMode !== "whitelist" ? "selected" : ""}>Theo Khối / Quyền đã duyệt</option>
        <option value="whitelist" ${s.accessMode === "whitelist" ? "selected" : ""}>Chỉ học sinh được chọn</option>
      </select>
    </div>
    <div class="field">
      <label>Tên đăng nhập học sinh (cách nhau dấu phẩy)</label>
      <input type="text" id="edit-set-whitelist" value="${escapeHtml((s.allowedStudents || []).join(", "))}" />
    </div>
    <div id="edit-set-picker" class="student-picker-grid" style="margin-bottom:14px;"></div>
    <button class="btn btn-primary" onclick="saveSetPermissions('${s.id}')"><i class="fa-solid fa-floppy-disk"></i> Lưu</button>
  `;
  renderStudentPicker("edit-set-picker", s.allowedStudents || [], "edit-set-whitelist");
  document.getElementById("result-modal").style.display = "grid";
}

async function saveSetPermissions(setId) {
  const s = state.sets.find(x => x.id === setId);
  if (!s) return;
  s.accessMode = document.getElementById("edit-set-access").value;
  s.allowedStudents = (document.getElementById("edit-set-whitelist").value || "")
    .split(/[\s,;]+/).map(x => x.trim().toLowerCase()).filter(Boolean);
  saveAndBroadcast("exam");
  if (isFirebaseLive) await fbDb.collection("exams").doc(s.id).set({ accessMode: s.accessMode, allowedStudents: s.allowedStudents }, { merge: true }).catch(() => {});
  closeModal("result-modal");
  refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
  showToast("Đã cập nhật phân quyền", "success");
}

async function deleteSet(setId) {
  if (!confirm("Xóa đề này?")) return;
  state.sets = state.sets.filter(s => s.id !== setId);
  saveAndBroadcast("exam");
  if (isFirebaseLive) {
    await deleteExamChunksFromCloud(setId);
    await fbDb.collection("exams").doc(setId).delete().catch(() => {});
  }
  refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
    }
  } catch (_) {}
  showToast("Đã xóa đề", "info");
}

function getUserAvatar(uid) {
  return (state.usersMap[uid] && state.usersMap[uid].avatar) || getDefaultAvatar("Nam");
}

function adminDeleteSubmission(subId) {
  if (!state.user || state.user.role !== "admin") return;
  if (!confirm("Xóa bản ghi lịch sử làm bài này?")) return;
  state.submissions = state.submissions.filter(s => s.id !== subId);
  saveAndBroadcast("sub_delete");
  if (isFirebaseLive && fbDb) fbDb.collection("submissions").doc(subId).delete().catch(() => {});
  renderHistory();
  showToast("Đã xóa lịch sử làm bài", "info");
}

async function adminClearAllSubmissions() {
  if (!state.user || state.user.role !== "admin") return;
  if (!confirm("Xóa TOÀN BỘ lịch sử làm bài của tất cả học sinh?")) return;
  if (isFirebaseLive && fbDb) {
    try {
      const snap = await fbDb.collection("submissions").get();
      const batch = fbDb.batch();
      snap.docs.forEach(d => batch.delete(d.ref));
      await batch.commit();
    } catch (_) {}
  }
  state.submissions = [];
  saveAndBroadcast("sub_clear_all");
  renderHistory();
  showToast("Đã xóa toàn bộ lịch sử làm bài", "info");
}

async function adminClearExamLeaderboard() {
  if (!state.user || state.user.role !== "admin") return;
  const lbSelect = document.getElementById("lb-exam-filter");
  const targetExam = lbSelect ? lbSelect.value : "ALL";
  const msg = targetExam === "ALL"
    ? "Xóa toàn bộ Bảng xếp hạng của TẤT CẢ kỳ khảo thí?"
    : "Xóa Bảng xếp hạng của kỳ khảo thí đang chọn?";
  if (!confirm(msg)) return;
  const toDelete = state.submissions.filter(s => targetExam === "ALL" ? s.mode === "exam" : (s.mode === "exam" && s.examId === targetExam));
  if (isFirebaseLive && fbDb && toDelete.length) {
    try {
      const batch = fbDb.batch();
      toDelete.forEach(s => batch.delete(fbDb.collection("submissions").doc(s.id)));
      await batch.commit();
    } catch (_) {}
  }
  if (targetExam === "ALL") {
    state.submissions = state.submissions.filter(s => s.mode !== "exam");
  } else {
    state.submissions = state.submissions.filter(s => !(s.mode === "exam" && s.examId === targetExam));
  }
  saveAndBroadcast("lb_clear");
  renderHistory();
  showToast("Đã xóa dữ liệu Bảng xếp hạng", "info");
}

function renderHistory() {
  const isAdmin = state.user && state.user.role === "admin";
  const isStaff = state.user && (state.user.role === "admin" || state.user.role === "teacher");
  const curUid = state.user ? state.user.uid : "guest-local";
  const stuFilterEl = document.getElementById("hist-student-filter");
  const selectedStuUid = stuFilterEl ? stuFilterEl.value : "ALL";

  if (stuFilterEl && isStaff) {
    const stuOptions = Object.values(state.usersMap).filter(u => u.role === "student");
    stuFilterEl.innerHTML = `<option value="ALL">Tất cả học sinh (${state.submissions.length})</option>` +
      stuOptions.map(u => `<option value="${u.uid}" ${selectedStuUid === u.uid ? "selected" : ""}>${escapeHtml(u.name)} (@${escapeHtml(u.username)})</option>`).join("");
  }

  let visibleSubs = isStaff
    ? (selectedStuUid === "ALL" ? state.submissions : state.submissions.filter(s => s.uid === selectedStuUid))
    : state.submissions.filter(s => s.uid === curUid);

  const histBody = document.getElementById("history-tbody");
  if (histBody) {
    histBody.innerHTML = visibleSubs.length ? visibleSubs.map(s => {
      const stuName = state.usersMap[s.uid]?.name || s.studentName || "Học sinh";
      return `
      <tr>
        <td>
          <strong>${escapeHtml(s.examTitle)}</strong>
          ${isStaff ? `<div class="chip chip-primary" style="margin-top:3px;">${escapeHtml(stuName)}</div>` : ""}
          <div class="muted">${new Date(s.submittedAt).toLocaleString("vi-VN")}</div>
        </td>
        <td><span class="chip ${s.mode === 'exam' ? 'chip-primary' : 'chip-success'}">${s.mode === "exam" ? "Khảo thí" : "Luyện đề"}</span></td>
        <td>
          ${(() => {
            const setObj = state.sets.find(x => x.id === s.examId);
            const isExamUnpub = s.mode === "exam" && !isStaff && setObj && !setObj.scoresPublished;
            if (isExamUnpub) return `<span class="chip chip-warn">Chờ công bố</span>`;
            const essayTag = (s.mode === "exam" && s.hasEssay)
              ? (s.essayGraded
                  ? `<div class="muted" style="font-size:11px;">TN: ${s.mcScore ?? s.score} + TL: ${s.essayScore ?? 0}</div>`
                  : `<div class="muted" style="font-size:11px;">TN: ${s.mcScore ?? s.score} • TL: Chờ chấm</div>`)
              : "";
            return `<strong style="color:var(--primary);font-size:15px;">${s.score}</strong>${essayTag}`;
          })()}
        </td>
        <td>
          <div class="action-cell-group">
            <button class="btn btn-ghost btn-xs" onclick="openSavedSubmission('${s.id}')"><i class="fa-regular fa-eye"></i> Xem</button>
            ${s.mode === "practice" && !isStaff ? `<button class="btn btn-warning btn-xs" onclick="startPractice('${s.examId}')"><i class="fa-solid fa-wrench"></i> Sửa sai</button>` : ""}
            ${isAdmin ? `<button class="btn btn-danger btn-xs" onclick="adminDeleteSubmission('${s.id}')" title="Xóa bản ghi"><i class="fa-solid fa-trash"></i></button>` : ""}
          </div>
        </td>
      </tr>`;
    }).join("") : `<tr><td colspan="4" class="muted">Chưa có lịch sử làm bài.</td></tr>`;
  }

  const examSubs = state.submissions.filter(s => s.mode === "exam");
  const lbSelect = document.getElementById("lb-exam-filter");
  const selectedExamId = lbSelect ? lbSelect.value : "ALL";
  if (lbSelect) {
    const examTitlesMap = {};
    examSubs.forEach(s => { examTitlesMap[s.examId] = s.examTitle; });
    state.sets.filter(s => s.mode === "exam").forEach(s => { examTitlesMap[s.id] = s.title; });
    lbSelect.innerHTML = `<option value="ALL">Tất cả kỳ khảo thí</option>` +
      Object.entries(examTitlesMap).map(([eid, etitle]) =>
        `<option value="${eid}" ${selectedExamId === eid ? "selected" : ""}>${escapeHtml(etitle)}</option>`
      ).join("");
  }

  const filteredExamSubs = (selectedExamId === "ALL" ? examSubs : examSubs.filter(s => s.examId === selectedExamId))
    .filter(s => {
      if (isStaff) return true;
      const setObj = state.sets.find(x => x.id === s.examId);
      return !setObj || !!setObj.scoresPublished;
    });
  const bestMap = {};
  filteredExamSubs.forEach(s => {
    const key = selectedExamId === "ALL" ? `${s.examId}_${s.uid}` : s.uid;
    const sc = Number(s.score || 0);
    if (!bestMap[key] || sc > bestMap[key].score) {
      bestMap[key] = {
        uid: s.uid,
        name: (state.usersMap[s.uid]?.name || s.studentName),
        examTitle: s.examTitle,
        score: sc
      };
    }
  });

  const sorted = Object.values(bestMap).sort((a, b) => b.score - a.score).slice(0, 10);
  const medals = ["🥇 Nhất", "🥈 Nhì", "🥉 Ba"];
  const lbBox = document.getElementById("leaderboard-list");
  if (lbBox) {
    lbBox.innerHTML = sorted.length ? sorted.map((x, i) => `
      <div class="lb-item">
        <div class="lb-rank">${medals[i] || (i + 1)}</div>
        <img src="${getUserAvatar(x.uid)}" alt=""/>
        <div style="min-width:0;flex:1;">
          <strong style="display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(x.name)}</strong>
          <small class="muted">${escapeHtml(x.examTitle)}</small>
        </div>
        <div class="lb-score">${x.score} đ</div>
      </div>`).join("") : (() => {
    if (!isStaff && selectedExamId !== "ALL") {
      const setObj = state.sets.find(x => x.id === selectedExamId);
      if (setObj && !setObj.scoresPublished) {
        return `<div class="solution-locked-box" style="margin-top:6px;"><i class="fa-solid fa-hourglass-half"></i><div><strong>Chưa công bố Bảng xếp hạng</strong><div style="margin-top:2px;">Kỳ khảo thí "${escapeHtml(setObj.title)}" đang chờ giáo viên chấm điểm và công bố BXH.</div></div></div>`;
      }
    }
    return `<p class="muted">Chưa có kết quả khảo thí được công bố.</p>`;
  })();
  }
}

async function openSavedSubmission(subId) {
  const sub = state.submissions.find(s => s.id === subId);
  if (!sub) return;
  if (sub.strippedImages) {
    const examObj = state.sets.find(s => s.id === sub.examId);
    if (examObj && await ensureExamQuestionsLoaded(examObj)) {
      const qById = {};
      (examObj.questions || []).forEach(q => { qById[q.id] = q; });
      (sub.details || []).forEach(d => {
        if (d.q && qById[d.q.id]) d.q = qById[d.q.id];
      });
    }
  }
  showSubmissionResultModal(sub);
}

function isExamParticipantRecord(p) {
  if (!p) return false;
  if (p.mode === "practice" || p.status === "Đã nộp luyện đề") return false;
  const setObj = state.sets.find(s => s.id === p.examId);
  if (setObj && setObj.mode !== "exam") return false;
  return true;
}

async function deleteMonitorRecord(partId) {
  if (!state.user || (state.user.role !== "admin" && state.user.role !== "teacher")) return;
  if (!confirm("Xóa bản ghi giám sát này khỏi hệ thống?")) return;
  state.participants = state.participants.filter(p => p.id !== partId);
  saveAndBroadcast("participant_delete");
  if (isFirebaseLive && fbDb) {
    try {
      await fbDb.collection("participants").doc(partId).delete();
    } catch (err) {
      console.warn("Firestore participant delete:", err);
    }
  }
  renderMonitorTable();
  showToast("Đã xóa bản ghi giám sát khỏi hệ thống!", "info");
}

async function clearMonitorRecords() {
  if (!state.user || (state.user.role !== "admin" && state.user.role !== "teacher")) return;
  const examFilterEl = document.getElementById("mon-exam-filter");
  const curFilter = examFilterEl ? examFilterEl.value : "ALL";
  const msg = curFilter === "ALL"
    ? "Xóa TOÀN BỘ dữ liệu giám sát đã lưu trên hệ thống?"
    : "Xóa toàn bộ dữ liệu giám sát của kỳ khảo thí đang chọn?";
  if (!confirm(msg)) return;

  const toDelete = curFilter === "ALL"
    ? [...state.participants]
    : state.participants.filter(p => p.examId === curFilter);

  if (isFirebaseLive && fbDb && toDelete.length) {
    try {
      const batch = fbDb.batch();
      toDelete.forEach(p => batch.delete(fbDb.collection("participants").doc(p.id)));
      await batch.commit();
    } catch (err) {
      console.warn("Firestore clearMonitorRecords:", err);
    }
  }

  if (curFilter === "ALL") {
    state.participants = [];
  } else {
    state.participants = state.participants.filter(p => p.examId !== curFilter);
  }
  saveAndBroadcast("participant_clear");
  renderMonitorTable();
  showToast("Đã xóa dữ liệu giám sát trên hệ thống!", "success");
}

function openGradeEssayModal(subId, partId) {
  const sub = state.submissions.find(s => s.id === subId);
  if (!sub) return showToast("Không tìm thấy bài làm của thí sinh!", "error");
  const mc = Number(sub.mcScore ?? sub.score ?? 0);
  const curEssay = sub.essayScore !== null && sub.essayScore !== undefined ? sub.essayScore : "";
  const curNote = sub.essayNote || "";
  const stuName = state.usersMap[sub.uid]?.name || sub.studentName || "Học sinh";

  document.getElementById("result-modal-title").innerHTML = `<i class="fa-solid fa-pen-fancy"></i> Chấm điểm Tự luận — ${escapeHtml(stuName)}`;
  document.getElementById("result-modal-body").innerHTML = `
    <div style="display:flex;flex-direction:column;gap:12px;">
      <div class="scoring-box" style="margin-bottom:0;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <div>
          <strong>${escapeHtml(sub.examTitle)}</strong>
          <div class="muted">Thí sinh: <strong>${escapeHtml(stuName)}</strong></div>
        </div>
        <span class="chip chip-primary" style="font-size:13px;">Điểm Trắc nghiệm: <strong>${mc}</strong></span>
      </div>
      <div class="form-grid" style="margin-bottom:0;">
        <div class="field">
          <label>Điểm Tự luận (cộng trực tiếp vào tổng điểm)</label>
          <input type="number" id="grade-essay-score" step="0.25" min="0" max="10" value="${curEssay}" placeholder="VD: 2.5"
            oninput="const v=Number(this.value||0); document.getElementById('grade-essay-total-preview').textContent=(${mc}+v).toFixed(2);" />
        </div>
        <div class="field">
          <label>Tổng điểm dự kiến</label>
          <div style="padding:8px 12px;border-radius:9px;background:var(--primary-soft);color:var(--primary);font-family:'JetBrains Mono',monospace;font-size:16px;font-weight:800;" id="grade-essay-total-preview">${(mc + Number(curEssay || 0)).toFixed(2)}</div>
        </div>
      </div>
      <div class="field">
        <label>Nhận xét của giáo viên (tùy chọn)</label>
        <textarea id="grade-essay-note" rows="2" placeholder="Nhập lời phê / nhận xét bài tự luận...">${escapeHtml(curNote)}</textarea>
      </div>
      <button type="button" class="btn btn-success" onclick="saveGradeEssayModal('${sub.id}', '${partId || ""}')">
        <i class="fa-solid fa-floppy-disk"></i> Lưu điểm tự luận & Cập nhật tổng điểm
      </button>
    </div>
  `;
  document.getElementById("result-modal").style.display = "grid";
}

async function saveGradeEssayModal(subId, partId) {
  const sub = state.submissions.find(s => s.id === subId);
  if (!sub) return;
  const rawVal = document.getElementById("grade-essay-score")?.value;
  if (rawVal === "" || rawVal === null || isNaN(Number(rawVal))) {
    return showToast("Vui lòng nhập điểm tự luận hợp lệ!", "warn");
  }
  const essayScore = Number(Number(rawVal).toFixed(2));
  const mcScore = Number(sub.mcScore ?? sub.score ?? 0);
  const totalScore = Number((mcScore + essayScore).toFixed(2));
  const essayNote = (document.getElementById("grade-essay-note")?.value || "").trim();

  sub.mcScore = mcScore;
  sub.essayScore = essayScore;
  sub.essayGraded = true;
  sub.essayNote = essayNote;
  sub.score = totalScore;
  sub.status = "Đã chấm xong";

  const partRec = state.participants.find(p => p.id === partId || (p.examId === sub.examId && p.uid === sub.uid));
  if (partRec) {
    partRec.mcScore = mcScore;
    partRec.essayScore = essayScore;
    partRec.essayGraded = true;
    partRec.score = totalScore;
    partRec.status = "Đã chấm xong";
    partRec.updatedAt = Date.now();
  }

  saveAndBroadcast("essay_grade");
  if (isFirebaseLive && fbDb) {
    const tasks = [fbDb.collection("submissions").doc(sub.id).set(sub, { merge: true })];
    if (partRec) tasks.push(fbDb.collection("participants").doc(partRec.id).set(partRec, { merge: true }));
    await Promise.all(tasks).catch(() => {});
  }
  closeModal("result-modal");
  refreshAllViews();
  showToast(`Đã lưu điểm tự luận (${essayScore}đ) → Tổng điểm: ${totalScore}đ!`, "success");
}

function renderMonitorTable() {
  const tbody = document.getElementById("monitor-tbody");
  const podBox = document.getElementById("mon-podium-box");
  const pubBar = document.getElementById("mon-exam-publish-bar");
  if (!tbody) return;

  const examFilterEl = document.getElementById("mon-exam-filter");
  const curFilter = examFilterEl ? examFilterEl.value : "ALL";
  const examSets = state.sets.filter(s => s.mode === "exam");

  if (examFilterEl) {
    examFilterEl.innerHTML = `<option value="ALL">Tất cả kỳ khảo thí</option>` +
      examSets.map(s => `<option value="${s.id}" ${curFilter === s.id ? "selected" : ""}>${escapeHtml(s.title)}</option>`).join("");
  }

  if (pubBar) {
    const selExam = curFilter !== "ALL" ? examSets.find(s => s.id === curFilter) : null;
    if (selExam) {
      pubBar.style.display = "block";
      pubBar.innerHTML = `
        <div class="mon-publish-bar">
          <div>
            <strong><i class="fa-solid fa-shield-halved"></i> ${escapeHtml(selExam.title)} (${escapeHtml(selExam.code)})</strong>
            <div class="muted" style="margin-top:2px;">
              Điểm & BXH: <strong>${selExam.scoresPublished ? "Đã công bố" : "Đang ẩn (Chờ chấm)"}</strong> •
              Đáp án chi tiết: <strong>${selExam.solutionPublished ? "Đã công bố" : "Đang ẩn"}</strong>
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn ${selExam.scoresPublished ? 'btn-warning' : 'btn-primary'} btn-sm" onclick="toggleExamScoresPublish('${selExam.id}')">
              <i class="fa-solid ${selExam.scoresPublished ? 'fa-eye-slash' : 'fa-ranking-star'}"></i> ${selExam.scoresPublished ? "Ẩn điểm & BXH" : "Công bố điểm & BXH + Thông báo lớp"}
            </button>
            <button type="button" class="btn ${selExam.solutionPublished ? 'btn-warning' : 'btn-success'} btn-sm" onclick="toggleExamSolutionPublish('${selExam.id}')">
              <i class="fa-solid ${selExam.solutionPublished ? 'fa-eye-slash' : 'fa-bullhorn'}"></i> ${selExam.solutionPublished ? "Ẩn đáp án" : "Công bố đáp án"}
            </button>
          </div>
        </div>`;
    } else {
      pubBar.style.display = "none";
      pubBar.innerHTML = "";
    }
  }

  const onlyExamParts = state.participants.filter(isExamParticipantRecord);
  const rowsData = curFilter === "ALL"
    ? onlyExamParts
    : onlyExamParts.filter(p => p.examId === curFilter);

  const ranked = [...rowsData].filter(x => x.score !== "-" && !isNaN(Number(x.score))).sort((a, b) => Number(b.score || 0) - Number(a.score || 0));
  if (podBox) {
    if (ranked.length >= 1) {
      const top3 = ranked.slice(0, 3);
      const titlesTop = ["🥇 Nhất", "🥈 Nhì", "🥉 Ba"];
      podBox.innerHTML = `<div style="display:flex;gap:8px;flex-wrap:wrap;">` +
        top3.map((item, idx) => `<span class="chip chip-primary">${titlesTop[idx]}: <strong>${escapeHtml(state.usersMap[item.uid]?.name || item.studentName)}</strong> (${escapeHtml(item.examTitle)} — ${item.score}đ)</span>`).join("") +
        `</div>`;
    } else {
      podBox.innerHTML = "";
    }
  }

  const allClasses = Object.values(state.classesMap || {}).flat();

  tbody.innerHTML = rowsData.length ? rowsData.map(p => {
    const examObj = state.sets.find(s => s.id === p.examId);
    const organizer = examObj?.organizerName || (state.user?.role === "teacher" ? state.user.name : "Quản trị / Giáo viên");
    const stuObj = state.usersMap[p.uid];
    const stuClass = allClasses.find(c => (c.students || []).includes(stuObj?.username || ""))?.name;
    const subObj = state.submissions.find(sb => (p.subId && sb.id === p.subId) || (sb.examId === p.examId && sb.uid === p.uid && sb.mode === "exam"));
    const hasEssay = examObj ? setHasEssay(examObj) : !!p.hasEssay;

    const scoreHtml = hasEssay && subObj
      ? `<strong style="color:var(--primary)">${subObj.score}</strong><div class="muted" style="font-size:11px;">TN: ${subObj.mcScore ?? subObj.score} ${subObj.essayGraded ? `+ TL: ${subObj.essayScore ?? 0}` : "• TL: Chờ chấm"}</div>`
      : `<strong style="color:var(--primary)">${p.score}</strong>`;

    return `<tr>
      <td>
        <div class="user-cell">
          <img src="${getUserAvatar(p.uid)}" alt=""/>
          <div>
            <strong>${escapeHtml(stuObj?.name || p.studentName)}</strong>
            ${stuClass ? `<div class="muted">Lớp ${escapeHtml(stuClass)}</div>` : ""}
          </div>
        </div>
      </td>
      <td><strong>${escapeHtml(p.examTitle)}</strong></td>
      <td>${escapeHtml(organizer)}</td>
      <td>${scoreHtml}</td>
      <td>${p.violations}</td>
      <td>
        <div class="action-cell-group">
          <span class="chip ${p.status === 'Bị truất quyền thi' ? 'chip-danger' : p.status === 'Chờ chấm tự luận' ? 'chip-warn' : 'chip-primary'}">${escapeHtml(p.status)}</span>
          ${subObj && hasEssay ? `<button class="btn btn-warning btn-xs" onclick="openGradeEssayModal('${subObj.id}', '${p.id}')" title="Nhập điểm tự luận"><i class="fa-solid fa-pen-fancy"></i> Chấm TL</button>` : ""}
          ${subObj ? `<button class="btn btn-ghost btn-xs" onclick="openSavedSubmission('${subObj.id}')"><i class="fa-solid fa-eye"></i> Xem</button>` : ""}
          <button class="btn btn-danger btn-xs" onclick="deleteMonitorRecord('${p.id}')" title="Xóa khỏi giám sát"><i class="fa-solid fa-trash"></i></button>
        </div>
      </td>
    </tr>`;
  }).join("") : `<tr><td colspan="6" class="muted">Chưa có thí sinh tham gia kỳ khảo thí nào.</td></tr>`;
}

function compressImageFile(file, maxDim = 1000, quality = 0.82) {
  return new Promise((resolve) => {
    const r = new FileReader();
    r.onload = () => {
      const img = new Image();
      img.onload = () => {
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        const c = document.createElement("canvas");
        c.width = Math.round(img.width * scale);
        c.height = Math.round(img.height * scale);
        c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
        resolve(c.toDataURL("image/jpeg", quality));
      };
      img.src = r.result;
    };
    r.readAsDataURL(file);
  });
}

function openImageZoomModal(src) {
  let ov = document.getElementById("img-zoom-lightbox");
  if (!ov) {
    ov = document.createElement("div");
    ov.id = "img-zoom-lightbox";
    ov.style.cssText = "position:fixed;inset:0;z-index:12000;background:rgba(15,23,42,0.9);display:grid;place-items:center;padding:20px;cursor:zoom-out;";
    ov.onclick = () => { ov.style.display = "none"; };
    ov.innerHTML = `<img id="img-zoom-target" style="max-width:95vw;max-height:92vh;border-radius:12px;box-shadow:0 20px 50px rgba(0,0,0,0.6);" alt="Phóng to"/>`;
    document.body.appendChild(ov);
  }
  document.getElementById("img-zoom-target").src = src;
  ov.style.display = "grid";
}

function exportResultsCSV() {
  const lines = ["HocSinh,DeThi,Diem,ViPham,TrangThai"];
  state.participants.forEach(p => lines.push(`"${state.usersMap[p.uid]?.name || p.studentName}","${p.examTitle}",${p.score},${p.violations},"${p.status}"`));
  triggerDownload(new Blob(["\uFEFF" + lines.join("\n")], { type: "text/csv;charset=utf-8;" }), `OriginMath_KetQua_${Date.now()}.csv`);
}

function triggerDownload(blob, name) {
  const url = URL.createObjectURL(blob), a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function initWordDropzone() {
  const dz = document.getElementById("word-dropzone");
  if (!dz) return;
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault(); dz.classList.remove("dragover");
    const f = e.dataTransfer.files[0];
    if (f && f.name.toLowerCase().endsWith(".docx")) handleWordUpload({ target: { files: [f] } });
    else showToast("Vui lòng chọn tệp .docx", "warn");
  });
}

// ---------------- LỐI TẮT ỨNG DỤNG (ĐIỆN THOẠI IOS / ANDROID & MÁY TÍNH) ----------------
function openShortcutGuideModal() {
  const ua = navigator.userAgent || "";
  const isIOS = /iPad|iPhone|iPod/.test(ua);
  const isAndroid = /Android/.test(ua);
  const platformName = isIOS ? "iPhone / iPad (iOS)" : isAndroid ? "Điện thoại Android" : "Máy tính / Laptop";

  document.getElementById("result-modal-title").innerHTML = `<i class="fa-solid fa-mobile-screen-button"></i> Tạo lối tắt như ứng dụng (${platformName})`;
  document.getElementById("result-modal-body").innerHTML = `
    <div style="display:flex;flex-direction:column;gap:12px;font-size:13.5px;line-height:1.6;">
      <div class="scoring-box" style="margin-bottom:0;">
        <strong><i class="fa-brands fa-apple"></i> Trên iPhone / iPad (Safari):</strong>
        <div style="margin-top:4px;">Nhấn biểu tượng <strong>Chia sẻ</strong> (ô vuông có mũi tên lên) → chọn <strong>Thêm vào MH chính</strong> (Add to Home Screen) → nhấn <strong>Thêm</strong>.</div>
      </div>
      <div class="scoring-box" style="margin-bottom:0;">
        <strong><i class="fa-brands fa-android"></i> Trên điện thoại Android (Chrome):</strong>
        <div style="margin-top:4px;">Nhấn nút <strong>⋮</strong> ở góc trên bên phải → chọn <strong>Thêm vào màn hình chính</strong> hoặc <strong>Cài đặt ứng dụng</strong>.</div>
      </div>
      <div class="scoring-box" style="margin-bottom:0;">
        <strong><i class="fa-solid fa-laptop"></i> Trên Laptop / Máy tính (Chrome / Edge):</strong>
        <div style="margin-top:4px;">Nhấn biểu tượng <strong>⋮</strong> (hoặc biểu tượng cài đặt trên thanh địa chỉ) → <strong>Lưu và chia sẻ</strong> / <strong>Ứng dụng</strong> → <strong>Tạo lối tắt</strong> (tích <em>Mở dưới dạng cửa sổ</em> để chạy như app riêng).</div>
      </div>
    </div>
  `;
  document.getElementById("result-modal").style.display = "grid";
}

const APP_BUILD_VERSION = "v24.0.0";

function sanitizeAndMigrateLocalData() {
  try {
    const prevVer = localStorage.getItem("om_app_build_ver");
    const rawMap = JSON.parse(localStorage.getItem("om_v8_users_map") || "{}");
    const cleanMap = {};
    for (const [k, u] of Object.entries(rawMap)) {
      if (!u || typeof u !== "object") continue;
      if (u.uid === "admin-root" || k === "admin-root") {
        cleanMap["admin-root"] = { ...u, uid: "admin-root", role: "admin" };
        continue;
      }
      // Chỉ giữ lại tài khoản hợp lệ có username chuẩn và không phải tài khoản test rác bị hỏng
      if (u.username && USERNAME_REGEX.test(String(u.username).toLowerCase())) {
        const uname = String(u.username).toLowerCase();
        cleanMap[u.uid || k] = {
          ...u,
          uid: u.uid || k,
          username: uname,
          grantedTracks: Array.isArray(u.grantedTracks) ? u.grantedTracks : []
        };
      }
    }
    state.usersMap = cleanMap;
    localStorage.setItem("om_v8_users_map", JSON.stringify(cleanMap));

    // Bảo toàn giá trị blur = 0px chính xác
    const savedPrefs = JSON.parse(localStorage.getItem("om_v8_prefs") || "{}");
    if (savedPrefs.blur !== undefined && savedPrefs.blur !== null) {
      state.prefs.blur = Number(savedPrefs.blur);
    }

    if (prevVer !== APP_BUILD_VERSION) {
      localStorage.setItem("om_app_build_ver", APP_BUILD_VERSION);
      saveAndBroadcast("version_upgrade");
    }
  } catch (e) {
    console.warn("Migration check:", e);
  }
}

async function adminFullSystemReset() {
  if (!state.user || state.user.role !== "admin") return;
  if (!confirm("XÁC NHẬN RESET TOÀN BỘ WEB 100%?\nTất cả tài khoản học sinh, giáo viên, đề thi, lớp học, lịch sử thi và bộ nhớ đệm sẽ bị xóa sạch để bắt đầu lại từ đầu!")) return;

  showToast("Đang xóa toàn bộ dữ liệu và khởi động lại web...", "warn");

  const adminKeep = {
    uid: "admin-root",
    name: "Quản trị viên",
    username: state.user.username || "admin",
    grade: "",
    gender: "Nam",
    dob: "",
    role: "admin",
    grantedTracks: ["10", "11", "12", "THPTQG", "HSG"],
    avatar: getDefaultAvatar("Nam")
  };

  if (isFirebaseLive && fbDb) {
    const cols = ["users", "exams", "submissions", "participants", "notifications", "systemState"];
    const wipePromise = Promise.all(cols.map(async (c) => {
      try {
        const snap = await fbDb.collection(c).get();
        if (!snap.empty) {
          const batch = fbDb.batch();
          snap.docs.forEach(d => batch.delete(d.ref));
          await batch.commit();
        }
      } catch (_) {}
    }));
    await Promise.race([wipePromise, new Promise(res => setTimeout(res, 4000))]);
  }

  Object.keys(localStorage).forEach(k => {
    if (k.startsWith("om_")) localStorage.removeItem(k);
  });
  sessionStorage.clear();

  localStorage.setItem("om_v8_users_map", JSON.stringify({ "admin-root": adminKeep }));
  localStorage.setItem("om_v8_user", JSON.stringify(adminKeep));
  localStorage.setItem("om_v8_active_view", "dashboard");
  localStorage.setItem("om_app_build_ver", APP_BUILD_VERSION);

  if (syncChannel) syncChannel.postMessage({ type: "full_reset", ts: Date.now() });
  window.location.reload();
}


// ---------------- HỆ THỐNG THÔNG BÁO REALTIME, THÔNG BÁO QUAN TRỌNG & POPUP TỰ ĐỘNG ----------------
async function createNotification({ title, message, type = "announcement", important = false, targetType = "all", targetValue = "" }) {
  const isImp = !!important || type === "important";
  const notif = {
    id: "ntf-" + Date.now() + "-" + Math.floor(Math.random() * 1000),
    title: String(title || "Thông báo mới").trim(),
    message: String(message || "").trim(),
    type: isImp ? "important" : type,
    important: isImp,
    targetType,
    targetValue: String(targetValue || ""),
    senderUid: state.user?.uid || "system",
    senderName: state.user?.name || "Hệ thống",
    senderRole: state.user?.role || "system",
    createdAt: Date.now(),
    readBy: state.user?.uid ? [state.user.uid] : []
  };
  state.notifications.unshift(notif);
  state.notifications = state.notifications.slice(0, 120);
  saveAndBroadcast("notif_create");
  if (isFirebaseLive && fbDb) {
    await fbDb.collection("notifications").doc(notif.id).set(notif).catch(() => {});
  }
  updateNotificationBadge();
  renderStudioNotifyTab();
  return notif;
}

function isNotificationForUser(n, user = state.user) {
  if (!user || !n) return false;
  if (user.role === "admin") return true;
  if (n.targetType === "all") return true;
  if (n.targetType === "user") {
    return n.targetValue === user.uid || n.targetValue.toLowerCase() === (user.username || "").toLowerCase();
  }
  if (n.targetType === "grade") {
    const tracks = user.grantedTracks || [];
    return String(user.grade) === String(n.targetValue) || tracks.includes(String(n.targetValue));
  }
  if (n.targetType === "class") {
    const myClasses = getUserClasses(user).map(c => c.toLowerCase());
    return myClasses.includes(String(n.targetValue || "").toLowerCase());
  }
  return false;
}

function getUnreadNotificationsForUser(user = state.user) {
  if (!user) return [];
  return state.notifications
    .filter(n => isNotificationForUser(n, user) && !(n.readBy || []).includes(user.uid))
    .sort((a, b) => {
      const impA = (a.important || a.type === "important") ? 1 : 0;
      const impB = (b.important || b.type === "important") ? 1 : 0;
      if (impB !== impA) return impB - impA;
      return (b.createdAt || 0) - (a.createdAt || 0);
    });
}

function getPendingTasksForUser(user = state.user) {
  if (!user || user.role !== "student") return [];
  const doneSetIds = new Set(state.submissions.filter(s => s.uid === user.uid).map(s => s.examId));
  return state.sets.filter(s => {
    if (doneSetIds.has(s.id)) return false;
    const acc = canAccessSet(s, user);
    if (!acc.allowed) return false;
    if (s.mode === "exam") {
      const win = getExamWindowState(s);
      return win.status === "open" || win.status === "upcoming";
    }
    return true;
  }).slice(0, 6);
}

function checkAndShowUnreadNotifPopup() {
  const modal = document.getElementById("auto-notif-modal");
  if (!modal) return;
  const u = state.user;
  if (!u || state.examSession.active || state.pracSession.active) {
    modal.style.display = "none";
    return;
  }
  const unread = getUnreadNotificationsForUser(u);
  if (!unread.length) {
    modal.style.display = "none";
    return;
  }

  const hasImportant = unread.some(n => n.important || n.type === "important");
  const card = modal.querySelector(".auto-notif-card");
  if (card) card.classList.toggle("has-important", hasImportant);

  const titleEl = document.getElementById("auto-notif-title");
  if (titleEl) {
    titleEl.innerHTML = hasImportant
      ? `<i class="fa-solid fa-triangle-exclamation" style="color:var(--danger);"></i> Thông báo quan trọng`
      : `<i class="fa-solid fa-bell" style="color:var(--primary);"></i> Thông báo mới dành cho bạn`;
  }
  const countChip = document.getElementById("auto-notif-count-chip");
  if (countChip) countChip.textContent = `${unread.length} chưa đọc`;

  const bodyEl = document.getElementById("auto-notif-body");
  if (bodyEl) {
    bodyEl.innerHTML = unread.map(n => {
      const isImp = !!(n.important || n.type === "important");
      const icon = isImp ? "🚨" : n.type === "exam" ? "🛡️" : n.type === "practice" ? "📝" : n.type === "solution" ? "✅" : n.type === "class" ? "🏫" : "📢";
      return `
        <div class="auto-notif-item ${isImp ? "is-important" : ""}">
          <div class="auto-notif-item-top">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              ${isImp ? `<span class="notif-important-badge"><i class="fa-solid fa-star"></i> Quan trọng</span>` : ""}
              <strong style="font-size:14.5px;">${icon} ${escapeHtml(n.title)}</strong>
            </div>
            <button type="button" class="btn ${isImp ? "btn-danger" : "btn-primary"} btn-xs" onclick="acknowledgeSingleAutoNotif('${n.id}')">
              <i class="fa-solid fa-check"></i> Đã đọc
            </button>
          </div>
          <div class="auto-notif-msg">${escapeHtml(n.message)}</div>
          <div class="auto-notif-meta">
            <span><i class="fa-solid fa-user-tie"></i> ${escapeHtml(n.senderName || "Hệ thống")}</span>
            <span><i class="fa-regular fa-clock"></i> ${new Date(n.createdAt).toLocaleString("vi-VN")}</span>
          </div>
        </div>`;
    }).join("");
  }

  const readAllBtn = document.getElementById("auto-notif-read-all-btn");
  if (readAllBtn) {
    readAllBtn.innerHTML = unread.length === 1
      ? `<i class="fa-solid fa-check"></i> Đã đọc`
      : `<i class="fa-solid fa-check-double"></i> Đã đọc tất cả (${unread.length})`;
  }

  modal.style.display = "grid";
}

async function acknowledgeSingleAutoNotif(notifId) {
  await markNotificationRead(notifId);
  checkAndShowUnreadNotifPopup();
}

async function acknowledgeAllAutoNotifs() {
  await markAllNotificationsRead();
  const modal = document.getElementById("auto-notif-modal");
  if (modal) modal.style.display = "none";
}

function updateNotificationBadge() {
  const badgeEl = document.getElementById("notif-badge");
  const u = state.user;
  if (!u) {
    if (badgeEl) badgeEl.style.display = "none";
    document.title = "Origin Math";
    if (navigator.clearAppBadge) navigator.clearAppBadge().catch(() => {});
    const autoModal = document.getElementById("auto-notif-modal");
    if (autoModal) autoModal.style.display = "none";
    return;
  }
  const unreadNotifs = getUnreadNotificationsForUser(u);
  const pendingTasks = getPendingTasksForUser(u);
  const totalCount = unreadNotifs.length + pendingTasks.length;

  if (badgeEl) {
    if (totalCount > 0) {
      badgeEl.style.display = "inline-flex";
      badgeEl.textContent = totalCount > 99 ? "99+" : String(totalCount);
    } else {
      badgeEl.style.display = "none";
    }
  }
  document.title = totalCount > 0 ? `(${totalCount}) Origin Math` : "Origin Math";
  if (navigator.setAppBadge && navigator.clearAppBadge) {
    if (totalCount > 0) navigator.setAppBadge(totalCount).catch(() => {});
    else navigator.clearAppBadge().catch(() => {});
  }
  if (document.getElementById("notif-dropdown")?.classList.contains("open")) {
    renderNotifDropdown();
  }
  checkAndShowUnreadNotifPopup();
}

function toggleNotifDropdown(e) {
  if (e) e.stopPropagation();
  const dd = document.getElementById("notif-dropdown");
  if (!dd) return;
  if (!state.user) {
    showToast("Đăng nhập để xem thông báo!", "warn");
    document.getElementById("auth-modal").style.display = "grid";
    return;
  }
  document.getElementById("user-dropdown")?.classList.remove("open");
  const isOpen = dd.classList.toggle("open");
  if (isOpen) renderNotifDropdown();
}

function renderNotifDropdown() {
  const body = document.getElementById("notif-list-body");
  const pendBox = document.getElementById("notif-pending-box");
  if (!body || !state.user) return;

  const pending = getPendingTasksForUser(state.user);
  if (pendBox) {
    if (pending.length) {
      pendBox.innerHTML = `
        <div class="notif-pending-box">
          <strong><i class="fa-solid fa-clock"></i> Chưa hoàn thành (${pending.length})</strong>
          ${pending.map(s => `
            <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${s.mode === "exam" ? "🛡️" : "📝"} ${escapeHtml(s.title)}</span>
              <button type="button" class="btn btn-primary btn-xs" onclick="document.getElementById('notif-dropdown').classList.remove('open'); ${s.mode === "exam" ? `startExam('${s.id}')` : `startPractice('${s.id}')`}">Làm ngay</button>
            </div>`).join("")}
        </div>`;
    } else {
      pendBox.innerHTML = "";
    }
  }

  const myNotifs = state.notifications
    .filter(n => isNotificationForUser(n, state.user))
    .sort((a, b) => {
      const impA = (a.important || a.type === "important") ? 1 : 0;
      const impB = (b.important || b.type === "important") ? 1 : 0;
      const unA = !(a.readBy || []).includes(state.user.uid) ? 1 : 0;
      const unB = !(b.readBy || []).includes(state.user.uid) ? 1 : 0;
      if (unB !== unA) return unB - unA;
      if (impB !== impA) return impB - impA;
      return (b.createdAt || 0) - (a.createdAt || 0);
    });

  if (!myNotifs.length) {
    body.innerHTML = `<div class="muted" style="text-align:center;padding:18px 8px;">Chưa có thông báo nào.</div>`;
    return;
  }

  body.innerHTML = myNotifs.map(n => {
    const isUnread = !(n.readBy || []).includes(state.user.uid);
    const isImp = !!(n.important || n.type === "important");
    const icon = isImp ? "🚨" : n.type === "exam" ? "🛡️" : n.type === "practice" ? "📝" : n.type === "solution" ? "✅" : n.type === "class" ? "🏫" : "📢";
    return `
      <div class="notif-item ${isUnread ? "unread" : ""} ${isImp ? "is-important" : ""}" onclick="openNotificationDetail('${n.id}')">
        <div class="notif-item-head">
          <strong style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
            ${isImp ? `<span class="notif-important-badge">Quan trọng</span>` : ""}
            <span>${icon} ${escapeHtml(n.title)}</span>
          </strong>
          ${isUnread ? `<span class="notif-unread-dot" title="Chưa đọc"></span>` : ""}
        </div>
        <div class="notif-item-msg">${escapeHtml(n.message)}</div>
        <div class="notif-item-meta">
          <span>${escapeHtml(n.senderName || "Hệ thống")}</span>
          <span>${new Date(n.createdAt).toLocaleString("vi-VN")}</span>
        </div>
      </div>`;
  }).join("");
}

async function markNotificationRead(notifId) {
  if (!state.user) return;
  const n = state.notifications.find(x => x.id === notifId);
  if (!n) return;
  if (!Array.isArray(n.readBy)) n.readBy = [];
  if (n.readBy.includes(state.user.uid)) return;
  n.readBy.push(state.user.uid);
  saveAndBroadcast("notif_read");
  if (isFirebaseLive && fbDb && typeof firebase !== "undefined") {
    await fbDb.collection("notifications").doc(notifId).set({
      readBy: firebase.firestore.FieldValue.arrayUnion(state.user.uid)
    }, { merge: true }).catch(() => {});
  }
  updateNotificationBadge();
  renderNotifDropdown();
}

function openNotificationDetail(notifId) {
  const n = state.notifications.find(x => x.id === notifId);
  if (!n) return;
  markNotificationRead(notifId);
  document.getElementById("notif-dropdown")?.classList.remove("open");
  const isImp = !!(n.important || n.type === "important");
  document.getElementById("result-modal-title").innerHTML = `${isImp ? `<span class="notif-important-badge" style="margin-right:6px;">Quan trọng</span>` : `<i class="fa-solid fa-bell"></i> `}${escapeHtml(n.title)}`;
  document.getElementById("result-modal-body").innerHTML = `
    <div style="display:flex;flex-direction:column;gap:10px;line-height:1.65;">
      <div class="muted" style="font-size:12px;">
        Gửi bởi: <strong>${escapeHtml(n.senderName || "Hệ thống")}</strong> • ${new Date(n.createdAt).toLocaleString("vi-VN")}
      </div>
      <div style="padding:14px;border-radius:12px;background:var(--bg-base);border:1.5px solid ${isImp ? "var(--danger)" : "var(--border)"};white-space:pre-wrap;font-size:14px;">${escapeHtml(n.message)}</div>
    </div>`;
  document.getElementById("result-modal").style.display = "grid";
}

async function markAllNotificationsRead() {
  if (!state.user) return;
  const unread = getUnreadNotificationsForUser(state.user);
  if (!unread.length) return showToast("Tất cả thông báo đã được đọc!", "info");
  unread.forEach(n => {
    if (!Array.isArray(n.readBy)) n.readBy = [];
    n.readBy.push(state.user.uid);
  });
  saveAndBroadcast("notif_read_all");
  if (isFirebaseLive && fbDb && typeof firebase !== "undefined") {
    await Promise.all(unread.map(n =>
      fbDb.collection("notifications").doc(n.id).set({
        readBy: firebase.firestore.FieldValue.arrayUnion(state.user.uid)
      }, { merge: true }).catch(() => {})
    ));
  }
  updateNotificationBadge();
  renderNotifDropdown();
  showToast("Đã đánh dấu tất cả thông báo là đã đọc!", "success");
}

function onNotifTargetTypeChange() {
  const t = document.getElementById("notif-send-target")?.value || "all";
  const cWrap = document.getElementById("notif-send-class-wrap");
  const gWrap = document.getElementById("notif-send-grade-wrap");
  if (cWrap) cWrap.style.display = t === "class" ? "flex" : "none";
  if (gWrap) gWrap.style.display = t === "grade" ? "flex" : "none";
}

function renderStudioNotifyTab() {
  const clsSel = document.getElementById("notif-send-class");
  const targetSel = document.getElementById("notif-send-target");
  const listEl = document.getElementById("studio-notifs-list");
  if (!state.user) return;

  const isAdmin = state.user.role === "admin";
  const allClasses = Object.entries(state.classesMap || {}).flatMap(([tr, arr]) =>
    (arr || []).map(c => ({ track: tr, name: c.name }))
  );
  const allowedClasses = isAdmin
    ? allClasses
    : allClasses.filter(c => canManageTrackOrClass(c.track, c));

  if (clsSel) {
    clsSel.innerHTML = allowedClasses.length
      ? allowedClasses.map(c => `<option value="${escapeHtml(c.name)}">${escapeHtml(c.name)} (${gradeBadgeLabel(c.track)})</option>`).join("")
      : `<option value="">Chưa có lớp phụ trách</option>`;
  }
  if (targetSel && !isAdmin) {
    const allOpt = targetSel.querySelector('option[value="all"]');
    if (allOpt) allOpt.disabled = true;
    if (targetSel.value === "all") targetSel.value = "class";
    onNotifTargetTypeChange();
  }

  if (listEl) {
    const visible = isAdmin
      ? state.notifications.slice(0, 25)
      : state.notifications.filter(n => n.senderUid === state.user.uid).slice(0, 25);
    listEl.innerHTML = visible.length ? visible.map(n => {
      const isImp = !!(n.important || n.type === "important");
      const targetTxt = n.targetType === "all" ? "Toàn hệ thống" : n.targetType === "class" ? `Lớp ${n.targetValue}` : n.targetType === "grade" ? gradeBadgeLabel(n.targetValue) : n.targetValue;
      return `
        <div class="scoring-box" style="margin-bottom:0;background:var(--surface-solid);border:${isImp ? "1.5px solid var(--danger)" : "1px solid var(--border)"};display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
          <div style="min-width:0;flex:1;">
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
              ${isImp ? `<span class="notif-important-badge">Quan trọng</span>` : ""}
              <strong>${escapeHtml(n.title)}</strong>
              <span class="chip chip-primary">${escapeHtml(targetTxt)}</span>
              <span class="muted">${new Date(n.createdAt).toLocaleString("vi-VN")}</span>
            </div>
            <div style="font-size:12.5px;margin-top:4px;white-space:pre-wrap;">${escapeHtml(n.message)}</div>
          </div>
          <button type="button" class="btn btn-danger btn-xs" onclick="deleteNotificationRecord('${n.id}')" title="Xóa thông báo"><i class="fa-solid fa-trash"></i></button>
        </div>`;
    }).join("") : `<div class="muted">Chưa có thông báo nào được phát.</div>`;
  }
}

async function sendCustomNotification(e) {
  e.preventDefault();
  if (!state.user || (state.user.role !== "admin" && state.user.role !== "teacher")) return;
  const title = document.getElementById("notif-send-title").value.trim();
  const message = document.getElementById("notif-send-msg").value.trim();
  const priority = document.getElementById("notif-send-priority")?.value || "normal";
  const isImp = priority === "important";
  const targetType = document.getElementById("notif-send-target").value;
  let targetValue = "";
  if (targetType === "class") {
    targetValue = document.getElementById("notif-send-class").value;
    if (!targetValue) return showToast("Vui lòng chọn lớp nhận thông báo!", "warn");
  } else if (targetType === "grade") {
    targetValue = document.getElementById("notif-send-grade").value;
  }
  await createNotification({ title, message, type: isImp ? "important" : "announcement", important: isImp, targetType, targetValue });
  e.target.reset();
  onNotifTargetTypeChange();
  showToast(isImp ? "Đã phát THÔNG BÁO QUAN TRỌNG đồng bộ tức thì!" : "Đã phát thông báo đồng bộ đến người học!", "success");
}

async function deleteNotificationRecord(notifId) {
  if (!confirm("Xóa thông báo này?")) return;
  state.notifications = state.notifications.filter(n => n.id !== notifId);
  saveAndBroadcast("notif_delete");
  if (isFirebaseLive && fbDb) await fbDb.collection("notifications").doc(notifId).delete().catch(() => {});
  updateNotificationBadge();
  renderStudioNotifyTab();
  showToast("Đã xóa thông báo.", "info");
}

// ---------------- PWA TẢI APP VỀ MÁY (ANDROID, IPHONE, MÁY TÍNH) ----------------
let deferredInstallPrompt = null;

function isRunningAsInstalledApp() {
  try {
    if (window.matchMedia && (
      window.matchMedia("(display-mode: standalone)").matches ||
      window.matchMedia("(display-mode: window-controls-overlay)").matches
    )) return true;
    if (window.navigator.standalone === true) return true;
    if (document.referrer && document.referrer.startsWith("android-app://")) return true;
    if (localStorage.getItem("om_pwa_installed") === "1") return true;
  } catch (_) {}
  return false;
}

function updateInstallAppBtnVisibility() {
  const btn = document.getElementById("btn-install-app");
  if (!btn) return;
  btn.style.display = isRunningAsInstalledApp() ? "none" : "inline-flex";
}

window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  deferredInstallPrompt = e;
  try { localStorage.removeItem("om_pwa_installed"); } catch (_) {}
  updateInstallAppBtnVisibility();
});

window.addEventListener("appinstalled", () => {
  deferredInstallPrompt = null;
  try { localStorage.setItem("om_pwa_installed", "1"); } catch (_) {}
  updateInstallAppBtnVisibility();
  showToast("Đã cài đặt ứng dụng Origin Math thành công!", "success");
});

if (window.matchMedia) {
  try {
    window.matchMedia("(display-mode: standalone)").addEventListener("change", updateInstallAppBtnVisibility);
  } catch (_) {}
}

let _pendingSwReload = false;
function triggerSafeAppReloadForUpdate(verTag) {
  try {
    if (sessionStorage.getItem("om_reloaded_for") === verTag) return;
  } catch (_) {}
  if (state.examSession.active || state.pracSession.active) {
    _pendingSwReload = true;
    showToast("Đã có bản cập nhật mới — Hệ thống sẽ tự động cập nhật ngay sau khi bạn hoàn thành bài!", "info");
    return;
  }
  try { sessionStorage.setItem("om_reloaded_for", verTag || String(Date.now())); } catch (_) {}
  let b = document.getElementById("om-update-banner");
  if (!b) {
    b = document.createElement("div");
    b.id = "om-update-banner";
    b.className = "om-update-banner";
    b.innerHTML = `<i class="fa-solid fa-arrows-rotate fa-spin"></i> <span>Đang đồng bộ bản cập nhật mới nhất...</span>`;
    document.body.appendChild(b);
  }
  setTimeout(() => window.location.reload(), 900);
}

function registerPwaServiceWorker() {
  if (!("serviceWorker" in navigator)) return;

  navigator.serviceWorker.addEventListener("message", (event) => {
    if (event.data && event.data.type === "OM_SW_UPDATED") {
      triggerSafeAppReloadForUpdate(event.data.version);
    }
  });

  let refreshing = false;
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (refreshing) return;
    refreshing = true;
    triggerSafeAppReloadForUpdate("ctrl_" + APP_BUILD_VERSION);
  });

  navigator.serviceWorker.register("./sw.js", { updateViaCache: "none" })
    .then((reg) => {
      reg.update().catch(() => {});
      // Tự động kiểm tra bản cập nhật mới mỗi khi mở lại App hoặc định kỳ mỗi 3 phút
      document.addEventListener("visibilitychange", () => {
        if (!document.hidden) reg.update().catch(() => {});
      });
      window.addEventListener("focus", () => reg.update().catch(() => {}));
      setInterval(() => reg.update().catch(() => {}), 60 * 1000);
    })
    .catch(() => {});
}

async function handleInstallAppClick() {
  if (deferredInstallPrompt) {
    deferredInstallPrompt.prompt();
    const choice = await deferredInstallPrompt.userChoice.catch(() => null);
    if (choice && choice.outcome === "accepted") {
      try { localStorage.setItem("om_pwa_installed", "1"); } catch (_) {}
      updateInstallAppBtnVisibility();
      showToast("Đang cài đặt ứng dụng Origin Math...", "success");
    }
    deferredInstallPrompt = null;
    return;
  }
  openShortcutGuideModal();
}

window.addEventListener("DOMContentLoaded", () => {
  sanitizeAndMigrateLocalData();
  applyPreferences();
  renderUserUI();
  refreshAllViews();
  try {
    const savedView = localStorage.getItem("om_v8_active_view");
    if (savedView === "profile" && state.user) {
      openProfileView();
    } else if (savedView && document.getElementById("view-" + savedView)) {
      switchView(savedView);
      if (savedView === "studio") {
        const savedTab = localStorage.getItem("om_v8_studio_tab");
        if (savedTab && document.getElementById("studio-tab-" + savedTab)) {
          switchStudioTab(savedTab, null);
        }
      }
    }
  } catch (_) {}
  registerPwaServiceWorker();
  updateInstallAppBtnVisibility();
  initWordDropzone();
  initFirebase();
  updateNotificationBadge();
  setInterval(() => {
    updateHolidayClock();
    if (state.prefs.holidayAuto && state.prefs.holidayPreview === "auto") {
      const detected = detectRealtimeHoliday();
      if ((detected?.id || null) !== (state.activeHoliday?.id || null)) applyRealtimeHoliday();
    }
  }, 30000);
});
