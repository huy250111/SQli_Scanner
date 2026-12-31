export const MAX_HTTP_REQUEST_BYTES = 32768;
export const MAX_API_ENVELOPE_BYTES = 65536;

export function serializeInputPayload(payload) {
  const text = JSON.stringify(payload);
  if (new TextEncoder().encode(text).byteLength > MAX_API_ENVELOPE_BYTES) {
    throw new Error("Dữ liệu gửi API vượt 64 KiB. Hãy giảm kích thước request hoặc tùy chọn.");
  }
  return text;
}

export function bytesToBase64(bytes) {
  if (!bytes.byteLength || bytes.byteLength > MAX_HTTP_REQUEST_BYTES) {
    throw new Error("Tệp request phải có dữ liệu và không vượt 32 KiB.");
  }
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

// Retain only the documented structural preview, never arbitrary response fields.
export function safeRequestPreview(value) {
  if (!value || !["GET", "POST"].includes(value.method)
      || typeof value.url !== "string" || !Array.isArray(value.points)
      || value.points.length > 128 || value.points.some(point => typeof point !== "string")) {
    throw new Error("Bản xem trước không hợp lệ. Hãy thử xem trước lại request.");
  }
  let url;
  try {
    const parsed = new URL(value.url);
    if (!["http:", "https:"].includes(parsed.protocol)) throw new Error();
    url = `${parsed.origin}${parsed.pathname}`;
  } catch {
    throw new Error("URL trong bản xem trước không hợp lệ.");
  }
  const count = key => Number.isSafeInteger(value[key]) && value[key] >= 0 ? value[key] : 0;
  return {
    method: value.method,
    url,
    content_type: typeof value.content_type === "string" ? value.content_type : "",
    points: [...new Set(value.points)],
    parts_count: count("parts_count"),
    files_count: count("files_count"),
    files_bytes: count("files_bytes"),
    credentials_included: value.credentials_included === true,
  };
}

export class RequestInputState {
  constructor() {
    this.source = "manual";
    this.scheme = "";
    this.includeCredentials = false;
    this.requestBase64 = "";
    this.revision = 0;
    this.preview = null;
    this.reading = false;
    this.previewing = false;
  }

  invalidate({ clearFile = false } = {}) {
    this.revision += 1;
    this.preview = null;
    this.reading = false;
    this.previewing = false;
    if (clearFile) this.requestBase64 = "";
    return this.revision;
  }

  setSource(source) {
    this.source = source === "import" ? "import" : "manual";
    this.scheme = "";
    this.includeCredentials = false;
    this.invalidate({ clearFile: true });
  }

  setOptions(scheme, includeCredentials) {
    this.scheme = scheme;
    this.includeCredentials = includeCredentials === true;
    this.invalidate();
  }

  async loadFile(file) {
    const revision = this.invalidate({ clearFile: true });
    if (!file || !Number.isSafeInteger(file.size) || file.size <= 0 || file.size > MAX_HTTP_REQUEST_BYTES) {
      throw new Error("Tệp request phải có dữ liệu và không vượt 32 KiB.");
    }
    this.reading = true;
    try {
      const buffer = await file.arrayBuffer();
      if (revision !== this.revision || this.source !== "import") return false;
      this.requestBase64 = bytesToBase64(new Uint8Array(buffer));
      return true;
    } catch {
      if (revision !== this.revision) return false;
      throw new Error("Không đọc được request hợp lệ trong giới hạn 32 KiB. Hãy chọn lại tệp.");
    } finally {
      if (revision === this.revision) this.reading = false;
    }
  }

  sourcePayload() {
    if (this.source !== "import" || !this.requestBase64 || this.reading) {
      throw new Error("Hãy chọn tệp request trước khi xem trước.");
    }
    if (this.scheme && !["http", "https"].includes(this.scheme)) {
      throw new Error("Scheme phải là http hoặc https.");
    }
    const payload = {
      request_base64: this.requestBase64,
      include_request_credentials: this.includeCredentials,
    };
    if (this.scheme) payload.request_scheme = this.scheme;
    return payload;
  }

  async requestPreview(send) {
    const payload = this.sourcePayload();
    serializeInputPayload(payload);
    const revision = this.invalidate();
    this.previewing = true;
    try {
      const response = await send(payload);
      if (revision !== this.revision || this.source !== "import") return false;
      this.preview = safeRequestPreview(response.preview);
      return true;
    } catch (error) {
      if (revision !== this.revision) return false;
      throw error;
    } finally {
      if (revision === this.revision) this.previewing = false;
    }
  }

  canStart(params) {
    return this.source === "import" && Boolean(this.preview) && !this.reading && !this.previewing
      && Array.isArray(params) && params.length > 0
      && params.every(point => this.preview.points.includes(point));
  }

  scanPayload(options) {
    if (!this.canStart(options.params)) {
      throw new Error("Hãy xem trước request và chọn ít nhất một điểm chèn hợp lệ trong allowlist.");
    }
    // Explicit allowlist: imported requests must never acquire manual source fields.
    const payload = this.sourcePayload();
    for (const key of ["params", "location", "mode", "max_requests", "delay", "timeout", "dbms", "context", "csrf_field", "custom_payloads"]) {
      if (Object.hasOwn(options, key)) payload[key] = options[key];
    }
    serializeInputPayload(payload);
    return payload;
  }
}
