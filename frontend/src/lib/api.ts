const TOKEN_KEY = 'cwm_access_token';
const IDLE_KEY = 'cwm_idle_minutes';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string, idleMinutes?: number): void {
  localStorage.setItem(TOKEN_KEY, token);
  if (idleMinutes) {
    localStorage.setItem(IDLE_KEY, String(idleMinutes));
  }
}

export function getIdleMinutes(): number {
  const val = Number(localStorage.getItem(IDLE_KEY));
  return Number.isFinite(val) && val > 0 ? val : 30;
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function statusMessage(status: number): string {
  if (status === 413) return 'İstek çok büyük.';
  if (status === 429) return 'Çok fazla istek; lütfen biraz bekleyin.';
  if (status === 502 || status === 503 || status === 504) return 'Sunucuya ulaşılamıyor.';
  return `HTTP ${status}`;
}

// FastAPI `detail` may be a string, a pydantic 422 array of {loc,msg,type}, or an object.
function formatDetail(detail: unknown): string {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    const msgs = detail.map((d) => {
      const raw =
        d && typeof d === 'object' && typeof (d as { msg?: unknown }).msg === 'string'
          ? (d as { msg: string }).msg
          : typeof d === 'string'
            ? d
            : JSON.stringify(d);
      return raw.replace(/^Value error,\s*/, '');
    });
    return Array.from(new Set(msgs)).join(' ');
  }
  if (detail && typeof detail === 'object') {
    const o = detail as { message?: unknown; msg?: unknown };
    if (typeof o.message === 'string') return o.message;
    if (typeof o.msg === 'string') return o.msg;
    return JSON.stringify(detail);
  }
  return '';
}

export async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(options.headers || {});
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(path, { ...options, headers });
  if (res.status === 401 && token && !path.startsWith('/api/auth/')) {
    clearToken();
    window.dispatchEvent(new Event('cwm:unauthorized'));
  }

  if (!res.ok) {
    let detail = statusMessage(res.status);
    try {
      const data = await res.json();
      detail = formatDetail(data?.detail) || (typeof data?.message === 'string' ? data.message : '') || detail;
    } catch {
      // non-JSON body (e.g. nginx HTML error page): keep the status-based message
    }
    throw new ApiError(res.status, detail);
  }

  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    return (await res.json()) as T;
  }
  return (await res.text()) as unknown as T;
}

export async function downloadFile(path: string, filename: string): Promise<void> {
  const token = getToken();
  const res = await fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) {
    throw new ApiError(res.status, 'Dosya indirilemedi.');
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
