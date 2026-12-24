const API_BASE = "/api/v1";

export function getToken(): string | null {
  return localStorage.getItem("gw_jwt_token");
}

export function setToken(token: string | null) {
  if (token) localStorage.setItem("gw_jwt_token", token);
  else localStorage.removeItem("gw_jwt_token");
}

export async function apiRequest<T = any>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    ...(options.headers as Record<string, string>),
  };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (!(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let errMsg = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      errMsg = body.detail || errMsg;
    } catch {
      /* ignore */
    }
    throw new Error(errMsg);
  }
  const ctype = res.headers.get("content-type") || "";
  if (ctype.includes("application/json")) return res.json();
  return (await res.text()) as unknown as T;
}
