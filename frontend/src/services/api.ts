import axios from 'axios'

const TOKEN_STORAGE_KEY = 'apisentinel_access_token'

export const apiClient = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
})

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY)
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token)
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY)
  }
}

apiClient.interceptors.request.use((config) => {
  const token = getStoredToken()
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error?.response?.status === 401 && !String(error?.config?.url || '').includes('/auth/login')) {
      setStoredToken(null)
      window.dispatchEvent(new CustomEvent('apisentinel:unauthorized'))
    }
    return Promise.reject(error)
  }
)

export function extractErrorMessage(err: unknown, fallback = 'An unexpected error occurred.'): string {
  if (axios.isAxiosError(err)) {
    const detail = err.response?.data?.detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail) && detail.length > 0) {
      return detail.map((item) => item?.msg || JSON.stringify(item)).join('; ')
    }
    return err.message || fallback
  }
  if (err instanceof Error) return err.message
  return fallback
}
