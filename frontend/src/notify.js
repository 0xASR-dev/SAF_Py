import { reactive } from 'vue'

// Messages shown by <Toasts /> in App.vue
export const toasts = reactive([])
let nextId = 1

// Turn an axios error into one readable sentence (FastAPI sends a string, or a list for 422)
export function errorMessage(error, fallback = 'Something went wrong') {
  const detail = error?.response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map(d => `${(d.loc || []).filter(p => p !== 'body').join('.')}: ${d.msg}`.replace(/^: /, ''))
      .join('; ')
  }
  if (error?.response) return `${fallback} (HTTP ${error.response.status})`
  if (error?.request) return `${fallback}: the server is not responding`
  return fallback
}

export function notify(message, type = 'error') {
  const id = nextId++
  toasts.push({ id, message, type })
  setTimeout(() => dismiss(id), 6000)
}

export function notifyError(error, fallback) {
  notify(errorMessage(error, fallback), 'error')
}

export function dismiss(id) {
  const i = toasts.findIndex(t => t.id === id)
  if (i !== -1) toasts.splice(i, 1)
}
