import axios from 'axios'

const API_BASE = '/api'

// Create axios instance
const api = axios.create({
    baseURL: API_BASE,
    headers: {
        'Content-Type': 'application/json'
    }
})

// Request interceptor to add auth token
api.interceptors.request.use(config => {
    const token = localStorage.getItem('token')
    if (token) {
        config.headers.Authorization = `Bearer ${token}`
    }
    return config
})

// Response interceptor to handle auth errors
api.interceptors.response.use(
    response => response,
    error => {
        // Only redirect to login on 401 if not already on login/register page
        if (error.response?.status === 401) {
            const currentPath = window.location.pathname
            if (!currentPath.includes('/login') && !currentPath.includes('/register')) {
                console.error('Auth error, redirecting to login:', error.response?.data)
                localStorage.removeItem('token')
                window.location.href = '/login'
            }
        }
        return Promise.reject(error)
    }
)

// Auth API
export const authAPI = {
    login: (username, password) => {
        const formData = new FormData()
        formData.append('username', username)
        formData.append('password', password)
        return api.post('/auth/login', formData, {
            headers: { 'Content-Type': 'multipart/form-data' }
        })
    },
    register: (data) => api.post('/auth/register', data),
    getMe: () => api.get('/auth/me')
}

// Scans API
export const scansAPI = {
    list: (params = {}) => api.get('/scans/', { params }),
    get: (id) => api.get(`/scans/${id}`),
    create: (data) => api.post('/scans/', data),
    delete: (id) => api.delete(`/scans/${id}`),
    cancel: (id) => api.post(`/scans/${id}/cancel`),
    getFindings: (id, params = {}) => api.get(`/scans/${id}/findings`, { params })
}

// Alerts API
export const alertsAPI = {
    list: (params = {}) => api.get('/alerts/', { params }),
    get: (id) => api.get(`/alerts/${id}`),
    create: (data) => api.post('/alerts/', data),
    acknowledge: (id) => api.post(`/alerts/${id}/acknowledge`),
    delete: (id) => api.delete(`/alerts/${id}`),
    getStats: () => api.get('/alerts/stats'),
    getUnacknowledged: () => api.get('/alerts/unacknowledged')
}

// Reports API
export const reportsAPI = {
    generate: (data) => api.post('/reports/generate', data),
    list: (scanId) => api.get(`/reports/list/${scanId}`),
    download: (scanId, format) => api.get(`/reports/download/${scanId}/${format}`, { responseType: 'blob' })
}

// Scheduled Scans API
export const scheduledAPI = {
    list: (params = {}) => api.get('/scheduled/', { params }),
    get: (id) => api.get(`/scheduled/${id}`),
    create: (data) => api.post('/scheduled/', data),
    update: (id, data) => api.put(`/scheduled/${id}`, data),
    toggle: (id) => api.post(`/scheduled/${id}/toggle`),
    delete: (id) => api.delete(`/scheduled/${id}`)
}

// Dashboard API
export const dashboardAPI = {
    getStats: () => api.get('/dashboard/stats'),
    getRecentScans: (limit = 10) => api.get('/dashboard/recent-scans', { params: { limit } }),
    getSeverityDistribution: () => api.get('/dashboard/severity-distribution'),
    getScanTrends: (days = 7) => api.get('/dashboard/scan-trends', { params: { days } })
}

// Generate a report on the server, then save it in the browser
export async function generateAndDownloadReport(scanId, format) {
    await reportsAPI.generate({ scan_id: scanId, format })
    await downloadReport(scanId, format)
}

export async function downloadReport(scanId, format) {
    const response = await reportsAPI.download(scanId, format)
    const url = window.URL.createObjectURL(new Blob([response.data]))
    const a = document.createElement('a')
    a.href = url
    a.download = `scan_${scanId}.${format}`
    a.click()
    window.URL.revokeObjectURL(url)
}

export default api
