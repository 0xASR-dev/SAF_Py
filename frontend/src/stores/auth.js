import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { authAPI } from '../api'
import { errorMessage } from '../notify'

export const useAuthStore = defineStore('auth', () => {
    const token = ref(localStorage.getItem('token'))
    const user = ref(null)

    const isAuthenticated = computed(() => !!token.value)

    async function login(username, password) {
        try {
            const response = await authAPI.login(username, password)
            token.value = response.data.access_token
            localStorage.setItem('token', token.value)
            await fetchUser()
            return { success: true }
        } catch (error) {
            return { success: false, error: errorMessage(error, 'Login failed') }
        }
    }

    async function register(data) {
        try {
            await authAPI.register(data)
            return { success: true }
        } catch (error) {
            return { success: false, error: errorMessage(error, 'Registration failed') }
        }
    }

    async function fetchUser() {
        if (!token.value) return
        try {
            const response = await authAPI.getMe()
            user.value = response.data
        } catch (error) {
            logout()
        }
    }

    function logout() {
        token.value = null
        user.value = null
        localStorage.removeItem('token')
    }

    // Fetch user on init if token exists
    if (token.value) {
        fetchUser()
    }

    return { token, user, isAuthenticated, login, register, fetchUser, logout }
})
