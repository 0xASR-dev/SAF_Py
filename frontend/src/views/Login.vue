<template>
  <div class="min-h-screen flex items-center justify-center p-4">
    <div class="glass-card p-8 w-full max-w-md">
      <div class="text-center mb-8">
        <div class="text-5xl mb-4">🛡️</div>
        <h1 class="text-2xl font-bold">SAF-Py Login</h1>
        <p class="text-slate-400">Security Automation Framework</p>
      </div>
      
      <form @submit.prevent="handleLogin" class="space-y-4">
        <div>
          <label for="login-username" class="block text-sm text-slate-400 mb-1">Username or Email</label>
          <input 
            id="login-username" v-model="username" 
            type="text" 
            class="input-field w-full" 
            placeholder="admin"
            required
          >
        </div>
        
        <div>
          <label for="login-password" class="block text-sm text-slate-400 mb-1">Password</label>
          <input 
            id="login-password" v-model="password" 
            type="password" 
            class="input-field w-full"
            placeholder="••••••••"
            required
          >
        </div>
        
        <div v-if="error" class="text-red-400 text-sm text-center">
          {{ error }}
        </div>
        
        <button type="submit" class="btn-primary w-full" :disabled="loading">
          {{ loading ? 'Logging in...' : 'Login' }}
        </button>
      </form>
      
      <p class="text-center text-slate-400 text-sm mt-6">
        Don't have an account? 
        <router-link to="/register" class="text-primary-400 hover:text-primary-300">
          Register
        </router-link>
      </p>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const router = useRouter()
const authStore = useAuthStore()

const username = ref('')
const password = ref('')
const error = ref('')
const loading = ref(false)

const handleLogin = async () => {
  loading.value = true
  error.value = ''
  
  const result = await authStore.login(username.value, password.value)
  
  loading.value = false
  
  if (result.success) {
    router.push('/')
  } else {
    error.value = result.error
  }
}
</script>
