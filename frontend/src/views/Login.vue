<template>
  <div class="auth-page">
    <section class="auth-story" aria-label="SAF-Py">
      <div class="auth-story-brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none"><path d="M12 3l7 3v5c0 4.6-2.8 8.2-7 9.8C7.8 19.2 5 15.6 5 11V6l7-3z" stroke="currentColor" stroke-width="1.6"/></svg>
        </div>
        <div><strong>SAF-Py</strong><span>Security operations</span></div>
      </div>
      <div class="auth-story-copy">
        <h1>See risk.<br>Take action.</h1>
        <p>Scans, findings, alerts, and scheduled checks in one focused workspace.</p>
      </div>
      <div class="auth-story-foot">Security Automation Framework</div>
    </section>

    <section class="auth-panel">
      <div class="auth-card">
        <h2>Welcome back</h2>
        <p>Sign in to continue.</p>
        <form @submit.prevent="handleLogin" class="space-y-5">
        <div>
          <label for="login-username" class="field-label">Username or email</label>
          <input 
            id="login-username" v-model="username" 
            type="text" 
            class="input-field w-full h-11"
            placeholder="you@example.com"
            autocomplete="username"
            required
          >
        </div>
        
        <div>
          <label for="login-password" class="field-label">Password</label>
          <input 
            id="login-password" v-model="password" 
            type="password" 
            class="input-field w-full h-11"
            placeholder="Enter your password"
            autocomplete="current-password"
            required
          >
        </div>
        
        <div v-if="error" class="form-error" role="alert">
          {{ error }}
        </div>
        
        <button type="submit" class="btn-primary w-full h-11" :disabled="loading">
          {{ loading ? 'Signing in…' : 'Sign in' }}
        </button>
        </form>
        <p class="text-center text-slate-400 text-sm mt-6">
          No account yet?
          <router-link to="/register" class="text-primary-400 hover:text-primary-300">Create one</router-link>
        </p>
      </div>
    </section>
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
