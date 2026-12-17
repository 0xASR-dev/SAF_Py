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
        <h1>Security work,<br>in one view.</h1>
        <p>Run scans, track findings, and keep security activity visible across your workspace.</p>
      </div>
      <div class="auth-story-foot">Security Automation Framework</div>
    </section>

    <section class="auth-panel">
      <div class="auth-card">
        <h2>Create account</h2>
        <p>Set up your SAF-Py workspace.</p>
        <form @submit.prevent="handleRegister" class="space-y-4">
        <div>
          <label for="register-email" class="block text-sm text-slate-300 mb-1">Email</label>
          <input id="register-email" v-model="form.email" type="email" class="input-field w-full h-11" autocomplete="email" required>
        </div>
        
        <div>
          <label for="register-username" class="block text-sm text-slate-300 mb-1">Username</label>
          <input id="register-username" v-model="form.username" type="text" class="input-field w-full h-11" autocomplete="username" required>
        </div>
        
        <div>
          <label for="register-full-name" class="block text-sm text-slate-300 mb-1">Full name</label>
          <input id="register-full-name" v-model="form.full_name" type="text" class="input-field w-full h-11" autocomplete="name">
        </div>
        
        <div>
          <label for="register-password" class="block text-sm text-slate-300 mb-1">Password</label>
          <input id="register-password" v-model="form.password" type="password" class="input-field w-full h-11" autocomplete="new-password" required>
        </div>
        
        <div v-if="error" class="rounded-lg border border-red-400/20 bg-red-400/10 px-3 py-2 text-red-300 text-sm" role="alert">
          {{ error }}
        </div>
        
        <div v-if="success" class="rounded-lg border border-green-400/20 bg-green-400/10 px-3 py-2 text-green-300 text-sm" role="status">
          Account created! You can now login.
        </div>
        
        <button type="submit" class="btn-primary w-full h-11" :disabled="loading">
          {{ loading ? 'Creating...' : 'Register' }}
        </button>
        </form>
        <p class="text-center text-slate-400 text-sm mt-6">
          Already have an account?
          <router-link to="/login" class="text-primary-400 hover:text-primary-300">Sign in</router-link>
        </p>
      </div>
    </section>
  </div>
</template>

<script setup>
import { ref } from 'vue'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()

const form = ref({
  email: '',
  username: '',
  full_name: '',
  password: ''
})
const error = ref('')
const success = ref(false)
const loading = ref(false)

const handleRegister = async () => {
  loading.value = true
  error.value = ''
  
  const result = await authStore.register(form.value)
  
  loading.value = false
  
  if (result.success) {
    success.value = true
  } else {
    error.value = result.error
  }
}
</script>
