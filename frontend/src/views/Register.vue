<template>
  <div class="min-h-screen flex items-center justify-center p-4">
    <div class="glass-card p-8 w-full max-w-md">
      <div class="text-center mb-8">
        <div class="text-5xl mb-4">🛡️</div>
        <h1 class="text-2xl font-bold">Create Account</h1>
        <p class="text-slate-400">Join SAF-Py Security Framework</p>
      </div>
      
      <form @submit.prevent="handleRegister" class="space-y-4">
        <div>
          <label for="register-email" class="block text-sm text-slate-400 mb-1">Email</label>
          <input id="register-email" v-model="form.email" type="email" class="input-field w-full" required>
        </div>
        
        <div>
          <label for="register-username" class="block text-sm text-slate-400 mb-1">Username</label>
          <input id="register-username" v-model="form.username" type="text" class="input-field w-full" required>
        </div>
        
        <div>
          <label for="register-full-name" class="block text-sm text-slate-400 mb-1">Full Name</label>
          <input id="register-full-name" v-model="form.full_name" type="text" class="input-field w-full">
        </div>
        
        <div>
          <label for="register-password" class="block text-sm text-slate-400 mb-1">Password</label>
          <input id="register-password" v-model="form.password" type="password" class="input-field w-full" required>
        </div>
        
        <div v-if="error" class="text-red-400 text-sm text-center">
          {{ error }}
        </div>
        
        <div v-if="success" class="text-green-400 text-sm text-center">
          Account created! You can now login.
        </div>
        
        <button type="submit" class="btn-primary w-full" :disabled="loading">
          {{ loading ? 'Creating...' : 'Register' }}
        </button>
      </form>
      
      <p class="text-center text-slate-400 text-sm mt-6">
        Already have an account? 
        <router-link to="/login" class="text-primary-400 hover:text-primary-300">
          Login
        </router-link>
      </p>
    </div>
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
