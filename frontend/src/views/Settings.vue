<template>
  <div class="space-y-6">
    <div class="glass-card p-6">
      <h3 class="text-lg font-semibold mb-4">User Settings</h3>
      
      <div v-if="user" class="space-y-4">
        <div>
          <label class="block text-sm text-slate-400 mb-1">Username</label>
          <p class="text-white">{{ user.username }}</p>
        </div>
        
        <div>
          <label class="block text-sm text-slate-400 mb-1">Email</label>
          <p class="text-white">{{ user.email }}</p>
        </div>
        
        <div>
          <label class="block text-sm text-slate-400 mb-1">Full Name</label>
          <p class="text-white">{{ user.full_name || 'Not set' }}</p>
        </div>
        
        <div>
          <label class="block text-sm text-slate-400 mb-1">Role</label>
          <span :class="user.is_admin ? 'badge badge-critical' : 'badge badge-info'">
            {{ user.is_admin ? 'Admin' : 'User' }}
          </span>
        </div>
      </div>
    </div>
    
    <div class="glass-card p-6">
      <h3 class="text-lg font-semibold mb-4">API Configuration</h3>
      <p class="text-slate-400 text-sm mb-4">
        Configure email alerts and other settings in the <code class="bg-slate-800 px-2 py-1 rounded">.env</code> file.
      </p>
      
      <div class="bg-slate-800 p-4 rounded-lg text-sm font-mono">
        <p># Email Settings</p>
        <p class="text-green-400">SMTP_HOST=smtp.gmail.com</p>
        <p class="text-green-400">SMTP_PORT=587</p>
        <p class="text-green-400">SMTP_USER=your-email@gmail.com</p>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()
const user = computed(() => authStore.user)
</script>
