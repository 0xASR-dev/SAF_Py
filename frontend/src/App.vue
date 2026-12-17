<template>
  <div class="min-h-screen">
    <!-- Sidebar -->
    <aside 
      class="fixed left-0 top-0 h-full w-64 bg-dark-100 border-r border-slate-800 z-40"
      :class="{ '-translate-x-full': !sidebarOpen, 'translate-x-0': sidebarOpen }"
    >
      <!-- Logo -->
      <div class="p-6 border-b border-slate-800">
        <div class="flex items-center gap-3">
          <div class="w-10 h-10 bg-primary-600 rounded-lg flex items-center justify-center">
            <span class="text-2xl">🛡️</span>
          </div>
          <div>
            <h1 class="text-xl font-bold text-white">SAF-Py</h1>
            <p class="text-xs text-slate-400">Security Dashboard</p>
          </div>
        </div>
      </div>

      <!-- Navigation (signed-in users only) -->
      <nav v-if="authStore.isAuthenticated" class="p-4" aria-label="Main">
        <ul class="space-y-2">
          <li>
            <router-link 
              to="/" 
              class="flex items-center gap-3 px-4 py-3 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white transition-all"
              active-class="bg-primary-600/20 text-primary-400 border-l-2 border-primary-500"
            >
              <span>📊</span>
              <span>Dashboard</span>
            </router-link>
          </li>
          <li>
            <router-link 
              to="/scans" 
              class="flex items-center gap-3 px-4 py-3 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white transition-all"
              active-class="bg-primary-600/20 text-primary-400 border-l-2 border-primary-500"
            >
              <span>🔍</span>
              <span>Scans</span>
            </router-link>
          </li>
          <li>
            <router-link 
              to="/alerts" 
              class="flex items-center gap-3 px-4 py-3 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white transition-all"
              active-class="bg-primary-600/20 text-primary-400 border-l-2 border-primary-500"
            >
              <span>🚨</span>
              <span>Alerts</span>
              <span v-if="unacknowledgedAlerts > 0" class="ml-auto bg-red-500 text-white text-xs px-2 py-0.5 rounded-full">
                {{ unacknowledgedAlerts }}
              </span>
            </router-link>
          </li>
          <li>
            <router-link 
              to="/reports" 
              class="flex items-center gap-3 px-4 py-3 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white transition-all"
              active-class="bg-primary-600/20 text-primary-400 border-l-2 border-primary-500"
            >
              <span>📋</span>
              <span>Reports</span>
            </router-link>
          </li>
          <li>
            <router-link 
              to="/scheduled" 
              class="flex items-center gap-3 px-4 py-3 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white transition-all"
              active-class="bg-primary-600/20 text-primary-400 border-l-2 border-primary-500"
            >
              <span>⏰</span>
              <span>Scheduled Scans</span>
            </router-link>
          </li>
          <li>
            <router-link 
              to="/settings" 
              class="flex items-center gap-3 px-4 py-3 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white transition-all"
              active-class="bg-primary-600/20 text-primary-400 border-l-2 border-primary-500"
            >
              <span>⚙️</span>
              <span>Settings</span>
            </router-link>
          </li>
        </ul>
      </nav>

      <!-- User section -->
      <div class="absolute bottom-0 left-0 right-0 p-4 border-t border-slate-800">
        <div v-if="user" class="flex items-center gap-3">
          <div class="w-10 h-10 bg-primary-600 rounded-full flex items-center justify-center">
            <span class="text-sm font-bold">{{ user.username?.charAt(0).toUpperCase() }}</span>
          </div>
          <div class="flex-1">
            <p class="text-sm font-medium text-white">{{ user.username }}</p>
            <p class="text-xs text-slate-400">{{ user.email }}</p>
          </div>
          <button @click="logout" class="text-slate-400 hover:text-white" aria-label="Log out" title="Log out">
            🚪
          </button>
        </div>
        <router-link v-else to="/login" class="btn-primary w-full text-center block">
          Login
        </router-link>
      </div>
    </aside>

    <!-- Main content -->
    <main class="ml-64 min-h-screen">
      <!-- Top bar -->
      <header class="sticky top-0 z-30 bg-dark-200/80 backdrop-blur-lg border-b border-slate-800">
        <div class="flex items-center justify-between px-6 py-4">
          <h2 class="text-xl font-semibold text-white">{{ currentPageTitle }}</h2>
          <div class="flex items-center gap-4">
            <button v-if="authStore.isAuthenticated" class="btn-primary flex items-center gap-2" @click="showNewScanModal = true">
              <span>+</span>
              <span>New Scan</span>
            </button>
          </div>
        </div>
      </header>

      <!-- Page content -->
      <div class="p-6">
        <router-view />
      </div>
    </main>

    <!-- New Scan Modal -->
    <NewScanModal v-if="showNewScanModal" @close="showNewScanModal = false" />
    <Toasts />
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from './stores/auth'
import { useAlertStore } from './stores/alerts'
import NewScanModal from './components/NewScanModal.vue'
import Toasts from './components/Toasts.vue'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const alertStore = useAlertStore()

const sidebarOpen = ref(true)
const showNewScanModal = ref(false)

const user = computed(() => authStore.user)
const unacknowledgedAlerts = computed(() => alertStore.unacknowledgedCount)

const currentPageTitle = computed(() => {
  const titles = {
    '/': 'Dashboard',
    '/scans': 'Security Scans',
    '/alerts': 'Alerts',
    '/reports': 'Reports',
    '/scheduled': 'Scheduled Scans',
    '/settings': 'Settings',
    '/login': 'Login'
  }
  return titles[route.path] || 'SAF-Py'
})

const logout = () => {
  authStore.logout()
  router.push('/login')
}
</script>
