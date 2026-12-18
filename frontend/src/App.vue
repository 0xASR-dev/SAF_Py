<template>
  <div class="min-h-screen app-shell" :class="{ 'auth-shell': isAuthRoute }">
    <!-- Sidebar -->
    <aside class="app-sidebar" :class="{ 'sidebar-open': sidebarOpen }">
      <!-- Logo -->
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none">
            <path d="M12 3l7 3v5c0 4.6-2.8 8.2-7 9.8C7.8 19.2 5 15.6 5 11V6l7-3z" stroke="currentColor" stroke-width="1.6"/>
            <path d="M12 7v9M8.5 10.5l3.5 2 3.5-2" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
          </svg>
        </div>
        <div>
          <h1>SAF-Py</h1>
          <p>Security operations</p>
        </div>
        <button class="sidebar-close" type="button" aria-label="Close navigation" @click="sidebarOpen = false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button>
      </div>

      <!-- Navigation (signed-in users only) -->
      <nav v-if="authStore.isAuthenticated" class="main-nav" aria-label="Main">
        <p class="nav-label">Workspace</p>
        <router-link to="/" class="nav-link" active-class="nav-active">
          <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="6" height="6" rx="1"/><rect x="14" y="4" width="6" height="6" rx="1"/><rect x="4" y="14" width="6" height="6" rx="1"/><rect x="14" y="14" width="6" height="6" rx="1"/></svg>
          <span>Dashboard</span>
        </router-link>
        <router-link to="/scans" class="nav-link" active-class="nav-active" :class="{ 'nav-active': route.path.startsWith('/scans/') }">
          <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/></svg>
          <span>Scans</span>
        </router-link>
        <router-link to="/alerts" class="nav-link" active-class="nav-active">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 16H6l1.5-2V9a4.5 4.5 0 019 0v5l1.5 2zM10 19h4"/></svg>
          <span>Alerts</span>
          <span v-if="unacknowledgedAlerts > 0" class="nav-count">{{ unacknowledgedAlerts }}</span>
        </router-link>
        <router-link to="/reports" class="nav-link" active-class="nav-active">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3h9l3 3v15H6z"/><path d="M15 3v4h4M9 12h6M9 16h6"/></svg>
          <span>Reports</span>
        </router-link>
        <router-link to="/scheduled" class="nav-link" active-class="nav-active">
          <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8"/><path d="M12 8v5l3 2"/></svg>
          <span>Scheduled</span>
        </router-link>
        <router-link to="/settings" class="nav-link" active-class="nav-active">
          <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19 12l2-1-2-4-2 1-2-1V5h-4v2L9 8 7 7l-2 4 2 1v2l-2 1 2 4 2-1 2 1v2h4v-2l2-1 2 1 2-4-2-1z"/></svg>
          <span>Settings</span>
        </router-link>
      </nav>

      <!-- User section -->
      <div class="sidebar-user">
        <div v-if="user" class="user-row">
          <div class="user-avatar">{{ user.username?.charAt(0).toUpperCase() }}</div>
          <div class="user-meta">
            <p>{{ user.username }}</p>
            <span>{{ user.email }}</span>
          </div>
          <button @click="logout" class="logout-button" aria-label="Log out" title="Log out">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 5H5v14h5M14 8l4 4-4 4M8 12h10"/></svg>
          </button>
        </div>
      </div>
    </aside>

    <button v-if="sidebarOpen && authStore.isAuthenticated" class="sidebar-backdrop" type="button" aria-label="Close navigation" @click="sidebarOpen = false"></button>

    <!-- Main content -->
    <main class="app-main">
      <!-- Top bar -->
      <header class="topbar">
        <div class="topbar-left">
          <button class="menu-button" type="button" aria-label="Open navigation" @click="sidebarOpen = true">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg>
          </button>
          <h2>{{ currentPageTitle }}</h2>
        </div>
        <button v-if="authStore.isAuthenticated" class="btn-primary new-scan-button" type="button" @click="showNewScanModal = true">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>
          New scan
        </button>
      </header>

      <!-- Page content -->
      <div class="page-content">
        <router-view />
      </div>
    </main>

    <!-- New Scan Modal -->
    <NewScanModal v-if="showNewScanModal" @close="showNewScanModal = false" />
    <Toasts />
  </div>
</template>

<script setup>
import { ref, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from './stores/auth'
import { useAlertStore } from './stores/alerts'
import NewScanModal from './components/NewScanModal.vue'
import Toasts from './components/Toasts.vue'

const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const alertStore = useAlertStore()

const sidebarOpen = ref(false)
const showNewScanModal = ref(false)

const user = computed(() => authStore.user)
const unacknowledgedAlerts = computed(() => alertStore.unacknowledgedCount)
const isAuthRoute = computed(() => ['/login', '/register'].includes(route.path))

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
  if (route.path.startsWith('/scans/')) return 'Scan details'
  return titles[route.path] || 'SAF-Py'
})

// Close the mobile drawer after navigating
watch(() => route.fullPath, () => { sidebarOpen.value = false })

const logout = () => {
  authStore.logout()
  router.push('/login')
}
</script>
