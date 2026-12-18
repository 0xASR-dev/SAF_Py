import { createRouter, createWebHistory } from 'vue-router'
import { useAuthStore } from '../stores/auth'

const routes = [
    {
        path: '/',
        name: 'Dashboard',
        component: () => import('../views/Dashboard.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/scans',
        name: 'Scans',
        component: () => import('../views/Scans.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/scans/:id',
        name: 'ScanDetails',
        component: () => import('../views/ScanDetails.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/alerts',
        name: 'Alerts',
        component: () => import('../views/Alerts.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/reports',
        name: 'Reports',
        component: () => import('../views/Reports.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/scheduled',
        name: 'ScheduledScans',
        component: () => import('../views/ScheduledScans.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/settings',
        name: 'Settings',
        component: () => import('../views/Settings.vue'),
        meta: { requiresAuth: true }
    },
    {
        path: '/login',
        name: 'Login',
        component: () => import('../views/Login.vue')
    },
    {
        path: '/register',
        name: 'Register',
        component: () => import('../views/Register.vue')
    }
]

const router = createRouter({
    history: createWebHistory(),
    routes
})

// Navigation guard
router.beforeEach((to, from, next) => {
    const authStore = useAuthStore()

    if (to.meta.requiresAuth && !authStore.isAuthenticated) {
        // Signed-out visitors to the root see the landing page (a separate Vite page)
        if (to.path === '/') {
            window.location.replace('/welcome/')
            return next(false)
        }
        next('/login')
    } else if (authStore.isAuthenticated && ['/login', '/register'].includes(to.path)) {
        next('/')
    } else {
        next()
    }
})

export default router
