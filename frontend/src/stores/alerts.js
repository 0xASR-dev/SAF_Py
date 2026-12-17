import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { alertsAPI } from '../api'
import { notifyError, errorMessage } from '../notify'

export const useAlertStore = defineStore('alerts', () => {
    const alerts = ref([])
    const stats = ref({
        total: 0,
        unacknowledged: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0
    })
    const loading = ref(false)

    const unacknowledgedCount = computed(() => stats.value.unacknowledged)
    const criticalCount = computed(() => stats.value.critical)

    async function fetchAlerts(params = {}) {
        loading.value = true
        try {
            const response = await alertsAPI.list(params)
            alerts.value = response.data
        } catch (error) {
            notifyError(error, 'Could not load alerts')
        } finally {
            loading.value = false
        }
    }

    async function fetchStats() {
        try {
            const response = await alertsAPI.getStats()
            stats.value = response.data
        } catch (error) {
            notifyError(error, 'Could not load alert statistics')
        }
    }

    async function acknowledgeAlert(id) {
        try {
            await alertsAPI.acknowledge(id)
            const alert = alerts.value.find(a => a.id === id)
            if (alert) {
                alert.acknowledged = true
            }
            await fetchStats()
            return { success: true }
        } catch (error) {
            return { success: false, error: errorMessage(error, 'Failed to acknowledge') }
        }
    }

    async function deleteAlert(id) {
        try {
            await alertsAPI.delete(id)
            alerts.value = alerts.value.filter(a => a.id !== id)
            await fetchStats()
            return { success: true }
        } catch (error) {
            return { success: false, error: errorMessage(error, 'Failed to delete') }
        }
    }

    return {
        alerts, stats, loading,
        unacknowledgedCount, criticalCount,
        fetchAlerts, fetchStats, acknowledgeAlert, deleteAlert
    }
})
