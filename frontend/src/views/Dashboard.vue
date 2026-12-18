<template>
  <div class="space-y-5">
    <!-- Stats Grid -->
    <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <StatCard title="Total scans" :value="stats.total_scans" icon="scans" color="blue" />
      <StatCard title="Critical findings" :value="stats.critical_findings" icon="critical" color="red" />
      <StatCard title="Unacknowledged alerts" :value="stats.unacknowledged_alerts" icon="alerts" color="orange" />
      <StatCard
        title="Average risk score"
        :value="stats.average_risk_score != null ? stats.average_risk_score.toFixed(1) + ' / 10' : null"
        icon="risk"
        :color="getRiskColor(stats.average_risk_score)"
      />
    </div>

    <!-- Charts Row -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
      <section class="glass-card p-5">
        <div class="card-header">
          <h3 class="card-title">Severity distribution</h3>
        </div>
        <div class="space-y-3.5">
          <SeverityBar label="Critical" :count="severity.critical" color="red" :max="maxSeverity" />
          <SeverityBar label="High" :count="severity.high" color="orange" :max="maxSeverity" />
          <SeverityBar label="Medium" :count="severity.medium" color="yellow" :max="maxSeverity" />
          <SeverityBar label="Low" :count="severity.low" color="green" :max="maxSeverity" />
          <SeverityBar label="Info" :count="severity.info" color="blue" :max="maxSeverity" />
        </div>
      </section>

      <section class="glass-card p-5">
        <div class="card-header">
          <h3 class="card-title">Scan activity</h3>
          <span class="card-subtitle !mt-0">Last 7 days</span>
        </div>
        <div class="flex items-end gap-2 h-40">
          <div
            v-for="trend in trends"
            :key="trend.date"
            class="flex-1 h-full flex flex-col items-center justify-end"
            :title="`${trend.count} scans`"
          >
            <span class="num text-xs text-slate-400 mb-1">{{ trend.count }}</span>
            <div
              class="w-full max-w-10 rounded-t bg-primary-600 trend-bar"
              :style="{ height: Math.max(getBarHeight(trend.count), 2) + 'px' }"
            ></div>
            <span class="text-xs text-slate-500 mt-2">{{ formatDate(trend.date) }}</span>
          </div>
        </div>
      </section>
    </div>

    <!-- Recent Scans -->
    <section class="glass-card p-5">
      <div class="card-header">
        <h3 class="card-title">Recent scans</h3>
        <router-link to="/scans" class="btn-text">
          View all
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>
        </router-link>
      </div>

      <div class="overflow-x-auto">
        <table class="data-table data-table-flush">
          <thead>
            <tr>
              <th>Name</th>
              <th>Type</th>
              <th>Target</th>
              <th>Status</th>
              <th>Findings</th>
              <th>Risk</th>
              <th>Date</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="scan in recentScans"
              :key="scan.id"
              class="row-link"
              @click="$router.push(`/scans/${scan.id}`)"
            >
              <td class="font-medium whitespace-nowrap">
                <router-link :to="`/scans/${scan.id}`" @click.stop>{{ scan.name }}</router-link>
              </td>
              <td><span class="badge badge-info">{{ scan.scan_type.replace(/_/g, ' ') }}</span></td>
              <td class="text-slate-400 max-w-[16rem] truncate" :title="scan.target">{{ scan.target }}</td>
              <td><span :class="['badge', `badge-${scan.status}`]">{{ scan.status }}</span></td>
              <td class="num">{{ scan.total_findings }}</td>
              <td>
                <span :class="['num font-semibold', getRiskTextColor(scan.risk_score)]">
                  {{ scan.risk_score?.toFixed(1) }}
                </span>
              </td>
              <td class="text-slate-400 whitespace-nowrap">{{ formatDateTime(scan.created_at) }}</td>
            </tr>
          </tbody>
        </table>

        <div v-if="loading && recentScans.length === 0" class="space-y-2 pt-3">
          <div v-for="i in 3" :key="i" class="skeleton h-9"></div>
        </div>
        <div v-else-if="recentScans.length === 0" class="empty-state">
          <div>
            <div class="empty-state-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/></svg>
            </div>
            <p class="empty-state-title">No scans yet</p>
            <p>Use <b class="text-slate-300">New scan</b> in the top bar to run your first one.</p>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { dashboardAPI } from '../api'
import { notifyError } from '../notify'
import StatCard from '../components/StatCard.vue'
import SeverityBar from '../components/SeverityBar.vue'

const stats = ref({})
const severity = ref({ critical: 0, high: 0, medium: 0, low: 0, info: 0 })
const trends = ref([])
const recentScans = ref([])
const loading = ref(true)

const maxSeverity = computed(() => {
  return Math.max(
    severity.value.critical,
    severity.value.high,
    severity.value.medium,
    severity.value.low,
    severity.value.info,
    1
  )
})

const fetchData = async () => {
  loading.value = true
  try {
    const [statsRes, severityRes, trendsRes, scansRes] = await Promise.all([
      dashboardAPI.getStats(),
      dashboardAPI.getSeverityDistribution(),
      dashboardAPI.getScanTrends(),
      dashboardAPI.getRecentScans(5)
    ])
    
    stats.value = statsRes.data
    severity.value = severityRes.data
    trends.value = trendsRes.data
    recentScans.value = scansRes.data
  } catch (error) {
    notifyError(error, 'Could not load the dashboard')
  } finally {
    loading.value = false
  }
}

const getRiskColor = (score) => {
  if (score >= 8) return 'red'
  if (score >= 6) return 'orange'
  if (score >= 4) return 'yellow'
  return 'green'
}

const getRiskTextColor = (score) => {
  if (score >= 8) return 'text-red-400'
  if (score >= 6) return 'text-orange-400'
  if (score >= 4) return 'text-yellow-400'
  return 'text-green-400'
}

const getBarHeight = (count) => {
  const maxCount = Math.max(...trends.value.map(t => t.count), 1)
  return (count / maxCount) * 120
}

const formatDate = (dateStr) => {
  return new Date(dateStr).toLocaleDateString('en-US', { weekday: 'short' })
}

const formatDateTime = (dateStr) => {
  return new Date(dateStr).toLocaleString()
}

onMounted(fetchData)
</script>
