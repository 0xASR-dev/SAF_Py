<template>
  <div class="space-y-6">
    <!-- Stats Grid -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
      <StatCard 
        title="Total Scans" 
        :value="stats.total_scans" 
        icon="scans"
        color="blue"
      />
      <StatCard 
        title="Critical Findings" 
        :value="stats.critical_findings" 
        icon="critical"
        color="red"
      />
      <StatCard 
        title="Unacknowledged Alerts" 
        :value="stats.unacknowledged_alerts" 
        icon="alerts"
        color="orange"
      />
      <StatCard 
        title="Risk Score" 
        :value="stats.average_risk_score?.toFixed(1) + '/10'" 
        icon="risk"
        :color="getRiskColor(stats.average_risk_score)"
      />
    </div>

    <!-- Charts Row -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <!-- Severity Distribution -->
      <div class="glass-card p-6">
        <h3 class="text-lg font-semibold mb-4">Severity Distribution</h3>
        <div class="space-y-3">
          <SeverityBar label="Critical" :count="severity.critical" color="red" :max="maxSeverity" />
          <SeverityBar label="High" :count="severity.high" color="orange" :max="maxSeverity" />
          <SeverityBar label="Medium" :count="severity.medium" color="yellow" :max="maxSeverity" />
          <SeverityBar label="Low" :count="severity.low" color="green" :max="maxSeverity" />
          <SeverityBar label="Info" :count="severity.info" color="blue" :max="maxSeverity" />
        </div>
      </div>

      <!-- Scan Trends -->
      <div class="glass-card p-6">
        <h3 class="text-lg font-semibold mb-4">Scan Activity (Last 7 Days)</h3>
        <div class="flex items-end gap-2 h-40">
          <div 
            v-for="trend in trends" 
            :key="trend.date"
            class="flex-1 flex flex-col items-center"
          >
            <div 
              class="w-full bg-primary-600 rounded-t"
              :style="{ height: getBarHeight(trend.count) + 'px' }"
            ></div>
            <span class="text-xs text-slate-400 mt-2">{{ formatDate(trend.date) }}</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Recent Scans -->
    <div class="glass-card p-6">
      <div class="flex items-center justify-between mb-4">
        <h3 class="text-lg font-semibold">Recent Scans</h3>
        <router-link to="/scans" class="text-primary-400 hover:text-primary-300 text-sm">
          View All →
        </router-link>
      </div>
      
      <div class="overflow-x-auto">
        <table class="w-full">
          <thead>
            <tr class="text-left text-slate-400 text-sm border-b border-slate-700">
              <th class="pb-3 font-medium">Name</th>
              <th class="pb-3 font-medium">Type</th>
              <th class="pb-3 font-medium">Target</th>
              <th class="pb-3 font-medium">Status</th>
              <th class="pb-3 font-medium">Findings</th>
              <th class="pb-3 font-medium">Risk</th>
              <th class="pb-3 font-medium">Date</th>
            </tr>
          </thead>
          <tbody>
            <tr 
              v-for="scan in recentScans" 
              :key="scan.id"
              class="border-b border-slate-800 hover:bg-slate-800/50 cursor-pointer"
              @click="$router.push(`/scans/${scan.id}`)"
            >
              <td class="py-3 font-medium">{{ scan.name }}</td>
              <td class="py-3">
                <span class="badge badge-info">{{ scan.scan_type }}</span>
              </td>
              <td class="py-3 text-slate-400">{{ scan.target }}</td>
              <td class="py-3">
                <span :class="['badge', `badge-${scan.status}`]">{{ scan.status }}</span>
              </td>
              <td class="py-3">{{ scan.total_findings }}</td>
              <td class="py-3">
                <span :class="['font-bold', getRiskTextColor(scan.risk_score)]">
                  {{ scan.risk_score?.toFixed(1) }}
                </span>
              </td>
              <td class="py-3 text-slate-400 text-sm">{{ formatDateTime(scan.created_at) }}</td>
            </tr>
          </tbody>
        </table>
        
        <div v-if="recentScans.length === 0" class="text-center py-8 text-slate-400">
          No scans yet. Start your first scan!
        </div>
      </div>
    </div>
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
