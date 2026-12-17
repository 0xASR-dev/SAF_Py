<template>
  <div class="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
    <div class="glass-card p-6 w-full max-w-lg">
      <h3 class="text-xl font-semibold mb-6">New Security Scan</h3>
      
      <form @submit.prevent="createScan" class="space-y-4">
        <div>
          <label for="scan-name" class="block text-sm text-slate-400 mb-1">Scan Name</label>
          <input 
            id="scan-name" v-model="form.name" 
            type="text" 
            class="input-field w-full" 
            placeholder="Daily Security Scan"
            required
          >
        </div>
        
        <div>
          <label for="scan-type" class="block text-sm text-slate-400 mb-1">Scan Type</label>
          <select id="scan-type" v-model="form.scan_type" class="input-field w-full">
            <option value="port_scan">Port Scan</option>
            <option value="vulnerability_scan">Vulnerability Scan</option>
            <option value="log_analysis">Log Analysis</option>
            <option value="network_monitor">Network Monitor</option>
            <option value="full_scan">Full Security Scan</option>
          </select>
        </div>
        
        <div>
          <label for="scan-target" class="block text-sm text-slate-400 mb-1">Target</label>
          <input 
            id="scan-target" v-model="form.target" 
            type="text" 
            class="input-field w-full" 
            :placeholder="getPlaceholder()"
            required
          >
          <p class="text-xs text-slate-500 mt-1">{{ getHelpText() }}</p>
        </div>
        
        <div v-if="showPortsField">
          <label for="scan-ports" class="block text-sm text-slate-400 mb-1">Ports (optional)</label>
          <input 
            id="scan-ports" v-model="form.config.ports" 
            type="text" 
            class="input-field w-full" 
            placeholder="1-1000 or 80,443,8080"
          >
        </div>
        
        <div v-if="form.scan_type === 'log_analysis'" class="flex items-start gap-2">
          <input id="scan-ml" v-model="form.config.ml" type="checkbox" class="mt-1">
          <label for="scan-ml" class="text-sm text-slate-300">
            Also run ML anomaly detection
            <span class="block text-xs text-slate-500">Flags unusual lines for review (low/medium severity, never alerts)</span>
          </label>
        </div>
        
        <div v-if="error" class="text-red-400 text-sm">
          {{ error }}
        </div>
        
        <div class="flex gap-3 pt-4">
          <button type="submit" class="btn-primary flex-1" :disabled="loading">
            {{ loading ? 'Starting...' : 'Start Scan' }}
          </button>
          <button type="button" @click="$emit('close')" class="btn-secondary flex-1">
            Cancel
          </button>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup>
import { ref, computed } from 'vue'
import { useRouter } from 'vue-router'
import { scansAPI } from '../api'
import { errorMessage } from '../notify'

const emit = defineEmits(['close'])
const router = useRouter()

const form = ref({
  name: '',
  scan_type: 'port_scan',
  target: '',
  config: {
    ports: '',
    ml: false
  }
})
const loading = ref(false)
const error = ref('')

const showPortsField = computed(() => {
  return ['port_scan', 'vulnerability_scan', 'full_scan'].includes(form.value.scan_type)
})

const getPlaceholder = () => {
  if (form.value.scan_type === 'log_analysis') {
    return 'data/sample_logs/auth.log'
  }
  return '192.168.1.1 or a private hostname'
}

const getHelpText = () => {
  const texts = {
    port_scan: 'Private IP or hostname (allowed networks: config.yaml api.allowed_scan_networks)',
    vulnerability_scan: 'Private IP or hostname (allowed networks: config.yaml api.allowed_scan_networks)',
    log_analysis: 'Log file inside data/sample_logs or data/logs',
    network_monitor: 'Target network or leave blank for local',
    full_scan: 'Private IP or hostname for comprehensive scan'
  }
  return texts[form.value.scan_type]
}

const createScan = async () => {
  loading.value = true
  error.value = ''
  
  try {
    const scanData = {
      name: form.value.name,
      scan_type: form.value.scan_type,
      target: form.value.target,
      config: {
        ...(form.value.config.ports && { ports: form.value.config.ports }),
        ...(form.value.scan_type === 'log_analysis' && form.value.config.ml && { ml: true })
      }
    }
    
    const response = await scansAPI.create(scanData)
    emit('close')
    router.push(`/scans/${response.data.id}`)
  } catch (err) {
    error.value = errorMessage(err, 'Failed to create scan')
  } finally {
    loading.value = false
  }
}
</script>
